package orgfeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
)

// Stream settings.
const (
	// StreamMaxAge is how long the stream keeps a commit. Older history comes
	// from the org's host (HostSource); the host's store, not the stream, is
	// the source of truth.
	StreamMaxAge = 7 * 24 * time.Hour
	// StreamDuplicates is the window in which a republished commit (same
	// MsgID) is stored once.
	StreamDuplicates = 10 * time.Minute
)

// StreamConfig is Stream as the hub runs it: every coverage subject, from
// every host, kept for StreamMaxAge.
func StreamConfig() jetstream.StreamConfig {
	return jetstream.StreamConfig{
		Name:        Stream,
		Description: "Org commits, as each org signed them (did-directory spec 2026-12-02 §5)",
		Subjects:    []string{subjectRoot + ".>"},
		Storage:     jetstream.FileStorage,
		Retention:   jetstream.LimitsPolicy,
		MaxAge:      StreamMaxAge,
		Duplicates:  StreamDuplicates,
		Discard:     jetstream.DiscardOld,
	}
}

// EnsureStream creates Stream, or updates it to StreamConfig. Only the hub's
// operator, or a single-install host, runs it: a self-hosted host's account
// may publish and nothing more.
func EnsureStream(ctx context.Context, js jetstream.JetStream) (jetstream.Stream, error) {
	return js.CreateOrUpdateStream(ctx, StreamConfig())
}

// JetStreamSink publishes commits to Stream and waits for the stream's ack.
// It works over any connection that reaches the stream: the cloud's NATS, a
// node's NATS that is a leaf of the hub, or a self-hosted host's own outbound
// connection to the hub.
type JetStreamSink struct {
	JS jetstream.JetStream
}

// Publish publishes one message with its message ID, and expects Stream to
// store it, so an ack from any other stream sharing the subject is an error.
func (s *JetStreamSink) Publish(ctx context.Context, subject, msgID string, data []byte) error {
	_, err := s.JS.Publish(ctx, subject, data, jetstream.WithMsgID(msgID), jetstream.WithExpectStream(Stream))
	return err
}

// ConsumeOptions configures Consume.
type ConsumeOptions struct {
	// Durable names a durable consumer, which the server keeps the position of
	// across restarts; it starts at the beginning of the stream the first
	// time. Empty makes an ephemeral consumer that starts at new messages, and
	// Consume first catches up every org in Orgs from its host.
	Durable string
	// Orgs limits the consumer to these orgs' subjects; empty follows every
	// org on the stream.
	Orgs []string
	// RetryDelay is how long a commit that could not apply yet (a gap its host
	// could not fill, an Apply that failed) waits before it comes again.
	// Five seconds when zero.
	RetryDelay time.Duration
	Log        zerolog.Logger
}

// Consume feeds Stream to f until ctx is done. Messages are not held to one
// at a time: one org whose host is down must not stall the rest, and the
// follower orders each org's commits itself (a gap pulls from the host, a
// repeat is ignored). Each message is acked once f
// applied it or found it already applied; a commit that does not verify, or
// that belongs to a halted org, is terminated, since it will never apply; any
// other failure is retried after RetryDelay.
func Consume(ctx context.Context, js jetstream.JetStream, f *Follower, opts ConsumeOptions) error {
	cfg := jetstream.ConsumerConfig{
		Durable:       opts.Durable,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       30 * time.Second,
		DeliverPolicy: jetstream.DeliverAllPolicy,
	}
	if opts.Durable == "" {
		cfg.DeliverPolicy = jetstream.DeliverNewPolicy
		// Long enough to outlast a reconnect; the server removes it after.
		cfg.InactiveThreshold = time.Hour
	}
	for _, org := range opts.Orgs {
		filter, err := OrgSubjects(org)
		if err != nil {
			return err
		}
		cfg.FilterSubjects = append(cfg.FilterSubjects, filter)
	}
	cons, err := js.CreateOrUpdateConsumer(ctx, Stream, cfg)
	if err != nil {
		return fmt.Errorf("consumer on %s: %w", Stream, err)
	}
	if opts.Durable == "" {
		for _, org := range opts.Orgs {
			if err := f.CatchUp(ctx, org); err != nil {
				opts.Log.Warn().Err(err).Str("org", org).Msg("Catch-up from the org's host failed; the next commit retries it")
			}
		}
	}
	delay := opts.RetryDelay
	if delay <= 0 {
		delay = 5 * time.Second
	}
	cc, err := cons.Consume(func(msg jetstream.Msg) {
		handle(ctx, f, msg, delay, opts.Log)
	}, jetstream.ConsumeErrHandler(func(_ jetstream.ConsumeContext, err error) {
		opts.Log.Warn().Err(err).Str("stream", Stream).Msg("Commit feed consumer error")
	}))
	if err != nil {
		return err
	}
	<-ctx.Done()
	cc.Stop()
	return ctx.Err()
}

func handle(ctx context.Context, f *Follower, msg jetstream.Msg, delay time.Duration, log zerolog.Logger) {
	e, err := decode(msg.Subject(), msg.Data())
	if err == nil {
		err = f.Receive(ctx, e)
	}
	switch {
	case err == nil:
		_ = msg.Ack()
	case errors.Is(err, ErrInvalid), errors.Is(err, ErrHalted), errors.Is(err, ErrForked):
		log.Warn().Err(err).Str("subject", msg.Subject()).Msg("Commit refused")
		_ = msg.Term()
	default:
		log.Debug().Err(err).Str("subject", msg.Subject()).Msg("Commit not applied yet; retrying")
		_ = msg.NakWithDelay(delay)
	}
}

// decode reads a message as an entry of the org its subject names.
func decode(subject string, data []byte) (*Entry, error) {
	org, err := SubjectOrg(subject)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var e Entry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if e.DID != org {
		return nil, fmt.Errorf("%w: a commit of %s under %s's subject", ErrInvalid, e.DID, org)
	}
	return &e, nil
}

// Connect dials NATS for a feed publisher or consumer: url with an optional
// credentials file (a self-hosted host's or a node's account on the hub), and
// a JetStream domain when the stream lives in another one (the hub's, seen
// from a leaf node). It reconnects for as long as the process runs.
func Connect(url, creds, domain, name string) (*nats.Conn, jetstream.JetStream, error) {
	opts := []nats.Option{nats.Name(name), nats.MaxReconnects(-1), nats.RetryOnFailedConnect(true)}
	if creds != "" {
		opts = append(opts, nats.UserCredentials(creds))
	}
	nc, err := nats.Connect(url, opts...)
	if err != nil {
		return nil, nil, err
	}
	var js jetstream.JetStream
	if domain != "" {
		js, err = jetstream.NewWithDomain(nc, domain)
	} else {
		js, err = jetstream.New(nc)
	}
	if err != nil {
		nc.Close()
		return nil, nil, err
	}
	return nc, js, nil
}
