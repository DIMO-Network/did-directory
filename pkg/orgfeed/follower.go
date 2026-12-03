// Package orgfeed follows org repositories as their hosts publish them on NATS
// JetStream (spec 2026-12-02 §5, design spec §11.2).
//
// An org host publishes every commit it appends on Stream under
// coverage.<host>.<org>.<collection>: exactly as the org signed it, or, for a
// control opening, redacted to its place in the log (Entry, design decision
// 21). A Follower takes those entries and hands each signed commit to its
// Apply in seq order, after checking it the way the registry's mirror checks
// operations: NATS carries commits, it does not vouch for them.
//
//   - Every commit verifies against the org's #dimo_org keys as the directory
//     publishes them (Keys), at its committedAt, so a host can publish only
//     what an org key signed, whoever runs it.
//   - Entries apply in seq order, each naming the one before as prev. A gap is
//     filled from the org's host over HTTP (Source) before anything past it
//     applies; what the host serves is checked the same way.
//   - A redaction is unsigned, and nothing in it shows what the commit was,
//     so the follower never moves past one on its own: it takes the commit at
//     that seq whole from the org's host (which must list the follower in
//     FEED_READER_DIDS), verifies it, and skips Apply for a private opening.
//     An opening its controller marked public travels whole. A host
//     that will not serve a commit whole stops the follower at that seq, so
//     no one, the org's own host included, can hide a commit as an opening.
//   - Two different commits signed by the org's key at one seq, or a signed
//     commit whose prev is not the signed commit before it, mean the key's
//     holder equivocated, and the follower halts that org rather than choose.
//     Nothing a publisher without the key sends can halt an org.
//
// Followers keep the last commit they applied per org (Heads), not history,
// so an entry older than that is ignored unverified. Apply sees each commit
// in order; it may see one again if recording the head fails after it, so it
// should be idempotent.
package orgfeed

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/DIMO-Network/did-directory/pkg/repo"
)

var (
	// ErrInvalid is a commit that does not verify against the org's keys, or
	// is malformed. It is refused and changes nothing.
	ErrInvalid = errors.New("commit does not verify")
	// ErrForked is two different validly signed commits at one seq of an org's
	// log. The follower halts the org.
	ErrForked = errors.New("org log forked")
	// ErrHalted is returned for every commit of an org the follower halted.
	ErrHalted = errors.New("org is halted")
	// ErrGap is a commit past a gap the source could not fill, or with no
	// source to ask. Nothing past the head applies; it is retryable.
	ErrGap = errors.New("commits are missing before this one")
)

// Head is the last commit applied for an org: its seq and CID. The zero Head
// is an org nothing has been applied for.
type Head struct {
	Seq int64  `json:"seq"`
	CID string `json:"cid"`
}

// Keys answers an org's #dimo_org keys over time. refresh asks for the
// directory's current answer rather than a cached one: the follower asks so
// once when a commit does not verify, since the org may have rotated since.
type Keys interface {
	Keys(ctx context.Context, org string, refresh bool) (repo.KeySchedule, error)
}

// Source serves an org's log after a seq, in order, a page at a time, as a
// feed reader sees it (openings redacted): the org host's GET
// /orgs/:org/commits. An empty page means there is nothing after.
type Source interface {
	Commits(ctx context.Context, org string, after int64) ([]Entry, error)
}

// Heads keeps each org's head across restarts. Head answers the zero Head for
// an org it holds nothing for.
type Heads interface {
	Head(ctx context.Context, org string) (Head, error)
	SetHead(ctx context.Context, org string, h Head) error
}

// Follower applies org commits once each, in order, after verifying them. It
// is safe for concurrent use; commits of one org are taken one at a time.
type Follower struct {
	// Keys is required.
	Keys Keys
	// Source fills gaps. Without one, a commit past a gap is ErrGap.
	Source Source
	// Heads keeps the heads; nil keeps them in memory.
	Heads Heads
	// Apply is called with each commit once it has verified, in seq order. An
	// error leaves the head where it was, so the commit comes again.
	Apply func(ctx context.Context, c *repo.Committed) error

	init   sync.Once
	mem    *MemoryHeads
	locks  sync.Map // org -> *sync.Mutex
	mu     sync.Mutex
	halted map[string]error
}

// Halted returns why org is halted, or nil.
func (f *Follower) Halted(org string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.halted[org]
}

// Receive takes one entry as it arrived on the stream. It returns nil once
// the commit at its seq is applied, or found to be one already taken.
// ErrInvalid and ErrHalted mean the entry will never apply; anything else is
// retryable.
//
// A redaction is unsigned and says nothing the follower can check about what
// the commit was, so it is only a hint that its seq exists: the follower takes
// that commit whole from the org's host and verifies it. It never moves past
// a seq on anything less than the signed commit at it.
func (f *Follower) Receive(ctx context.Context, e *Entry) error {
	org := e.DID
	if e.Seq < 1 {
		return fmt.Errorf("%w: %s seq %d", ErrInvalid, org, e.Seq)
	}
	if e.Redacted {
		if err := checkRedaction(e); err != nil {
			return err
		}
	}
	unlock := f.lock(org)
	defer unlock()
	if err := f.Halted(org); err != nil {
		return fmt.Errorf("%w: %v", ErrHalted, err)
	}
	head, err := f.head(ctx, org)
	if err != nil {
		return err
	}
	if e.Redacted {
		if e.Seq <= head.Seq {
			return nil
		}
		_, err := f.fill(ctx, org, head, e.Seq)
		return err
	}
	if e.Seq < head.Seq {
		return nil
	}
	cid, err := f.verify(ctx, &e.Committed)
	if err != nil {
		return err
	}
	if e.Seq == head.Seq {
		if cid != head.CID {
			return f.halt(org, fmt.Errorf("%w: seq %d is %s here and %s on the stream", ErrForked, e.Seq, head.CID, cid))
		}
		return nil
	}
	if e.Seq > head.Seq+1 {
		if head, err = f.fill(ctx, org, head, e.Seq-1); err != nil {
			return err
		}
	}
	return f.next(ctx, org, head, &e.Committed, cid)
}

// CatchUp applies every commit org's host holds past the head: what a
// follower runs for the orgs it knows when it starts, since nothing on the
// stream tells it what it missed while it was down.
func (f *Follower) CatchUp(ctx context.Context, org string) error {
	unlock := f.lock(org)
	defer unlock()
	if err := f.Halted(org); err != nil {
		return fmt.Errorf("%w: %v", ErrHalted, err)
	}
	head, err := f.head(ctx, org)
	if err != nil {
		return err
	}
	_, err = f.fill(ctx, org, head, -1)
	return err
}

// fill takes commits from the source after head, up to and including until
// (to the end when until < 0), and returns the new head. The source must
// serve every one whole: a redaction from it is a seq the follower cannot
// verify, and stops the fill there.
func (f *Follower) fill(ctx context.Context, org string, head Head, until int64) (Head, error) {
	if f.Source == nil {
		if until < 0 {
			return head, nil
		}
		return head, fmt.Errorf("%w: %s seq %d to %d, and there is no source", ErrGap, org, head.Seq+1, until)
	}
	for until < 0 || head.Seq < until {
		page, err := f.Source.Commits(ctx, org, head.Seq)
		if err != nil {
			return head, fmt.Errorf("fill %s after seq %d: %w", org, head.Seq, err)
		}
		progressed := false
		for i := range page {
			p := &page[i]
			if p.DID != org || p.Seq <= head.Seq {
				continue
			}
			if until >= 0 && head.Seq >= until {
				break
			}
			if p.Seq != head.Seq+1 {
				return head, fmt.Errorf("%w: %s's host skipped from seq %d to %d", ErrGap, org, head.Seq, p.Seq)
			}
			if p.Redacted {
				return head, fmt.Errorf("%w: %s's host serves seq %d redacted; a follower must read it whole (FEED_READER_DIDS)", ErrGap, org, p.Seq)
			}
			cid, err := f.verify(ctx, &p.Committed)
			if err != nil {
				return head, fmt.Errorf("from %s's host: %w", org, err)
			}
			if err := f.next(ctx, org, head, &p.Committed, cid); err != nil {
				return head, err
			}
			head = Head{Seq: p.Seq, CID: cid}
			progressed = true
		}
		if !progressed {
			if until < 0 {
				return head, nil
			}
			return head, fmt.Errorf("%w: %s seq %d to %d, which its host does not serve yet", ErrGap, org, head.Seq+1, until)
		}
	}
	return head, nil
}

// next takes c, verified with CID cid, as the commit after head: it must name
// head as prev, or the org's key signed two logs. A private control opening
// moves the head without reaching Apply (decision 47).
func (f *Follower) next(ctx context.Context, org string, head Head, c *repo.Committed, cid string) error {
	if c.Prev != head.CID {
		return f.halt(org, fmt.Errorf("%w: seq %d names prev %s, but seq %d is %s", ErrForked, c.Seq, c.Prev, head.Seq, head.CID))
	}
	if f.Apply != nil && !Private(c) {
		if err := f.Apply(ctx, c); err != nil {
			return fmt.Errorf("apply %s seq %d: %w", org, c.Seq, err)
		}
	}
	return f.heads().SetHead(ctx, org, Head{Seq: c.Seq, CID: cid})
}

// verify checks c on its own, as the commit after whatever its prev names:
// everything but where it sits in the log, which the caller checks against
// the head. It asks Keys again once before refusing, in case the org rotated.
func (f *Follower) verify(ctx context.Context, c *repo.Committed) (string, error) {
	var lastErr error
	for _, refresh := range []bool{false, true} {
		keys, err := f.Keys.Keys(ctx, c.DID, refresh)
		if err != nil {
			return "", fmt.Errorf("keys of %s: %w", c.DID, err)
		}
		cid, err := repo.VerifyNext(c.DID, c.Seq-1, c.Prev, c, keys)
		if err == nil {
			return cid, nil
		}
		lastErr = err
	}
	return "", fmt.Errorf("%w: %s %v", ErrInvalid, c.DID, lastErr)
}

func (f *Follower) halt(org string, err error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.halted == nil {
		f.halted = map[string]error{}
	}
	f.halted[org] = err
	return err
}

func (f *Follower) head(ctx context.Context, org string) (Head, error) {
	return f.heads().Head(ctx, org)
}

func (f *Follower) heads() Heads {
	if f.Heads != nil {
		return f.Heads
	}
	f.init.Do(func() { f.mem = &MemoryHeads{} })
	return f.mem
}

func (f *Follower) lock(org string) func() {
	mu, _ := f.locks.LoadOrStore(org, &sync.Mutex{})
	m := mu.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

// MemoryHeads keeps heads in memory.
type MemoryHeads struct {
	mu    sync.Mutex
	heads map[string]Head
}

// Head implements Heads.
func (m *MemoryHeads) Head(_ context.Context, org string) (Head, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.heads[org], nil
}

// SetHead implements Heads.
func (m *MemoryHeads) SetHead(_ context.Context, org string, h Head) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.heads == nil {
		m.heads = map[string]Head{}
	}
	m.heads[org] = h
	return nil
}
