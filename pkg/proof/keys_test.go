package proof

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	dimocrypto "github.com/DIMO-Network/did-directory/internal/crypto"
	"github.com/DIMO-Network/did-directory/internal/did"
	"github.com/DIMO-Network/did-directory/pkg/control"
	"github.com/DIMO-Network/did-directory/pkg/delegation"
	"github.com/DIMO-Network/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotate has the org's host sign from here on with a new #dimo_org key, as
// after `dimocli update --org-key`, and returns it as a did:key.
func (l *log) rotate() string {
	l.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(l.t, err)
	didKey, err := dimocrypto.EncodeDIDKey(&key.PublicKey)
	require.NoError(l.t, err)
	l.signer, l.key = keySigner{key: key}, didKey
	return didKey
}

// auditDirectory serves an org's operation log as the registry's
// /:did/log/audit does, and the vehicle's control state.
type auditDirectory struct {
	logs  map[string][]json.RawMessage
	state *control.State
}

func (d *auditDirectory) AuditLog(_ context.Context, didStr string) ([]json.RawMessage, error) {
	return d.logs[didStr], nil
}

func (d *auditDirectory) Control(context.Context, string) (*control.State, error) {
	return d.state, nil
}

// published is one audit entry: an operation the registry accepted at at,
// publishing orgKey as #dimo_org, or a tombstone when orgKey is "tombstone".
func published(t *testing.T, org, orgKey string, at time.Time) json.RawMessage {
	t.Helper()
	op := did.Operation{Type: did.OpTypeCreate, VerificationMethods: map[string]string{"signing": "did:key:zRoot"}}
	if orgKey == "tombstone" {
		op = did.Operation{Type: did.OpTypeTombstone}
	} else if orgKey != "" {
		op.VerificationMethods[OrgKeyID] = orgKey
	}
	raw, err := json.Marshal(map[string]any{"did": org, "cid": "bafy", "operation": op, "createdAt": at})
	require.NoError(t, err)
	return raw
}

// A proof whose commits span a rotation of #dimo_org verifies against the
// directory: each commit against the key in force when it was made (spec
// 2026-12-02 decision 42). Against today's key alone it does not.
func TestProofAcrossKeyRotation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := f.log.key
	rotated := f.log.rotate()
	// After the rotation on day 3, the host commits under the new key: a
	// second member's role, which the grant's evaluation does not read.
	role := delegation.Record{
		Type: delegation.TypeRole, From: org, To: "did:dimo:staff2", Covers: delegation.Covers{Inherit: true},
		Abilities:  []string{"events:read"},
		Validity:   delegation.Window{From: tp(day(4))},
		Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(4),
	}
	f.log.commit(repo.OpCreate, delegation.CollectionRole, "staff2", role, "", day(4))
	p := roundTrip(t, f.proof)
	p.Commits = f.log.all

	dir := &auditDirectory{state: f.state, logs: map[string][]json.RawMessage{org: {
		published(t, org, old, day(1).Add(-time.Hour)),
		published(t, org, old, day(2).Add(time.Hour)), // an update that keeps the key
		published(t, org, rotated, day(3)),
	}}}
	anchors, err := DirectoryAnchors(ctx, dir, p)
	require.NoError(t, err)
	assert.Equal(t, repo.KeySchedule{
		{Key: old, From: day(1).Add(-time.Hour)},
		{Key: rotated, From: day(3)},
	}, anchors.Keys[org])

	cov, err := Verify(ctx, p, anchors)
	require.NoError(t, err)
	assert.Equal(t, []string{f.grant}, cov.Chain)

	_, err = Verify(ctx, p, Anchors{Keys: map[string]repo.KeySchedule{org: repo.SingleKey(rotated)}, Control: f.state})
	assert.ErrorIs(t, err, ErrInvalid, "today's key alone does not verify what the old key signed")

	// A tombstone on day 3 leaves no key in force after it, so the role
	// committed on day 4 no longer verifies.
	dir.logs[org] = []json.RawMessage{published(t, org, old, day(1).Add(-time.Hour)), published(t, org, "tombstone", day(3))}
	anchors, err = DirectoryAnchors(ctx, dir, p)
	require.NoError(t, err)
	assert.Equal(t, repo.KeySchedule{{Key: old, From: day(1).Add(-time.Hour)}, {From: day(3)}}, anchors.Keys[org])
	_, err = Verify(ctx, p, anchors)
	assert.ErrorIs(t, err, ErrInvalid)

	// An org that never published #dimo_org anchors nothing.
	dir.logs[org] = []json.RawMessage{published(t, org, "", day(1))}
	_, err = DirectoryAnchors(ctx, dir, p)
	assert.ErrorContains(t, err, "publishes no #dimo_org key")
}
