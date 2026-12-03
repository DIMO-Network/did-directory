package repo

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The key in force at a time is the one most recently published at or before
// it; before the first, and after a key is withdrawn, there is none.
func TestKeyScheduleAt(t *testing.T) {
	rotation := logStart.Add(150 * time.Second)
	s := KeySchedule{{Key: "did:key:old", From: logStart}, {Key: "did:key:new", From: rotation}}

	_, ok := s.At(logStart.Add(-time.Second))
	assert.False(t, ok, "before the org published any key")

	for at, want := range map[time.Time]string{
		logStart:                           "did:key:old",
		rotation.Add(-time.Microsecond):    "did:key:old",
		rotation:                           "did:key:new",
		rotation.Add(365 * 24 * time.Hour): "did:key:new",
	} {
		got, ok := s.At(at)
		require.True(t, ok, at)
		assert.Equal(t, want, got, at)
	}

	withdrawn := append(s, KeyPeriod{From: rotation.Add(time.Hour)})
	_, ok = withdrawn.At(rotation.Add(2 * time.Hour))
	assert.False(t, ok, "a document that stops publishing #dimo_org leaves no key in force")

	got, ok := SingleKey("did:key:only").At(time.Time{})
	require.True(t, ok)
	assert.Equal(t, "did:key:only", got, "one key, in force at any time")
}

// A log that spans a rotation of #dimo_org verifies when each commit is checked
// against the key in force at its committedAt (spec 2026-12-02 decision 42).
func TestVerifyLogAcrossRotation(t *testing.T) {
	const did = "did:dimo:org"
	old, rotated := newKey(t), newKey(t)
	// Commits are made at 12:00 through 12:04, and the org rotated at 12:02:30:
	// the first three are the old key's and the last two the new key's.
	schedule := KeySchedule{
		{Key: didKeyOf(t, old), From: logStart.Add(-time.Hour)},
		{Key: didKeyOf(t, rotated), From: logStart.Add(150 * time.Second)},
	}
	log := signedLogKeys(t, did, old, old, old, rotated, rotated)

	_, err := VerifyLog(did, log, schedule)
	require.NoError(t, err)

	// Against today's key alone, the commits before the rotation fail. That is
	// what every verifier anchored on the directory saw before key schedules.
	_, err = VerifyLog(did, log, SingleKey(didKeyOf(t, rotated)))
	assert.ErrorContains(t, err, "seq 1:")

	// The old key signing after the rotation was accepted straddles the
	// boundary, and does not verify although the old key did sign it.
	straddle := signedLogKeys(t, did, old, old, old, old, rotated)
	_, err = VerifyLog(did, straddle, schedule)
	assert.ErrorContains(t, err, "seq 4:")

	// A commit made before the org published any key has none to verify against.
	late := KeySchedule{{Key: didKeyOf(t, old), From: logStart.Add(30 * time.Second)}}
	_, err = VerifyLog(did, signedLog(t, old, did), late)
	assert.ErrorContains(t, err, "seq 1: no #dimo_org key in force")
}
