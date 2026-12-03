package repo

import "time"

// KeyPeriod is one #dimo_org key of an org and the time from which it signed
// the org's commits: the time the directory accepted the operation that
// published it. An empty Key is a period in which the org published none.
type KeyPeriod struct {
	Key  string    `json:"key"`
	From time.Time `json:"from"`
}

// KeySchedule is an org's #dimo_org keys in the order they were published.
// A commit verifies against the key in force at its committedAt, so rotating
// the key does not invalidate the commits the old one signed (spec 2026-12-02
// decision 42).
//
// committedAt is the signer's own word, so whoever holds a retired key can
// still sign a commit dated inside that key's period and have it verify. That
// is accepted: such a commit enters no host's store, so it reaches proofs and
// VerifyLog only, never /authorize; and a grant it forges covers only the eras
// the org itself controlled, never a later owner's. A checkpoint commit under
// the new key naming the old key's last commit would close it (spec §8,
// "Forgery").
type KeySchedule []KeyPeriod

// SingleKey is a schedule of one key, in force at any time: what a verifier
// holds when it takes a key from the host, or knows the org never rotated.
func SingleKey(key string) KeySchedule { return KeySchedule{{Key: key}} }

// At returns the key in force at t: the last one published at or before t.
// There is none before the first, and none in a period that published none.
func (s KeySchedule) At(t time.Time) (string, bool) {
	key := ""
	for _, p := range s {
		if p.From.After(t) {
			break
		}
		key = p.Key
	}
	return key, key != ""
}
