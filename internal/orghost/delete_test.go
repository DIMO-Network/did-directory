package orghost

import (
	"net/http"
	"testing"

	"github.com/DIMO-Network/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/did-directory/pkg/control"
	"github.com/DIMO-Network/did-directory/pkg/delegation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// /authorize answers a hard-deleted car's final era with 403 "deleted", for
// the buyer who deleted it, the buyer's grantee and an anyGrant search alike.
// The seller sold it before, and keeps its era's history as after any sale:
// as former controller and through the grant it gave the insurer.
func TestAuthorizeHardDeleted(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)

	put := func(as, owner, rkey string, rec delegation.Record) string {
		t.Helper()
		status, body := h.do(http.MethodPut, "/orgs/"+owner+"/"+delegation.CollectionDelegation+"/"+rkey, as, rec)
		require.Equal(t, http.StatusCreated, status, body)
		return "at://" + owner + "/" + delegation.CollectionDelegation + "/" + rkey
	}
	sellers := put(org, org, "insurer", delegation.Record{
		Type: delegation.TypeDelegation, From: org, To: insurer,
		Covers: delegation.Covers{Vehicle: car}, Abilities: []string{"telemetry:read"},
		Validity:   delegation.Window{From: tp(day(1))},
		Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1),
	})

	// Sold to the buyer on day 12; the buyer commits its opening and grants
	// the valet.
	buyer := org + "-buyer"
	h.clock = day(12)
	h.publish(buyer)
	status, body := h.do(http.MethodPost, "/orgs/"+buyer, buyer, nil)
	require.Equal(t, http.StatusCreated, status, body)
	salt, err := control.NewSalt()
	require.NoError(t, err)
	opening := control.Opening{Controller: buyer, Era: 1, Salt: salt}
	commitment, err := control.Commit(opening)
	require.NoError(t, err)
	h.directory.mu.Lock()
	sold := *h.directory.states[car]
	h.directory.mu.Unlock()
	eras := append([]control.Era(nil), sold.Eras...)
	eras[0].End = tp(day(12))
	eras = append(eras, control.Era{Number: 1, Start: tp(day(12)), Commitment: commitment})
	h.directory.set(car, &control.State{DID: car, Eras: eras})
	status, body = h.do(http.MethodPut, "/orgs/"+buyer+"/"+delegation.CollectionVehicleControl+"/"+car, buyer, opening)
	require.Equal(t, http.StatusCreated, status, body)
	buyers := put(buyer, buyer, "valet", delegation.Record{
		Type: delegation.TypeDelegation, From: buyer, To: valet,
		Covers: delegation.Covers{Vehicle: car}, Abilities: []string{"telemetry:read"},
		Validity:   delegation.Window{From: tp(day(12))},
		Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(12),
	})

	status, body = h.authorize(day(14), buyers, valet, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, "before the delete: %v", body)

	// The buyer hard-deletes the car on day 20.
	deleted := &control.State{DID: car, Eras: append([]control.Era(nil), eras...), Deactivated: true, HardDeleted: true, HardDeletedFrom: tp(day(12))}
	deleted.Eras[1].End = tp(day(20))
	h.directory.set(car, deleted)

	for label, ask := range map[string]func() (int, map[string]any){
		"the buyer as controller": func() (int, map[string]any) { return h.authorize(day(21), "", buyer, car, "telemetry:read") },
		"the buyer's grant":       func() (int, map[string]any) { return h.authorize(day(21), buyers, valet, car, "telemetry:read") },
		"anyGrant for the valet": func() (int, map[string]any) {
			h.clock = day(21)
			return h.authorizeAny(valet, car, "telemetry:read")
		},
		"anyGrant for the buyer": func() (int, map[string]any) {
			h.clock = day(21)
			return h.authorizeAny(buyer, car, "telemetry:read")
		},
	} {
		status, body := ask()
		assert.Equal(t, http.StatusForbidden, status, "%s: %v", label, body)
		assert.Equal(t, CodeDeleted, body["code"], "%s: %v", label, body)
	}

	// The seller's era is its own.
	status, body = h.authorize(day(21), "", org, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	w := window(t, body, "telemetry:read")
	assert.True(t, w.Contains(day(5)))
	assert.False(t, w.Contains(day(12)), "nothing of the buyer's era")
	_, hasEra := eraOf(t, body)
	assert.False(t, hasEra, "no era is in force")

	status, body = h.authorize(day(21), sellers, insurer, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	w = window(t, body, "telemetry:read")
	assert.True(t, w.Contains(day(5)))
	assert.False(t, w.Contains(day(12)))

	// A stranger is not told about the delete.
	status, body = h.authorize(day(21), "", renter, car, "telemetry:read")
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, CodeNotCovered, body["code"])
}
