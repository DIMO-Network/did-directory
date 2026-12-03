package orgfeed

import (
	"fmt"

	"github.com/DIMO-Network/did-directory/pkg/delegation"
	"github.com/DIMO-Network/did-directory/pkg/repo"
)

// Entry is one message on the stream, and one line of an org's log as a feed
// reader sees it: a commit as the org signed it or, for a commit whose record
// never leaves its host (Redacts), only its place in the log.
type Entry struct {
	repo.Committed
	// Redacted marks an entry that carries only the org, seq, prev,
	// collection and CID: no record key, record, signature or author. It
	// cannot be verified on its own. The next signed commit names its CID as
	// prev, which is what confirms it.
	Redacted bool `json:"redacted,omitempty"`
}

// Redacts reports whether a collection's commits leave the host redacted.
// Control openings name the vehicle in their record key and carry the salt
// that opens the vehicle's control commitment; design decision 21 keeps them
// on the host except inside a coverage proof, and no follower needs them.
func Redacts(collection string) bool {
	return collection == delegation.CollectionVehicleControl
}

// FeedEntry is c as the stream carries it and a feed reader reads it.
func FeedEntry(c repo.Committed) Entry {
	if !Redacts(c.Collection) {
		return Entry{Committed: c}
	}
	cid := c.CID
	if cid == "" {
		cid, _ = c.Commit.CID()
	}
	return Entry{Committed: repo.Committed{
		Commit: repo.Commit{DID: c.DID, Seq: c.Seq, Prev: c.Prev, Collection: c.Collection},
		CID:    cid,
	}, Redacted: true}
}

// checkRedaction refuses a redaction of a collection that is never redacted,
// or one that carries what a redaction drops: either is not what a host
// sends.
func checkRedaction(e *Entry) error {
	switch {
	case !Redacts(e.Collection):
		return fmt.Errorf("%w: %s seq %d: %s commits are never redacted", ErrInvalid, e.DID, e.Seq, e.Collection)
	case e.CID == "":
		return fmt.Errorf("%w: %s seq %d: a redaction without a CID", ErrInvalid, e.DID, e.Seq)
	case len(e.Record) != 0 || e.Sig != "" || e.RKey != "" || e.Rev != "" || e.CommittedBy != "" || len(e.ApprovedBy) != 0:
		return fmt.Errorf("%w: %s seq %d: a redaction carrying what redaction drops", ErrInvalid, e.DID, e.Seq)
	}
	return nil
}
