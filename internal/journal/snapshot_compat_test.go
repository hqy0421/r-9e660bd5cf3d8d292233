package journal

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

// Snapshots written before quarantine existed carry version 2 and have no
// quarantine field. They must still validate, frame, and round-trip.
func TestLegacyV2SnapshotWithoutQuarantineLoads(t *testing.T) {
	at := time.Unix(1000, 0).UTC()
	old := Snapshot{Version: 2, CreatedAt: at, LastSequence: 1, Leases: zeroLeases(), Pools: zeroPools()}
	if err := old.Validate(); err != nil {
		t.Fatalf("v2 validate: %v", err)
	}
	path := filepath.Join(t.TempDir(), "old.lcs")
	if err := WriteSnapshot(path, old); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSnapshot(path)
	if err != nil {
		t.Fatalf("v2 round trip: %v", err)
	}
	if got.Version != 2 || len(got.Quarantine.Records) != 0 {
		t.Fatalf("unexpected snapshot %#v", got)
	}
}

// JSON produced by an older build has no "quarantine" key; unmarshalling must
// leave an empty, usable snapshot rather than failing.
func TestLegacyV2JSONOmitsQuarantine(t *testing.T) {
	raw := []byte(`{"version":2,"created_at":"2026-01-01T00:00:00Z","last_sequence":0,"leases":{"leases":[]},"pools":{"generation":1,"used":{},"cursors":{}}}`)
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Version != 2 || len(snap.Quarantine.Records) != 0 {
		t.Fatalf("snapshot=%#v", snap)
	}
}
