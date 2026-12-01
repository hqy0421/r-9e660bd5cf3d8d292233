package quarantine

import (
	"testing"
	"time"
)

func baseRecord(now time.Time) Record {
	return Record{PoolID: "p", Resource: "10.0.0.10", LeaseGeneration: 3, PoolGeneration: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Reason: "client decline"}
}

func TestQuarantineIsIdempotentPerGeneration(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	r := NewRegistry()
	first, created, err := r.Quarantine(baseRecord(now))
	if err != nil || !created {
		t.Fatalf("first: created=%t err=%v", created, err)
	}
	// A retransmitted decline arrives much later and asks for a longer window.
	later := baseRecord(now.Add(5 * time.Minute))
	later.ExpiresAt = later.CreatedAt.Add(2 * time.Hour)
	second, created, err := r.Quarantine(later)
	if err != nil || created {
		t.Fatalf("retry: created=%t err=%v", created, err)
	}
	if !second.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("deadline extended from %s to %s", first.ExpiresAt, second.ExpiresAt)
	}
}

func TestNewerGenerationReplacesVerdictScope(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	r := NewRegistry()
	old := baseRecord(now)
	if _, _, err := r.Quarantine(old); err != nil {
		t.Fatal(err)
	}
	next := old
	next.LeaseGeneration = 4
	next.CreatedAt = now.Add(30 * time.Minute)
	next.ExpiresAt = next.CreatedAt.Add(time.Hour)
	rec, created, err := r.Quarantine(next)
	if err != nil || !created {
		t.Fatalf("new generation: created=%t err=%v", created, err)
	}
	if rec.LeaseGeneration != 4 {
		t.Fatalf("got %#v", rec)
	}
	if got, ok := r.Get("p", "10.0.0.10", 3); !ok || got.LeaseGeneration != 3 {
		t.Fatal("generation-scoped record vanished")
	}
}

func TestBlockExpiresAtDeadline(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	r := NewRegistry()
	rec := baseRecord(now)
	if _, _, err := r.Quarantine(rec); err != nil {
		t.Fatal(err)
	}
	if !r.IsBlocked("p", "10.0.0.10", now.Add(time.Minute)) {
		t.Fatal("expected blocking while active")
	}
	if r.IsBlocked("p", "10.0.0.10", rec.ExpiresAt) {
		t.Fatal("deadline boundary still blocks")
	}
	if r.IsBlocked("p", "10.0.0.10", rec.ExpiresAt.Add(time.Second)) {
		t.Fatal("expired record still blocks")
	}
	if r.IsBlocked("p", "10.0.0.11", now) {
		t.Fatal("different resource blocked")
	}
	if r.IsBlocked("other", "10.0.0.10", now) {
		t.Fatal("different pool blocked")
	}
}

func TestSnapshotReplaceRoundTrip(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	r := NewRegistry()
	rec := baseRecord(now)
	if _, _, err := r.Quarantine(rec); err != nil {
		t.Fatal(err)
	}
	snap := r.Snapshot()
	if len(snap.Records) != 1 {
		t.Fatalf("snapshot=%#v", snap)
	}
	fresh := NewRegistry()
	if err := fresh.Replace(snap); err != nil {
		t.Fatal(err)
	}
	if !fresh.IsBlocked("p", "10.0.0.10", now) {
		t.Fatal("restored registry does not block")
	}
	bad := snap
	bad.Records = append(bad.Records, rec)
	if err := NewRegistry().Replace(bad); err == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestValidation(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	cases := []Record{
		{Resource: "10.0.0.10", LeaseGeneration: 1, CreatedAt: now, ExpiresAt: now.Add(time.Minute)},
		{PoolID: "p", Resource: "10.0.0.10", LeaseGeneration: 0, CreatedAt: now, ExpiresAt: now.Add(time.Minute)},
		{PoolID: "p", Resource: "10.0.0.10", LeaseGeneration: 1, CreatedAt: now, ExpiresAt: now},
	}
	for i, rec := range cases {
		if _, _, err := NewRegistry().Quarantine(rec); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}
