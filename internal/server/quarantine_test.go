package server

import (
	"io"
	"leasecanvas/internal/journal"
	"leasecanvas/internal/leases"
	"leasecanvas/internal/quarantine"
	"leasecanvas/internal/wire"
	"path/filepath"
	"testing"
	"time"
)

func declineTestConfig(dir string) Config {
	cfg := testConfig(dir)
	cfg.QuarantineSeconds = 300
	return cfg
}

func discoverRequest(client string, xid uint32) wire.Message {
	return wire.Message{Type: wire.Discover, Family: wire.IPv4, TransactionID: xid, ClientID: client, BindingID: "eth0"}
}

func activateLease(t *testing.T, s *Service, client string, xid uint32) (wire.Message, wire.Message) {
	t.Helper()
	d := discoverRequest(client, xid)
	offer, err := s.Handle(d, wireAddr())
	if err != nil || offer.Type != wire.Offer {
		t.Fatalf("offer=%#v err=%v", offer, err)
	}
	r := d
	r.Type = wire.Request
	r.Requested = offer.Assigned
	r.OfferToken = offer.OfferToken
	ack, err := s.Handle(r, wireAddr())
	if err != nil || ack.Type != wire.Ack {
		t.Fatalf("ack=%#v err=%v", ack, err)
	}
	return offer, ack
}

// activateRequested drives a discover/request pair that asks for a specific
// address. Candidate selection honors a free explicit request and falls back
// to the cursor when the address is unavailable, so the returned assignment
// proves whether the requested address was allocatable.
func activateRequested(t *testing.T, s *Service, client string, xid uint32, requested string) wire.Message {
	t.Helper()
	d := discoverRequest(client, xid)
	d.Requested = requested
	offer, err := s.Handle(d, wireAddr())
	if err != nil || offer.Type != wire.Offer {
		t.Fatalf("offer=%#v err=%v", offer, err)
	}
	r := d
	r.Type = wire.Request
	r.Requested = offer.Assigned
	r.OfferToken = offer.OfferToken
	ack, err := s.Handle(r, wireAddr())
	if err != nil || ack.Type != wire.Ack {
		t.Fatalf("ack=%#v err=%v", ack, err)
	}
	return ack
}

func declineMsg(ack wire.Message, client string, xid uint32) wire.Message {
	return wire.Message{Type: wire.Decline, Family: wire.IPv4, TransactionID: xid, ClientID: client, BindingID: "eth0", Requested: ack.Assigned}
}

// A conflict report isolates the address; a voluntary release keeps it
// immediately reusable.
func TestDeclineQuarantinesButReleaseReuses(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, err := Open(cfg, clock, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	_, ack := activateLease(t, s, "a", 1)
	declined := declineMsg(ack, "a", 2)
	reply, err := s.Handle(declined, wireAddr())
	if err != nil || reply.Type != wire.Ack {
		t.Fatalf("decline reply=%#v err=%v", reply, err)
	}
	if !s.Quarantine().IsBlocked("p", ack.Assigned, clock.now) {
		t.Fatal("declined resource is not quarantined")
	}
	// The quarantined address cannot be taken, not even by an explicit request.
	if got := activateRequested(t, s, "q", 9, ack.Assigned); got.Assigned == ack.Assigned {
		t.Fatalf("quarantined address %s was re-allocated", ack.Assigned)
	}
	// The next ordinary client must not receive the quarantined address.
	_, otherAck := activateLease(t, s, "b", 3)
	if otherAck.Assigned == ack.Assigned {
		t.Fatalf("quarantined address %s was re-allocated", ack.Assigned)
	}

	// A voluntary release of the second lease frees its address at once.
	release := declineMsg(otherAck, "b", 4)
	release.Type = wire.Release
	if r, err := s.Handle(release, wireAddr()); err != nil || r.Type != wire.Ack {
		t.Fatalf("release reply=%#v err=%v", r, err)
	}
	if s.Quarantine().IsBlocked("p", otherAck.Assigned, clock.now) {
		t.Fatal("released address was quarantined")
	}
	// Explicitly asking for the released address succeeds immediately.
	third := activateRequested(t, s, "c", 5, otherAck.Assigned)
	if third.Assigned != otherAck.Assigned {
		t.Fatalf("released address not reused: got %s want %s", third.Assigned, otherAck.Assigned)
	}
}

// Retransmitting the same decline must not extend the original deadline.
func TestDeclineRetransmitIsIdempotent(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	defer s.Close()

	_, ack := activateLease(t, s, "a", 1)
	first, err := s.Handle(declineMsg(ack, "a", 2), wireAddr())
	if err != nil || first.Type != wire.Ack {
		t.Fatalf("first decline=%#v err=%v", first, err)
	}
	records := s.Quarantine().List()
	if len(records) != 1 {
		t.Fatalf("records=%#v", records)
	}
	originalExpiry := records[0].ExpiresAt

	clock.now = clock.now.Add(120 * time.Second)
	retry, err := s.Handle(declineMsg(ack, "a", 2), wireAddr())
	if err != nil || retry.Type != wire.Ack {
		t.Fatalf("retransmit=%#v err=%v", retry, err)
	}
	records = s.Quarantine().List()
	if len(records) != 1 {
		t.Fatalf("retransmit created a second record: %#v", records)
	}
	if !records[0].ExpiresAt.Equal(originalExpiry) {
		t.Fatalf("deadline moved from %s to %s", originalExpiry, records[0].ExpiresAt)
	}
}

// The quarantine belongs to the rejected lease generation and lapses on its
// own deadline; afterwards the address is allocatable again.
func TestQuarantineExpiresAndResourceReturns(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	defer s.Close()

	_, ack := activateLease(t, s, "a", 1)
	if _, err := s.Handle(declineMsg(ack, "a", 2), wireAddr()); err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(time.Duration(cfg.QuarantineSeconds)*time.Second - time.Second)
	if _, other := activateLease(t, s, "b", 3); other.Assigned == ack.Assigned {
		t.Fatal("address returned before quarantine deadline")
	}
	// Past the deadline, a new pool generation still contains the address, so
	// allocation may resume, including an explicit request for it.
	clock.now = clock.now.Add(2 * time.Second)
	late := activateRequested(t, s, "d", 4, ack.Assigned)
	if late.Assigned != ack.Assigned {
		t.Fatalf("expired address not returned to pool: got %s want %s", late.Assigned, ack.Assigned)
	}
}

// Restart must preserve unexpired quarantine from the journal.
func TestQuarantineSurvivesRestart(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	_, ack := activateLease(t, s, "a", 1)
	if _, err := s.Handle(declineMsg(ack, "a", 2), wireAddr()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, scan, err := Open(cfg, clock, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	var quarantineEvents int
	for _, e := range scan.Events {
		if e.Kind == journal.QuarantineApplied {
			quarantineEvents++
		}
	}
	if quarantineEvents != 1 {
		t.Fatalf("quarantine events=%d", quarantineEvents)
	}
	if !s2.Quarantine().IsBlocked("p", ack.Assigned, clock.now) {
		t.Fatal("quarantine lost across restart")
	}
	if _, other := activateLease(t, s2, "b", 3); other.Assigned == ack.Assigned {
		t.Fatal("reopened service allocated a quarantined address")
	}
}

// A late decline for a lease generation that no longer holds the resource
// cannot quarantine an address that was already re-allocated.
func TestLateDeclineDoesNotTouchReallocatedResource(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	defer s.Close()

	_, ack := activateLease(t, s, "a", 1)
	// Client a releases normally and client b explicitly takes the same address.
	release := declineMsg(ack, "a", 2)
	release.Type = wire.Release
	if _, err := s.Handle(release, wireAddr()); err != nil {
		t.Fatal(err)
	}
	replacement := activateRequested(t, s, "b", 3, ack.Assigned)
	if replacement.Assigned != ack.Assigned {
		t.Fatalf("setup: expected reuse of %s got %s", ack.Assigned, replacement.Assigned)
	}
	// A stale decline from a finally arrives naming that resource.
	late := declineMsg(ack, "a", 4)
	reply, err := s.Handle(late, wireAddr())
	if err != nil {
		t.Fatal(err)
	}
	if reply.Type != wire.Nak {
		t.Fatalf("late decline accepted: %#v", reply)
	}
	if s.Quarantine().IsBlocked("p", ack.Assigned, clock.now) {
		t.Fatal("late decline quarantined a re-allocated address")
	}
}

// After a pool configuration generation change, an unexpired quarantine still
// blocks while the new pool contains the resource; once expired it returns.
func TestQuarantineSurvivesPoolGenerationChange(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	_, ack := activateLease(t, s, "a", 1)
	if _, err := s.Handle(declineMsg(ack, "a", 2), wireAddr()); err != nil {
		t.Fatal(err)
	}

	nextGen := cfg
	nextGen.Pools.Generation = 4
	if err := s.Pools().Reload(nextGen.Pools); err != nil {
		t.Fatal(err)
	}
	if s.Pools().Generation() != 4 {
		t.Fatal("pool generation did not advance")
	}
	if !s.Quarantine().IsBlocked("p", ack.Assigned, clock.now) {
		t.Fatal("quarantine vanished on pool generation change")
	}
	if got := activateRequested(t, s, "b", 3, ack.Assigned); got.Assigned == ack.Assigned {
		t.Fatal("allocation ignored quarantine under new pool generation")
	}
	clock.now = clock.now.Add(time.Duration(cfg.QuarantineSeconds)*time.Second + time.Second)
	recovered := activateRequested(t, s, "c", 5, ack.Assigned)
	if recovered.Assigned != ack.Assigned {
		t.Fatalf("resource did not return after expiry under new generation: got %s", recovered.Assigned)
	}
}

// When the new pool removes the address from its range, an expired quarantine
// record cannot make the resource reappear: allocation only resumes where the
// new pool still permits it.
func TestExpiredQuarantineRespectsNewPoolRange(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	_, ack := activateLease(t, s, "a", 1)
	if _, err := s.Handle(declineMsg(ack, "a", 2), wireAddr()); err != nil {
		t.Fatal(err)
	}
	quarantined := ack.Assigned

	nextGen := cfg
	nextGen.Pools.Generation = 5
	pool := nextGen.Pools.Pools[0]
	pool.Excluded = append(pool.Excluded, quarantined)
	nextGen.Pools.Pools[0] = pool
	if err := s.Pools().Reload(nextGen.Pools); err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(time.Duration(cfg.QuarantineSeconds)*time.Second + time.Second)
	// The record is expired, but the new pool excludes the address on its own.
	candidate, err := s.Pools().Candidate("p", "4:z:eth0", quarantined)
	if err != nil {
		t.Fatal(err)
	}
	if candidate == quarantined {
		t.Fatal("expired quarantine overrode a new pool exclusion")
	}
}

// A late decline must be rejected regardless of which identity currently
// holds the re-allocated resource.
func TestLateDeclineRejectedAcrossIdentities(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	defer s.Close()

	_, aAck := activateLease(t, s, "a", 1)
	release := declineMsg(aAck, "a", 2)
	release.Type = wire.Release
	if _, err := s.Handle(release, wireAddr()); err != nil {
		t.Fatal(err)
	}
	// Another client, another identity, takes the freed address.
	replacement := activateRequested(t, s, "other", 3, aAck.Assigned)
	if replacement.Assigned != aAck.Assigned {
		t.Fatalf("setup failed: got %s", replacement.Assigned)
	}
	// A new, unrelated lease for identity a occupies a different address.
	_, aNew := activateLease(t, s, "a", 4)
	if aNew.Assigned == aAck.Assigned {
		t.Fatal("setup: a should have a different address")
	}
	late := declineMsg(aAck, "a", 5)
	reply, err := s.Handle(late, wireAddr())
	if err != nil {
		t.Fatal(err)
	}
	if reply.Type != wire.Nak {
		t.Fatalf("cross-identity late decline accepted: %#v", reply)
	}
	if s.Quarantine().IsBlocked("p", aAck.Assigned, clock.now) {
		t.Fatal("late decline isolated a resource in active use")
	}
}

// A crash between the quarantine frame and the terminal lease frame leaves an
// orphaned record. The retried decline must acknowledge without writing a
// second quarantine event or extending the window.
func TestDeclineAfterOrphanedQuarantineDoesNotDuplicate(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	defer s.Close()

	offer, ack := activateLease(t, s, "a", 1)
	_ = offer
	current, ok := s.Store().ByIdentity("4:a:eth0")
	if !ok {
		t.Fatal("lease missing")
	}
	terminal, err := leases.Terminal(current, leases.Declined, clock.now, "client decline")
	if err != nil {
		t.Fatal(err)
	}
	orphan := quarantine.Record{
		PoolID:          terminal.PoolID,
		Resource:        terminal.Resource,
		LeaseGeneration: terminal.Generation,
		PoolGeneration:  s.Pools().Generation(),
		Reason:          "client decline",
		CreatedAt:       clock.now,
		ExpiresAt:       clock.now.Add(time.Duration(cfg.QuarantineSeconds) * time.Second),
	}
	if err := s.log.Append(journal.Event{Kind: journal.QuarantineApplied, At: clock.now, Quarantine: &orphan}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Quarantine().Quarantine(orphan); err != nil {
		t.Fatal(err)
	}

	reply, err := s.Handle(declineMsg(ack, "a", 2), wireAddr())
	if err != nil || reply.Type != wire.Ack {
		t.Fatalf("retry after orphan=%#v err=%v", reply, err)
	}
	var quarantineEvents int
	scan, err := journal.Scan(cfg.JournalPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range scan.Events {
		if e.Kind == journal.QuarantineApplied {
			quarantineEvents++
		}
	}
	if quarantineEvents != 1 {
		t.Fatalf("expected one quarantine event, got %d", quarantineEvents)
	}
	records := s.Quarantine().List()
	if len(records) != 1 || !records[0].ExpiresAt.Equal(orphan.ExpiresAt) {
		t.Fatalf("record duplicated or deadline moved: %#v", records)
	}
}

// A declined offer (client never accepted) also quarantines the resource.
func TestDeclinedOfferQuarantines(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	defer s.Close()

	offer, err := s.Handle(discoverRequest("a", 1), wireAddr())
	if err != nil || offer.Type != wire.Offer {
		t.Fatalf("offer=%#v err=%v", offer, err)
	}
	decline := wire.Message{Type: wire.Decline, Family: wire.IPv4, TransactionID: 2, ClientID: "a", BindingID: "eth0", Requested: offer.Assigned}
	reply, err := s.Handle(decline, wireAddr())
	if err != nil || reply.Type != wire.Ack {
		t.Fatalf("decline=%#v err=%v", reply, err)
	}
	if !s.Quarantine().IsBlocked("p", offer.Assigned, clock.now) {
		t.Fatal("offered resource not quarantined after decline")
	}
	if l, ok := s.Store().FindDeclined("4:a:eth0", offer.Assigned); !ok || l.State != leases.Declined {
		t.Fatalf("lease not marked declined: %#v ok=%t", l, ok)
	}
}

// The durable snapshot carries quarantine state and round-trips.
func TestSnapshotIncludesQuarantine(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0).UTC()}
	cfg := declineTestConfig(t.TempDir())
	s, _, _ := Open(cfg, clock, io.Discard)
	_, ack := activateLease(t, s, "a", 1)
	if _, err := s.Handle(declineMsg(ack, "a", 2), wireAddr()); err != nil {
		t.Fatal(err)
	}
	snapshot := s.Snapshot()
	if snapshot.Version != 3 || len(snapshot.Quarantine.Records) != 1 {
		t.Fatalf("snapshot=%#v", snapshot)
	}
	path := filepath.Join(t.TempDir(), "state.lcs")
	if _, err := s.SaveSnapshot(path); err != nil {
		t.Fatal(err)
	}
	result, err := ReplayOffline(cfg.Pools, &snapshot, nil, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Quarantine.Records) != 1 {
		t.Fatalf("replay quarantine=%#v", result.Quarantine)
	}
}
