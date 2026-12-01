package pools

import "testing"

func TestQuarantineBlockerExcludesResources(t *testing.T) {
	m, err := NewManager(configForTest())
	if err != nil {
		t.Fatal(err)
	}
	first, err := m.Candidate("default", "4:a:x", "")
	if err != nil || first != "10.0.0.10" {
		t.Fatalf("first candidate=%s err=%v", first, err)
	}
	m.SetQuarantineBlocker(func(poolID, resource string) bool {
		return poolID == "default" && resource == "10.0.0.10"
	})
	// Explicit request for the blocked address falls back to another one.
	if got, err := m.Candidate("default", "4:a:x", "10.0.0.10"); err != nil || got == "10.0.0.10" {
		t.Fatalf("blocked explicit request returned %s err=%v", got, err)
	}
	// Cursor scan skips the blocked address as well.
	got, err := m.Candidate("default", "4:a:x", "")
	if err != nil {
		t.Fatal(err)
	}
	if got == "10.0.0.10" {
		t.Fatal("cursor scan allocated a quarantined address")
	}
}

func TestQuarantineListerFeedsInventory(t *testing.T) {
	m, _ := NewManager(configForTest())
	m.SetQuarantineLister(func(poolID string) []string {
		if poolID == "default" {
			return []string{"10.0.0.10"}
		}
		return nil
	})
	inventory, err := m.Inventory("default")
	if err != nil {
		t.Fatal(err)
	}
	// The default test pool has three addresses: one reservation and one
	// quarantine, leaving a single allocatable address.
	if inventory.Total != 3 || inventory.Reserved != 1 || inventory.Quarantined != 1 {
		t.Fatalf("inventory=%#v", inventory)
	}
	if inventory.Available != 1 {
		t.Fatalf("available=%d want 1", inventory.Available)
	}
}

func TestReloadRetainsQuarantineHooks(t *testing.T) {
	m, _ := NewManager(configForTest())
	m.SetQuarantineBlocker(func(poolID, resource string) bool {
		return poolID == "default" && resource == "10.0.0.10"
	})
	m.SetQuarantineLister(func(poolID string) []string { return []string{"10.0.0.10"} })
	next := configForTest()
	next.Generation = 9
	if err := m.Reload(next); err != nil {
		t.Fatal(err)
	}
	if got, err := m.Candidate("default", "4:a:x", "10.0.0.10"); err != nil || got == "10.0.0.10" {
		t.Fatalf("blocker lost after reload: got %s err=%v", got, err)
	}
	inventory, err := m.Inventory("default")
	if err != nil {
		t.Fatal(err)
	}
	if inventory.Quarantined != 1 || inventory.Generation != 9 {
		t.Fatalf("inventory after reload=%#v", inventory)
	}
}
