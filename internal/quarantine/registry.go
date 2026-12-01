// Package quarantine owns time-bounded isolation of resources that clients
// reported as conflicting (DECLINE). A record is scoped to the rejected
// resource and the lease generation that reported it, so a retransmitted
// decline for the same generation is idempotent and a late decline belonging
// to an older generation can never touch a resource that was re-allocated.
//
// A registry never deletes records on its own: expiry is evaluated against
// the absolute deadline on every blocking query, which keeps an isolation
// verdict stable across process restarts and pool configuration generations.
package quarantine

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Record is one durable isolation verdict. LeaseGeneration is the generation
// of the lease whose decline created the record; PoolGeneration records the
// pool configuration generation in force at that time for audits.
type Record struct {
	PoolID          string    `json:"pool_id"`
	Resource        string    `json:"resource"`
	LeaseGeneration uint64    `json:"lease_generation"`
	PoolGeneration  uint64    `json:"pool_generation"`
	Reason          string    `json:"reason,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// Key identifies the record. Two declines for the same resource and lease
// generation are the same verdict; a different lease generation is a new one.
func (r Record) Key() string {
	return r.PoolID + "|" + r.Resource + "|" + fmt.Sprintf("%d", r.LeaseGeneration)
}

func (r Record) Validate() error {
	if r.PoolID == "" || r.Resource == "" {
		return errors.New("quarantine: pool and resource are required")
	}
	if r.LeaseGeneration == 0 {
		return errors.New("quarantine: lease generation must be positive")
	}
	if r.CreatedAt.IsZero() || r.ExpiresAt.IsZero() {
		return errors.New("quarantine: record timing is incomplete")
	}
	if !r.ExpiresAt.After(r.CreatedAt) {
		return errors.New("quarantine: expiry must follow creation")
	}
	return nil
}

// Active reports whether the record still isolates the resource at now.
func (r Record) Active(now time.Time) bool { return now.Before(r.ExpiresAt) }

// Snapshot is the JSON-serializable registry state embedded in snapshots.
type Snapshot struct {
	Records []Record `json:"records"`
}

// Registry is the authoritative in-memory quarantine table, rebuilt from the
// journal on open. It is safe for concurrent use; the service additionally
// serializes mutations through its own lock.
type Registry struct {
	mu      sync.RWMutex
	records map[string]Record
}

func NewRegistry() *Registry {
	return &Registry{records: map[string]Record{}}
}

// Quarantine inserts an isolation record. A retransmitted decline for the
// same resource and lease generation returns the existing record without
// extending its deadline. A record for the same resource but a newer lease
// generation replaces the older, generation-scoped verdict.
func (r *Registry) Quarantine(rec Record) (Record, bool, error) {
	if err := rec.Validate(); err != nil {
		return Record{}, false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.records[rec.Key()]; ok {
		return existing, false, nil
	}
	r.records[rec.Key()] = rec
	return rec, true, nil
}

// Get returns the record scoped to a resource and lease generation.
func (r *Registry) Get(poolID, resource string, leaseGeneration uint64) (Record, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.records[poolID+"|"+resource+"|"+fmt.Sprintf("%d", leaseGeneration)]
	return rec, ok
}

// IsBlocked reports whether any active, generation-scoped record isolates the
// resource at now. Expired records never block, and so do records whose pool
// identity no longer matches the caller's pool.
func (r *Registry) IsBlocked(poolID, resource string, now time.Time) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	prefix := poolID + "|" + resource + "|"
	for key, rec := range r.records {
		if strings.HasPrefix(key, prefix) && rec.Active(now) {
			return true
		}
	}
	return false
}

// ActiveAt returns every record still isolating a resource at now, sorted for
// deterministic snapshots and human inspection.
func (r *Registry) ActiveAt(now time.Time) []Record {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Record, 0, len(r.records))
	for _, rec := range r.records {
		if rec.Active(now) {
			out = append(out, rec)
		}
	}
	sortRecords(out)
	return out
}

// List returns all records, including expired ones.
func (r *Registry) List() []Record {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Record, 0, len(r.records))
	for _, rec := range r.records {
		out = append(out, rec)
	}
	sortRecords(out)
	return out
}

func (r *Registry) Snapshot() Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := Snapshot{Records: make([]Record, 0, len(r.records))}
	for _, rec := range r.records {
		out.Records = append(out.Records, rec)
	}
	sortRecords(out.Records)
	return out
}

// Replace swaps in the given records (used while replaying an authoritative
// snapshot). Duplicate keys are rejected rather than silently overwritten.
func (r *Registry) Replace(snapshot Snapshot) error {
	fresh := map[string]Record{}
	for _, rec := range snapshot.Records {
		if err := rec.Validate(); err != nil {
			return fmt.Errorf("quarantine: restore: %w", err)
		}
		key := rec.Key()
		if _, ok := fresh[key]; ok {
			return fmt.Errorf("quarantine: duplicate record %s", key)
		}
		fresh[key] = rec
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = fresh
	return nil
}

func sortRecords(items []Record) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].PoolID != items[j].PoolID {
			return items[i].PoolID < items[j].PoolID
		}
		if items[i].Resource != items[j].Resource {
			return items[i].Resource < items[j].Resource
		}
		return items[i].LeaseGeneration < items[j].LeaseGeneration
	})
}
