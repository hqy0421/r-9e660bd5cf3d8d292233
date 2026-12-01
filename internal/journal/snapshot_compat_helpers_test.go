package journal

import (
	"leasecanvas/internal/leases"
	"leasecanvas/internal/pools"
)

func zeroLeases() leases.Snapshot { return leases.Snapshot{Leases: []leases.Lease{}} }
func zeroPools() pools.Snapshot {
	return pools.Snapshot{Generation: 1, Used: map[string]string{}, Cursors: map[string]string{}}
}
