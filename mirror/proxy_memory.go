package mirror

import (
	"fmt"
	"net/http"
	"runtime"
	"runtime/debug"
	"time"
)

// NewLoopbackProxyTransport returns a dedicated http.Transport configured for
// a guest supervisor proxying to a loopback backend process. Call
// CloseIdleConnections on suspend and resume lifecycle hooks so resumed
// microVMs never reuse stale loopback sockets ("use of closed network
// connection" / browser "Failed to fetch").
func NewLoopbackProxyTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.IdleConnTimeout = 30 * time.Second
	tr.ResponseHeaderTimeout = 30 * time.Second
	tr.MaxIdleConnsPerHost = 16
	return tr
}

// MemoryReport captures heap and peak allocation metrics for budget checks.
type MemoryReport struct {
	HeapAllocBefore uint64
	HeapAllocAfter  uint64
	HeapInuseAfter  uint64
	SysAfter        uint64
}

// CheckMemoryBudget executes fn under a temporary Go soft memory limit and
// returns an error if post-GC live HeapInuse exceeds maxHeapInuseBytes.
// Designed for testing worst-case ingest batches against tight container/VM
// memory ceilings before deployment.
func CheckMemoryBudget(softLimitBytes int64, maxHeapInuseBytes uint64, fn func() error) (MemoryReport, error) {
	var rep MemoryReport
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	rep.HeapAllocBefore = before.HeapAlloc

	prevLimit := debug.SetMemoryLimit(softLimitBytes)
	defer debug.SetMemoryLimit(prevLimit)

	if err := fn(); err != nil {
		return rep, err
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	rep.HeapAllocAfter = after.HeapAlloc
	rep.HeapInuseAfter = after.HeapInuse
	rep.SysAfter = after.Sys

	if maxHeapInuseBytes > 0 && after.HeapInuse > maxHeapInuseBytes {
		return rep, fmt.Errorf("mirror: heap inuse %d bytes exceeded budget %d bytes", after.HeapInuse, maxHeapInuseBytes)
	}
	return rep, nil
}
