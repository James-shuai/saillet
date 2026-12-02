//go:build !linux

package agentdocker

import (
	"runtime"
	"syscall"
)

// CollectHostMetrics provides a safe Statfs + runtime.MemStats fallback on
// non-Linux platforms (such as macOS during local development and testing).
func CollectHostMetrics(stateDir string) HostMetrics {
	var out HostMetrics

	if stateDir != "" {
		var fs syscall.Statfs_t
		if err := syscall.Statfs(stateDir, &fs); err == nil && fs.Blocks > 0 && fs.Bsize > 0 {
			total := int64(fs.Blocks) * int64(fs.Bsize)
			avail := int64(fs.Bavail) * int64(fs.Bsize)
			used := total - avail
			if used < 0 {
				used = 0
			}
			if total > 0 {
				pct := (float64(used) / float64(total)) * 100.0
				if pct < 0 {
					pct = 0
				} else if pct > 100 {
					pct = 100
				}
				out.DiskUsedBytes = &used
				out.DiskTotalBytes = &total
				out.DiskPercent = &pct
			}
		}
	}

	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	memUsed := int64(memStats.Alloc)
	cpuZero := 0.0
	out.CPUPercent = &cpuZero
	out.MemoryUsedBytes = &memUsed
	return out
}
