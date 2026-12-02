//go:build linux

package agentdocker

import (
	"os"
	"syscall"
	"time"
)

// CollectHostMetrics collects real Linux host CPU, memory, and disk utilization
// from /proc/stat, /proc/meminfo, and statfs on stateDir.
func CollectHostMetrics(stateDir string) HostMetrics {
	var out HostMetrics

	// 1. CPU percentage via two /proc/stat readings separated by 150ms.
	if raw1, err := os.ReadFile("/proc/stat"); err == nil {
		if total1, idle1, ok1 := parseProcStatCPU(string(raw1)); ok1 {
			time.Sleep(150 * time.Millisecond)
			if raw2, err := os.ReadFile("/proc/stat"); err == nil {
				if total2, idle2, ok2 := parseProcStatCPU(string(raw2)); ok2 && total2 >= total1 && idle2 >= idle1 {
					deltaTotal := total2 - total1
					deltaIdle := idle2 - idle1
					var pct float64
					if deltaTotal > 0 {
						var busy uint64
						if deltaTotal > deltaIdle {
							busy = deltaTotal - deltaIdle
						}
						pct = (float64(busy) / float64(deltaTotal)) * 100.0
						if pct < 0 {
							pct = 0
						} else if pct > 100 {
							pct = 100
						}
					}
					out.CPUPercent = &pct
				}
			}
		}
	}

	// 2. Host memory via /proc/meminfo.
	if rawMem, err := os.ReadFile("/proc/meminfo"); err == nil {
		if used, total, pct, ok := parseProcMeminfo(string(rawMem)); ok {
			out.MemoryUsedBytes = &used
			out.MemoryTotalBytes = &total
			out.MemoryPercent = &pct
		}
	}

	// 3. Disk utilization via statfs on stateDir.
	if stateDir != "" {
		var fs syscall.Statfs_t
		if err := syscall.Statfs(stateDir, &fs); err == nil && fs.Blocks > 0 && fs.Bsize > 0 {
			bsize := uint64(fs.Bsize)
			total := int64(fs.Blocks * bsize)
			var usedBlocks uint64
			if fs.Blocks > fs.Bavail {
				usedBlocks = fs.Blocks - fs.Bavail
			}
			used := int64(usedBlocks * bsize)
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

	return out
}
