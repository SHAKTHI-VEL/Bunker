//go:build integration && !windows

package main

import (
	"os"
	"syscall"
)

// maxRSSKiB is the peak memory of a finished process (KiB on Linux).
func maxRSSKiB(p *os.ProcessState) int64 {
	if u, ok := p.SysUsage().(*syscall.Rusage); ok {
		return int64(u.Maxrss) //nolint:unconvert // the type differs by platform
	}
	return 0
}
