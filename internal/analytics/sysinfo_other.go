//go:build !linux && !darwin

package analytics

import "runtime"

func getHostInfo() hostInfo {
	return hostInfo{
		OS:         runtime.GOOS,
		KernelArch: runtime.GOARCH,
	}
}

func getTotalMemoryBytes() uint64 {
	return 0
}
