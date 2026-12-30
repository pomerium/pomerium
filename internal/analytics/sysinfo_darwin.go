//go:build darwin

package analytics

import (
	"runtime"

	"golang.org/x/sys/unix"
)

func getHostInfo() hostInfo {
	info := hostInfo{
		OS:         runtime.GOOS,
		Platform:   "darwin",
		KernelArch: runtime.GOARCH,
	}

	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		if arch := unix.ByteSliceToString(uts.Machine[:]); arch != "" {
			info.KernelArch = arch
		}
	}

	if v, err := unix.Sysctl("kern.osproductversion"); err == nil {
		info.PlatformVersion = v
	}

	return info
}

func getTotalMemoryBytes() uint64 {
	v, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0
	}
	return v
}
