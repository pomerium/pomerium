//go:build linux

package analytics

import (
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

func getHostInfo() hostInfo {
	info := hostInfo{
		OS:         runtime.GOOS,
		KernelArch: runtime.GOARCH,
	}

	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		if arch := unix.ByteSliceToString(uts.Machine[:]); arch != "" {
			info.KernelArch = arch
		}
	}

	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if data, err := os.ReadFile(path); err == nil {
			info.Platform, info.PlatformVersion = parseOSRelease(string(data))
			break
		}
	}

	info.VirtualizationSystem = detectVirtualization()
	return info
}

func detectVirtualization() string {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return "podman"
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		s := string(data)
		switch {
		case strings.Contains(s, "docker"):
			return "docker"
		case strings.Contains(s, "kubepods"):
			return "kubernetes"
		case strings.Contains(s, "lxc"):
			return "lxc"
		}
	}
	for _, path := range []string{
		"/sys/class/dmi/id/product_name",
		"/sys/class/dmi/id/sys_vendor",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		v := strings.ToLower(string(data))
		switch {
		case strings.Contains(v, "kvm"),
			strings.Contains(v, "qemu"),
			strings.Contains(v, "amazon ec2"),
			strings.Contains(v, "google"):
			return "kvm"
		case strings.Contains(v, "vmware"):
			return "vmware"
		case strings.Contains(v, "virtualbox"):
			return "vbox"
		case strings.Contains(v, "microsoft"), strings.Contains(v, "hyper-v"):
			return "hyperv"
		case strings.Contains(v, "xen"):
			return "xen"
		}
	}
	return ""
}

func getTotalMemoryBytes() uint64 {
	var si unix.Sysinfo_t
	if err := unix.Sysinfo(&si); err != nil {
		return 0
	}
	return uint64(si.Totalram) * uint64(si.Unit) //nolint:unconvert // Totalram is uint32 on 32-bit Linux
}
