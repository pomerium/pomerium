package analytics

import (
	"strings"
)

type hostInfo struct {
	OS                   string
	Platform             string
	PlatformVersion      string
	KernelArch           string
	VirtualizationSystem string
}

func parseOSRelease(data string) (platform, version string) {
	for line := range strings.SplitSeq(data, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			platform = strings.ToLower(v)
		case "VERSION_ID":
			version = v
		}
	}
	return platform, version
}
