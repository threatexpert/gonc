//go:build linux && !android

package netx

import (
	"bufio"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

func hasLinuxHardwareDevice(name string) bool {
	_, err := os.Stat("/sys/class/net/" + name + "/device")
	return err == nil
}

func discoverPhysicalIPv4Interfaces() []PhysicalInterface {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return fallbackPhysicalIPv4Interfaces()
	}
	defer f.Close()

	bestMetric := make(map[string]int64)
	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 {
			continue
		}
		// Fields: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if fields[1] != "00000000" || fields[7] != "00000000" || fields[2] == "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		metric, _ := strconv.ParseInt(fields[6], 10, 64)
		name := fields[0]
		if prev, exists := bestMetric[name]; !exists || metric < prev {
			bestMetric[name] = metric
		}
	}

	type rankedIface struct {
		iface  PhysicalInterface
		tier   int
		metric int64
	}
	var candidates []rankedIface
	for name, metric := range bestMetric {
		iface, err := net.InterfaceByName(name)
		if err != nil || iface == nil {
			continue
		}
		ip := usablePhysicalIPv4(*iface)
		if ip == nil {
			continue
		}
		hasDevice := hasLinuxHardwareDevice(name)
		tier := 2
		if hasDevice {
			if isSharedCGNATIP(ip) {
				tier = 1
			} else {
				tier = 0
			}
		} else if isSharedCGNATIP(ip) {
			tier = 3
		}
		candidates = append(candidates, rankedIface{
			iface: PhysicalInterface{
				Name:  iface.Name,
				IP:    ip,
				Index: iface.Index,
			},
			tier:   tier,
			metric: metric,
		})
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].tier != candidates[j].tier {
			return candidates[i].tier < candidates[j].tier
		}
		if candidates[i].metric != candidates[j].metric {
			return candidates[i].metric < candidates[j].metric
		}
		return candidates[i].iface.Index < candidates[j].iface.Index
	})

	out := make([]PhysicalInterface, 0, len(candidates))
	for _, c := range candidates {
		out = append(out, c.iface)
	}
	if len(out) == 0 {
		return fallbackPhysicalIPv4Interfaces()
	}
	return out
}
