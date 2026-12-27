//go:build windows

package netx

import (
	"encoding/binary"
	"net"
	"sort"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIPHlpAPI           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable = modIPHlpAPI.NewProc("GetIpForwardTable")
)

const (
	mibIPForwardRowSize = 56 // 14 uint32 fields

	// Standard IANA IF_TYPE values returned in MIB_IFROW.Type.
	ifTypeEthernetCSMACD   = 6
	ifTypeSoftwareLoopback = 24
	ifTypePropVirtual      = 53
	ifTypeIEEE80211        = 71
	ifTypeTunnel           = 131
)

func classifyWindowsIfType(ifType uint32) (allowed bool, preferred bool) {
	switch ifType {
	case ifTypeEthernetCSMACD, ifTypeIEEE80211:
		return true, true
	case ifTypeSoftwareLoopback, ifTypePropVirtual, ifTypeTunnel:
		return false, false
	default:
		return true, false
	}
}

func discoverPhysicalIPv4Interfaces() []PhysicalInterface {
	type defaultRoute struct {
		ifIndex int
		metric  uint32
	}

	var size uint32
	r1, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size < 4 {
		return fallbackPhysicalIPv4Interfaces()
	}

	buf := make([]byte, size+mibIPForwardRowSize*4)
	size = uint32(len(buf))
	r1, _, _ = procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r1 != 0 || size < 4 {
		return fallbackPhysicalIPv4Interfaces()
	}

	numEntries := int(binary.LittleEndian.Uint32(buf[0:4]))
	maxEntries := (len(buf) - 4) / mibIPForwardRowSize
	if numEntries > maxEntries {
		numEntries = maxEntries
	}

	bestMetric := make(map[int]uint32)
	for i := 0; i < numEntries; i++ {
		off := 4 + i*mibIPForwardRowSize
		dest := binary.LittleEndian.Uint32(buf[off : off+4])
		mask := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		nextHop := binary.LittleEndian.Uint32(buf[off+12 : off+16])
		ifIndex := int(binary.LittleEndian.Uint32(buf[off+16 : off+20]))
		metric1 := binary.LittleEndian.Uint32(buf[off+36 : off+40])
		if dest == 0 && mask == 0 && nextHop != 0 && ifIndex > 0 {
			if prev, exists := bestMetric[ifIndex]; !exists || metric1 < prev {
				bestMetric[ifIndex] = metric1
			}
		}
	}

	type rankedIface struct {
		iface  PhysicalInterface
		tier   int
		metric uint32
	}
	var candidates []rankedIface
	for ifIndex, metric := range bestMetric {
		row := windows.MibIfRow{Index: uint32(ifIndex)}
		preferred := false
		if err := windows.GetIfEntry(&row); err == nil {
			allowed, isPreferred := classifyWindowsIfType(row.Type)
			if !allowed {
				continue
			}
			preferred = isPreferred
		}

		iface, err := net.InterfaceByIndex(ifIndex)
		if err != nil || iface == nil {
			continue
		}
		ip := usablePhysicalIPv4(*iface)
		if ip == nil {
			continue
		}

		tier := 2
		if preferred {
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
