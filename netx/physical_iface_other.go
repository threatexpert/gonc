//go:build !windows && (!linux || android)

package netx

func discoverPhysicalIPv4Interfaces() []PhysicalInterface {
	return fallbackPhysicalIPv4Interfaces()
}
