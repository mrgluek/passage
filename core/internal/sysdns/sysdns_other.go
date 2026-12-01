//go:build !windows

package sysdns

// adapterResolvers is Windows only; elsewhere resolv.conf has the servers.
func adapterResolvers(func(string) bool) (all, virtualOnly []string) { return nil, nil }
