package meta

import "net"

var metaCIDRs []*net.IPNet

func init() {
	// Official Meta Platforms (AS32934) IPv4 allocations serving Instagram, WhatsApp, and Facebook CDN.
	cidrs := []string{
		"31.13.24.0/21",
		"31.13.64.0/18",
		"45.64.40.0/22",
		"57.144.0.0/14",
		"66.220.144.0/20",
		"69.63.176.0/20",
		"69.171.224.0/19",
		"74.119.76.0/22",
		"102.132.96.0/20",
		"103.4.96.0/22",
		"129.134.0.0/17",
		"157.240.0.0/16",
		"173.252.64.0/18",
		"179.60.192.0/22",
		"185.60.216.0/22",
		"185.89.216.0/22",
		"204.15.20.0/22",
	}
	for _, c := range cidrs {
		if _, ipNet, err := net.ParseCIDR(c); err == nil {
			metaCIDRs = append(metaCIDRs, ipNet)
		}
	}
}

// IsMetaIP returns true if ip belongs to Meta's Instagram / WhatsApp / fbcdn subnets.
func IsMetaIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range metaCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}
