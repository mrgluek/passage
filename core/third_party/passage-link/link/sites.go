package link

import (
	"errors"
	"strings"
)

const (
	// MaxSiteGroups and MaxSiteHosts keep every CBOR array under the 128-element
	// decoder limit that all app versions share.
	MaxSiteGroups = 16
	MaxSiteHosts  = 120
	// MaxSiteGroupsZ is the group limit of the compressed subscription file.
	// It stays under the 128-element decoder limit.
	MaxSiteGroupsZ = 64
)

// SiteGroup is a list of host names and the kind of route that may carry them.
type SiteGroup struct {
	Via   string   `json:"via" cbor:"via"`
	Hosts []string `json:"hosts" cbor:"hosts"`
}

// Known values of SiteGroup.Via. "ru" is reserved: accepted, ignored by clients.
const (
	SiteViaSmart  = "smart"
	SiteViaTunnel = "tunnel"
	// SiteViaTunnelOnly hosts go only through the tunnel, never direct or
	// through the smart strategies. Clients that predate it ignore the group.
	SiteViaTunnelOnly = "tunnel-only"
	SiteViaRU         = "ru"
)

func knownSiteVia(via string) bool {
	switch via {
	case SiteViaSmart, SiteViaTunnel, SiteViaTunnelOnly, SiteViaRU:
		return true
	}
	return false
}

// ValidateSites checks the group limit and the groups of the kinds this
// version knows (smart, tunnel, tunnel-only, ru). A group of an unknown kind is ignored as
// a whole, hosts included, so a later format can never make this version
// reject a subscription. Publishers use ValidateSitesStrict.
func ValidateSites(groups []SiteGroup) error { return validateSites(groups, MaxSiteGroups) }
func validateSites(groups []SiteGroup, max int) error {
	if len(groups) > max {
		return errors.New("too many site groups")
	}
	for _, g := range groups {
		if !knownSiteVia(g.Via) {
			continue
		}
		if len(g.Hosts) < 1 || len(g.Hosts) > MaxSiteHosts {
			return errors.New("invalid number of site hosts")
		}
		for _, h := range g.Hosts {
			if err := ValidateSiteHost(h); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateSitesStrict is ValidateSites plus a check that every kind is known.
// It allows the group count of the compressed subscription file; the first
// format keeps MaxSiteGroups, so a publisher cuts its file to that.
func ValidateSitesStrict(groups []SiteGroup) error {
	for _, g := range groups {
		if !knownSiteVia(g.Via) {
			return errors.New("unknown site group kind")
		}
	}
	return validateSites(groups, MaxSiteGroupsZ)
}

// ValidateSiteHost accepts a lower-case DNS name with at least two labels. A
// host covers its subdomains, so wildcards, IP addresses and a bare public
// suffix are refused.
func ValidateSiteHost(host string) error {
	if len(host) > 253 || !validZone(host) {
		return errors.New("invalid site host")
	}
	labels := strings.Split(host, ".")
	if last := labels[len(labels)-1]; last[0] >= '0' && last[0] <= '9' {
		return errors.New("site host must not be an IP address")
	}
	if publicSuffixes[host] {
		return errors.New("site host is a public suffix")
	}
	return nil
}

// publicSuffixes is a short list of common multi-label suffixes; a single
// label is already refused by the two-label rule.
var publicSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "me.uk": true,
	"com.au": true, "net.au": true, "org.au": true, "com.br": true, "com.cn": true,
	"co.jp": true, "co.kr": true, "co.in": true, "co.nz": true, "co.za": true,
	"com.tr": true, "com.ua": true, "com.pl": true, "com.mx": true, "com.ar": true,
	"com.ru": true, "org.ru": true, "net.ru": true, "msk.ru": true, "spb.ru": true,
	"pp.ru": true, "com.by": true, "com.kz": true, "github.io": true,
	"pages.dev": true, "workers.dev": true, "blogspot.com": true, "herokuapp.com": true,
	"appspot.com": true, "web.app": true, "netlify.app": true, "vercel.app": true,
	"cloudfront.net": true, "azurewebsites.net": true, "s3.amazonaws.com": true,
}
