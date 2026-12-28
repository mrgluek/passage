package tunnel

import (
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode"

	links "github.com/mrgluek/passage-link/link"
	"golang.org/x/net/idna"
)

// The user's own sites (Config.OwnSites) go directly or through a smart
// strategy on every port, never through a route: exits refuse names they were
// not given. What a subscription covers follows the subscription instead: a
// site in its site list, or a host and port in one of its app lists. Reports
// and logs name an own site by its place in the user's list only.

// MaxOwnSites bounds the user's own list.
const MaxOwnSites = 256

// SiteViaOwn is the kind of the own group in the numbered list and statistics.
const SiteViaOwn = "own"

// Codes of a refused own site; the apps word them.
const (
	OwnSiteEmpty     = "empty"
	OwnSiteSpaces    = "spaces"
	OwnSiteIP        = "ip"
	OwnSiteZone      = "zone"
	OwnSiteLocal     = "local"
	OwnSiteInvalid   = "invalid"
	OwnSiteDuplicate = "duplicate"
	OwnSiteCovered   = "covered" // Host is the entry that covers it
	OwnSiteLimit     = "limit"
)

// OwnSiteError says why an entry was not added. It never quotes the input.
type OwnSiteError struct {
	Code string
	Host string
}

func (e *OwnSiteError) Error() string {
	switch e.Code {
	case OwnSiteEmpty:
		return "no site given"
	case OwnSiteSpaces:
		return "a site has no spaces"
	case OwnSiteIP:
		return "IP addresses are not accepted"
	case OwnSiteZone:
		return "not a full domain name"
	case OwnSiteLocal:
		return "local names are not accepted"
	case OwnSiteDuplicate:
		return "already in the list"
	case OwnSiteCovered:
		return "already covered by a shorter name in the list"
	case OwnSiteLimit:
		return "the list is full (" + strconv.Itoa(MaxOwnSites) + " sites)"
	}
	return "not a site name"
}

func ownSiteErr(code string) error { return &OwnSiteError{Code: code} }

// localSuffixes end names that exist on a local network or in Tor only.
var localSuffixes = []string{"localhost", "local", "lan", "internal", "home.arpa", "onion"}

// NormalizeOwnSite turns what a user typed or pasted (a name, an http or
// https address, a *.name) into the host to list: lower-case, punycode,
// without a leading "www.".
func NormalizeOwnSite(input string) (string, error) {
	s := strings.TrimSpace(input)
	switch {
	case s == "":
		return "", ownSiteErr(OwnSiteEmpty)
	case len(s) > 2048:
		return "", ownSiteErr(OwnSiteInvalid)
	case strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return "", ownSiteErr(OwnSiteSpaces)
	}
	scheme, rest, isURL := strings.Cut(s, "://")
	if !isURL {
		rest = strings.TrimPrefix(s, "//")
	} else if !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
		return "", ownSiteErr(OwnSiteInvalid)
	}
	if i := strings.IndexAny(rest, "/?#\\"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		if !isURL { // an e-mail address
			return "", ownSiteErr(OwnSiteInvalid)
		}
		rest = rest[i+1:]
	}
	if strings.HasPrefix(rest, "[") || net.ParseIP(rest) != nil {
		return "", ownSiteErr(OwnSiteIP)
	}
	if h, port, ok := strings.Cut(rest, ":"); ok {
		if n, err := strconv.Atoi(port); port != "" && (err != nil || n < 1 || n > 65535) {
			return "", ownSiteErr(OwnSiteInvalid)
		}
		rest = h
	}
	rest = strings.TrimPrefix(rest, "*.")
	dotted := strings.HasPrefix(rest, ".")
	rest = strings.TrimPrefix(rest, ".")
	host, err := idna.Lookup.ToASCII(rest)
	if err != nil {
		return "", ownSiteErr(OwnSiteInvalid)
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	switch {
	case host == "":
		return "", ownSiteErr(OwnSiteInvalid)
	case net.ParseIP(host) != nil:
		return "", ownSiteErr(OwnSiteIP)
	}
	for _, x := range localSuffixes {
		if host == x || strings.HasSuffix(host, "."+x) {
			return "", ownSiteErr(OwnSiteLocal)
		}
	}
	if !strings.Contains(host, ".") {
		if last := host[0]; last >= '0' && last <= '9' && !dotted {
			return "", ownSiteErr(OwnSiteIP)
		}
		return "", ownSiteErr(OwnSiteZone)
	}
	if err := links.ValidateSiteHost(host); err != nil {
		switch {
		case strings.Contains(err.Error(), "public suffix"):
			return "", ownSiteErr(OwnSiteZone)
		case strings.Contains(err.Error(), "IP address"):
			return "", ownSiteErr(OwnSiteIP)
		}
		return "", ownSiteErr(OwnSiteInvalid)
	}
	if h, ok := strings.CutPrefix(host, "www."); ok && links.ValidateSiteHost(h) == nil {
		host = h
	}
	return host, nil
}

// coveredBy is the entry of list that is host or a parent domain of it.
func coveredBy(list []string, host string) string {
	for _, h := range list {
		if host == h || strings.HasSuffix(host, "."+h) {
			return h
		}
	}
	return ""
}

// AddOwnSite appends the normalised input to list and returns the new list
// and the host added. The error is an *OwnSiteError.
func AddOwnSite(list []string, input string) ([]string, string, error) {
	list = CleanOwnSites(list)
	host, err := NormalizeOwnSite(input)
	if err != nil {
		return list, "", err
	}
	switch by := coveredBy(list, host); {
	case slices.Contains(list, host):
		return list, "", &OwnSiteError{Code: OwnSiteDuplicate, Host: host}
	case by != "":
		return list, "", &OwnSiteError{Code: OwnSiteCovered, Host: by}
	case len(list) >= MaxOwnSites:
		return list, "", ownSiteErr(OwnSiteLimit)
	}
	return append(list, host), host, nil
}

// RemoveOwnSite is list without host.
func RemoveOwnSite(list []string, host string) []string {
	return slices.DeleteFunc(CleanOwnSites(list), func(h string) bool { return h == host })
}

// CleanOwnSites keeps the valid hosts of a stored list in their order, each
// once, at most MaxOwnSites.
func CleanOwnSites(list []string) []string {
	var out []string
	for _, h := range list {
		if len(out) == MaxOwnSites {
			break
		}
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if links.ValidateSiteHost(h) == nil && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// OwnSiteName is a listed host as people read it: punycode labels decoded.
func OwnSiteName(host string) string {
	if name, err := idna.Display.ToUnicode(host); err == nil {
		return name
	}
	return host
}

// OwnSiteRow is one own site for the user's own screen.
type OwnSiteRow struct {
	Num  int    `json:"num"` // the number reports use
	Host string `json:"host"`
	Name string `json:"name"` // the host as people read it
	// Listed: a subscription's site list covers the host and decides how it
	// opens.
	Listed bool `json:"listed,omitempty"`
	// Apps: only a subscription's app list names the host or a parent of it,
	// and decides for the ports it lists.
	Apps bool `json:"apps,omitempty"`
}

// OwnSiteRows lists the own sites in the user's order.
func (c Config) OwnSiteRows() []OwnSiteRow {
	own := CleanOwnSites(c.OwnSites)
	if len(own) == 0 {
		return nil
	}
	listed := newSiteSet(c.siteGroupsInOrder())
	apps := newAppSet(c.AppGroups())
	out := make([]OwnSiteRow, len(own))
	for i, h := range own {
		out[i] = OwnSiteRow{Num: i + 1, Host: h, Name: OwnSiteName(h), Listed: listed.match(h) != nil}
		out[i].Apps = !out[i].Listed && apps.names(h)
	}
	return out
}

// activeOwnSites are the own sites no subscription covers.
func (c Config) activeOwnSites() []string {
	var out []string
	for _, r := range c.OwnSiteRows() {
		if !r.Listed {
			out = append(out, r.Host)
		}
	}
	return out
}

// addOwn adds the own sites the set does not cover, numbered by their place
// in the user's list, all in one statistics group.
func (s *siteSet) addOwn(own []string, group int) {
	var add []*siteEntry
	for i, h := range CleanOwnSites(own) {
		if s.match(h) == nil { // before any own entry is in the set
			add = append(add, &siteEntry{name: h, own: true, num: i + 1, group: group})
		}
	}
	for _, e := range add {
		s.entries[e.name] = e
		s.hosts = append(s.hosts, e.name)
	}
	slices.Sort(s.hosts)
}

// What the last connection to an own site came to.
const (
	ownDirect  = "direct" // the site answered without tuning
	ownSmart   = "smart"  // the site answered through a smart strategy
	ownStalled = "stalled"
	ownFailed  = "failed"
)

// note records the last result of an own site, for the user's screen.
func (e *siteEntry) note(result string) {
	if !e.own {
		return
	}
	if e.parent != nil {
		e = e.parent
	}
	e.mu.Lock()
	e.last = result
	e.mu.Unlock()
}

// OwnSiteStatus is how an own site last went: its number, never its name.
type OwnSiteStatus struct {
	Num int `json:"num"`
	// Last is "direct", "smart", "stalled" or "failed" for the last
	// connection since the network last changed.
	Last string `json:"last"`
}

// ownSiteStatus lists the own sites that have a result, so a long list does
// not fill the status and the report with empty rows.
func (t *Tunnel) ownSiteStatus() []OwnSiteStatus {
	if t.sites == nil {
		return nil
	}
	var out []OwnSiteStatus
	for i, h := range CleanOwnSites(t.cfg.OwnSites) {
		if e := t.sites.entries[h]; e != nil && e.own {
			e.mu.Lock()
			last := e.last
			e.mu.Unlock()
			if last != "" {
				out = append(out, OwnSiteStatus{Num: i + 1, Last: last})
			}
		}
	}
	return out
}
