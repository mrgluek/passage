package tunnel

import (
	"encoding/json"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
)

// defaultUA is the browser string the credential providers send when the
// route sets none. The other default headers below match it.
const defaultUA = "Mozilla/5.0 (X11; Linux x86_64; rv:162.0) Gecko/20100101 Firefox/162.0"

const (
	routeMaxHeaders     = 8
	routeMaxHeaderValue = 256
)

var routeHeaderName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,39}$`)

// defaultHeaders are what a browser sends with a script request ("cors") or a
// websocket upgrade ("websocket") from a page of the given origin ("" means the
// target's own). Accept-Encoding is left to the transport, which decompresses.
func defaultHeaders(mode, origin string, target *url.URL) http.Header {
	site := "same-origin"
	if o, err := url.Parse(origin); origin != "" && (err != nil || !strings.EqualFold(o.Host, target.Host)) {
		site = "same-site"
	}
	h := http.Header{}
	h.Set("User-Agent", defaultUA)
	h.Set("Accept", "*/*")
	h.Set("Accept-Language", "en-US,en;q=0.5")
	h.Set("Sec-Fetch-Dest", "empty")
	h.Set("Sec-Fetch-Mode", mode)
	h.Set("Sec-Fetch-Site", site)
	if mode == "websocket" {
		h.Set("Pragma", "no-cache")
		h.Set("Cache-Control", "no-cache")
	}
	return h
}

// parseRouteHeaders reads a route's extra request headers, a JSON object of
// name to value. Headers that the transport owns or that carry credentials
// are not accepted.
func parseRouteHeaders(raw string) (http.Header, bool) {
	var m map[string]string
	if json.Unmarshal([]byte(raw), &m) != nil || len(m) > routeMaxHeaders {
		return nil, false
	}
	h := http.Header{}
	for name, value := range m {
		key := textproto.CanonicalMIMEHeaderKey(name)
		if !routeHeaderName.MatchString(name) || len(value) > routeMaxHeaderValue ||
			strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return nil, false
		}
		switch key {
		case "Host", "Content-Length", "Connection", "Cookie", "Authorization", "Proxy-Authorization",
			"Transfer-Encoding", "Upgrade", "Accept-Encoding":
			return nil, false
		}
		if _, dup := h[key]; dup || strings.HasPrefix(key, "Sec-Websocket-") {
			return nil, false
		}
		h.Set(key, value)
	}
	return h, true
}
