package main

import (
	"encoding/xml"
	"strings"
)

// macService is one entry of `networksetup -listnetworkserviceorder`.
type macService struct {
	Name     string
	Disabled bool
	Device   string
}

// parseServiceOrder reads `networksetup -listnetworkserviceorder`: pairs of
// "(1) Name" or "(*) Name" and "(Hardware Port: ..., Device: en0)".
func parseServiceOrder(out string) []macService {
	var list []macService
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if rest, ok := strings.CutPrefix(line, "(Hardware Port: "); ok {
			if len(list) > 0 {
				if i := strings.LastIndex(rest, ", Device: "); i >= 0 {
					if d := strings.TrimSuffix(rest[i+len(", Device: "):], ")"); d != "(null)" {
						list[len(list)-1].Device = d
					}
				}
			}
			continue
		}
		if !strings.HasPrefix(line, "(") {
			continue
		}
		num, name, ok := strings.Cut(line[1:], ") ")
		if !ok || name == "" || (num != "*" && strings.Trim(num, "0123456789") != "") {
			continue
		}
		list = append(list, macService{Name: name, Disabled: num == "*"})
	}
	return list
}

// proxyServices keeps the services Passage may touch: enabled ones on a
// network device. Those without a device are VPN and other app-managed
// services; their settings belong to that app.
func proxyServices(list []macService) []string {
	var names []string
	for _, s := range list {
		if !s.Disabled && s.Device != "" {
			names = append(names, s.Name)
		}
	}
	return names
}

// parseFields reads networksetup's "Key: value" lines.
func parseFields(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimRight(line, "\r"), ": "); ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

// parseAutoProxy reads `networksetup -getautoproxyurl`.
func parseAutoProxy(out string) (url string, on bool) {
	f := parseFields(out)
	url = f["URL"]
	if url == "(null)" {
		url = ""
	}
	return url, f["Enabled"] == "Yes"
}

// parseManualProxy reads `-getwebproxy` and its kin: whether it is on, and the server.
func parseManualProxy(out string) (bool, string) {
	f := parseFields(out)
	server := f["Server"]
	if p := f["Port"]; server != "" && p != "" && p != "0" {
		server += ":" + p
	}
	return f["Enabled"] == "Yes", server
}

// parseEffectivePAC reads `scutil --proxy`: the auto-config address in use,
// or "". Only the top level counts: __SCOPED__ repeats keys per interface.
func parseEffectivePAC(out string) string {
	var url string
	var on bool
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "  ")
		if !ok || strings.HasPrefix(rest, " ") {
			continue
		}
		switch k, v, _ := strings.Cut(rest, " : "); k {
		case "ProxyAutoConfigEnable":
			on = v == "1"
		case "ProxyAutoConfigURLString":
			url = v
		}
	}
	if !on {
		return ""
	}
	return url
}

// macHasPAC says whether url is still set. One scutil call answers while the
// settings in effect have it. Only otherwise the services Passage set are
// read, one networksetup call each: a VPN may have become the primary service
// without anything having been changed.
func macHasPAC(url string, services []string, effective func() (string, error), networksetup func(...string) (string, error)) (bool, error) {
	out, err := effective()
	if err != nil {
		return false, err
	}
	if parseEffectivePAC(out) == url {
		return true, nil
	}
	var unread error
	for _, name := range services {
		out, err := networksetup("-getautoproxyurl", name)
		if err != nil {
			unread = err
			continue
		}
		if u, on := parseAutoProxy(out); !on || u != url {
			return false, nil
		}
	}
	return unread == nil, unread
}

// managedProxy names the setting in a property list (XML) that manages
// proxies, or "": a ProxyType other than None (network payloads write None
// when they leave proxies alone), or the global proxy payload.
func managedProxy(data []byte) string {
	d := xml.NewDecoder(strings.NewReader(string(data)))
	d.Strict = false
	key := ""
	for {
		tok, err := d.Token()
		if err != nil {
			return ""
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var text string
		if el.Name.Local == "key" || el.Name.Local == "string" {
			if d.DecodeElement(&text, &el) != nil {
				return ""
			}
			text = strings.TrimSpace(text)
		}
		switch {
		case el.Name.Local == "key":
			key = text
			continue
		case el.Name.Local == "string" && key == "ProxyType" && text != "" && !strings.EqualFold(text, "None"):
			return "ProxyType"
		case el.Name.Local == "string" && key == "PayloadType" && text == "com.apple.proxy.http.global":
			return text
		}
		key = ""
	}
}

// parseServiceNames reads `networksetup -listallnetworkservices`: a header
// line, then one name per line, "*" marking a disabled service. Empty lines
// are not services.
func parseServiceNames(out string) map[string]bool {
	known := map[string]bool{}
	lines := strings.Split(out, "\n")
	for _, line := range lines[min(1, len(lines)):] {
		if name := strings.TrimPrefix(strings.TrimRight(line, "\r"), "*"); name != "" {
			known[name] = true
		}
	}
	return known
}
