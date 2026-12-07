package link

import (
	"errors"
	"net"
	"net/url"
	"strconv"
)

const (
	MaxDoT    = 4
	MaxDoH    = 4
	MaxDoHIPs = 4
)

// DoHServer is a DNS-over-HTTPS server (RFC 8484). URL is the full address
// with the path, https only, e.g. https://doh.example.org/dns-query; any
// secret goes in the path or query. IPs are optional addresses to connect
// to, so no name lookup is needed; the certificate is checked for the URL's
// host. Old apps ignore the whole field.
type DoHServer struct {
	URL string   `json:"url" cbor:"url"`
	IPs []string `json:"ips,omitempty" cbor:"ips,omitempty"`
}

// ValidateDoT checks DNS-over-TLS servers: IP address and port.
func ValidateDoT(servers []string) error {
	if len(servers) > MaxDoT {
		return errors.New("too many DoT servers")
	}
	for _, s := range servers {
		host, port, err := net.SplitHostPort(s)
		p, perr := strconv.Atoi(port)
		if err != nil || net.ParseIP(host) == nil || perr != nil || p < 1 || p > 65535 {
			return errors.New("invalid DoT server")
		}
	}
	return nil
}

// ValidateDoH checks DNS-over-HTTPS servers.
func ValidateDoH(servers []DoHServer) error {
	if len(servers) > MaxDoH {
		return errors.New("too many DoH servers")
	}
	for _, s := range servers {
		u, err := url.Parse(s.URL)
		if err != nil || len(s.URL) > 512 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(s.IPs) > MaxDoHIPs {
			return errors.New("invalid DoH server")
		}
		for _, ip := range s.IPs {
			if net.ParseIP(ip) == nil {
				return errors.New("invalid DoH server address")
			}
		}
	}
	return nil
}
