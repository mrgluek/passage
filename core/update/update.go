// Package update finds, downloads and verifies new app releases. A release
// publishes a signed manifest next to its files, on any number of sources.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

// manifestError is a manifest that a source delivered but that does not
// verify: it tells more than any refusal or timeout on another way.
type manifestError struct{ err error }

func (e *manifestError) Error() string { return e.err.Error() }
func (e *manifestError) Unwrap() error { return e.err }

// IsManifestError reports whether err holds a delivered manifest that failed
// to verify.
func IsManifestError(err error) bool {
	var m *manifestError
	return errors.As(err, &m)
}

// moreInformative keeps an earlier manifest error, then an earlier refusal,
// over a later error that is not one: a route that refused tells more than a
// way that timed out after it.
func moreInformative(last, err error) error {
	switch {
	case isGone(last) && !isGone(err) && !IsManifestError(err):
		return last
	case IsManifestError(err):
		return err
	case last != nil && IsManifestError(last):
		return last
	case last != nil && errors.Is(last, tunnel.ErrDestinationRefused) && !errors.Is(err, tunnel.ErrDestinationRefused):
		return last
	}
	return err
}

// statusError is a file request the server refused with an HTTP status.
type statusError struct {
	address, status string
	code            int
}

func (e *statusError) Error() string { return e.address + ": " + e.status }

// isGone reports whether err says the file is not on the server any more.
func isGone(err error) bool {
	var s *statusError
	return errors.As(err, &s) && (s.code == http.StatusNotFound || s.code == http.StatusGone)
}

// Set by the release build.
var (
	// PublicKey is the current manifest key, base64url without padding.
	PublicKey string
	// NextPublicKey is the key that takes over at a rotation, made offline
	// and kept out of CI. Empty until the owner adds one.
	NextPublicKey string
	// ExtraSources lists more sources, comma-separated.
	ExtraSources string
)

const (
	// DefaultSource is tried with ExtraSources and the link's sources.
	DefaultSource = "https://passage.gluek.info/fdroid/repo"
	// ManifestName is the manifest's file name on a source.
	ManifestName = "update.json"
	signContext  = "passage-update-v1\n"
	maxManifest  = 64 << 10
	maxSources   = 8
	chunkSize    = 1 << 20
	stallTimeout = 15 * time.Second
	// A chunk that stopped short still counts when it brought data.
	maxIdleRounds = 2
)

// A response that brings less than minRate bytes a second over rateWindow is
// dropped, so a trickle moves on to the next source and route.
var (
	minRate    int64 = 4 << 10
	rateWindow       = 10 * time.Second
)

var errTooSlow = errors.New("download too slow")

var fileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// File is one downloadable file of a release.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest describes a release; Files is keyed by target, such as "arm64".
type Manifest struct {
	Version string          `json:"version"`
	Files   map[string]File `json:"files"`
}

type envelope struct {
	Manifest  string `json:"manifest"`
	Signature string `json:"signature"`
}

// Sign encodes m and its signature as the manifest file.
func Sign(m Manifest, key ed25519.PrivateKey) ([]byte, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{
		Manifest:  base64.StdEncoding.EncodeToString(body),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(signContext), body...))),
	})
}

// TrustedKeys returns the manifest keys this build trusts: PublicKey, then
// NextPublicKey if set. Without a valid PublicKey there are none.
func TrustedKeys() ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for i, s := range []string{PublicKey, NextPublicKey} {
		if s == "" && i > 0 {
			continue
		}
		key, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("this build has no update key")
		}
		if i == 0 || !slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(ed25519.PublicKey(key)) }) {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// Parse returns the manifest in raw if its signature matches any of keys.
func Parse(raw []byte, keys ...ed25519.PublicKey) (Manifest, error) {
	var m Manifest
	if len(keys) == 0 {
		return m, errors.New("invalid manifest public key")
	}
	for _, key := range keys {
		if len(key) != ed25519.PublicKeySize {
			return m, errors.New("invalid manifest public key")
		}
	}
	var e envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		return m, errors.New("invalid manifest")
	}
	body, err := base64.StdEncoding.DecodeString(e.Manifest)
	if err != nil {
		return m, errors.New("invalid manifest")
	}
	signature, err := base64.StdEncoding.DecodeString(e.Signature)
	signed := append([]byte(signContext), body...)
	if err != nil || !slices.ContainsFunc(keys, func(key ed25519.PublicKey) bool { return ed25519.Verify(key, signed, signature) }) {
		return m, errors.New("invalid manifest signature")
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return m, errors.New("invalid manifest")
	}
	return m, m.validate()
}

func (m Manifest) validate() error {
	if _, err := parseVersion(m.Version); err != nil {
		return err
	}
	for target, f := range m.Files {
		sum, err := hex.DecodeString(f.SHA256)
		if !fileName.MatchString(f.Name) || f.Size <= 0 || err != nil || len(sum) != sha256.Size {
			return fmt.Errorf("invalid file for %s", target)
		}
	}
	return nil
}

func parseVersion(s string) ([]int, error) {
	parts := strings.Split(s, ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid version %q", s)
		}
		out[i] = n
	}
	return out, nil
}

// Newer reports whether release a is later than installed version b, which
// may be a pre-release such as 0.6.0-beta1. Invalid versions are not.
func Newer(a, b string) bool {
	x, err := parseVersion(a)
	if err != nil {
		return false
	}
	base, pre, _ := strings.Cut(b, "-")
	y, err := parseVersion(base)
	if err != nil {
		return false
	}
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			return p > q
		}
	}
	return pre != ""
}

// Sources merges link sources with the built-in ones: http(s) only, no
// duplicates, link sources first so a link can route around a dead host.
func Sources(link []string) []string {
	all := append([]string(nil), link...)
	if ExtraSources != "" {
		all = append(all, strings.Split(ExtraSources, ",")...)
	}
	all = append(all, DefaultSource)
	seen := map[string]bool{}
	var out []string
	for _, s := range all {
		s = strings.TrimRight(strings.TrimSpace(s), "/")
		if seen[s] || !strings.HasPrefix(s, "https://") && !strings.HasPrefix(s, "http://") {
			continue
		}
		seen[s] = true
		if out = append(out, s); len(out) == maxSources {
			break
		}
	}
	return out
}

// Dial opens a connection; a nil Dial is a plain one.
type Dial = func(ctx context.Context, network, addr string) (net.Conn, error)

// Client fetches through the routes Dials returns, in order. It is called
// again on every step, since the routes change while the proxy runs.
type Client struct {
	// Keys are the trusted manifest keys; a manifest signed by any is valid.
	Keys    []ed25519.PublicKey
	Sources []string
	Dials   func() []Dial
}

// Offer is a newer release available for a target.
type Offer struct {
	Version string `json:"version"`
	File    File   `json:"file"`
	// Sources has the release, the quickest first.
	Sources []string `json:"-"`
}

// Check asks every source at once, since one may lag behind the others, and
// returns the newest release for target. A nil Offer means up to date.
func (c *Client) Check(ctx context.Context, current, target string) (*Offer, error) {
	type answer struct {
		source   string
		manifest Manifest
		err      error
	}
	answers := make(chan answer, len(c.Sources))
	var wg sync.WaitGroup
	for _, source := range c.Sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, err := c.manifest(ctx, source)
			answers <- answer{source, m, err}
		}()
	}
	wg.Wait()
	close(answers)

	var offer *Offer
	var failures []error
	reached := false
	for a := range answers {
		if a.err != nil {
			failures = append(failures, a.err)
			continue
		}
		reached = true
		file, ok := a.manifest.Files[target]
		if !ok || !Newer(a.manifest.Version, current) {
			continue
		}
		switch {
		case offer == nil || Newer(a.manifest.Version, offer.Version):
			offer = &Offer{Version: a.manifest.Version, File: file, Sources: []string{a.source}}
		case a.manifest.Version == offer.Version && file == offer.File:
			offer.Sources = append(offer.Sources, a.source)
		}
	}
	if !reached && len(failures) > 0 {
		return nil, errors.Join(failures...)
	}
	return offer, nil
}

func (c *Client) manifest(ctx context.Context, source string) (Manifest, error) {
	address := source + "/" + ManifestName
	var last error = errors.New("no route")
	for _, dial := range c.dials() {
		raw, err := fetchAll(ctx, dial, address)
		if err == nil {
			m, err := Parse(raw, c.Keys...)
			if err == nil {
				return m, nil
			}
			last = moreInformative(last, &manifestError{err})
			continue
		}
		var failed *url.Error
		if errors.As(err, &failed) {
			err = failed.Err
		}
		last = moreInformative(last, err)
		if ctx.Err() != nil {
			break
		}
	}
	return Manifest{}, fmt.Errorf("%s: %w", address, last)
}

func (c *Client) dials() []Dial {
	if c.Dials != nil {
		if d := c.Dials(); len(d) > 0 {
			return d
		}
	}
	return []Dial{nil}
}

// Download saves the offered file at dest. An earlier partial download is
// continued. The progress callback gets the bytes saved so far.
func (c *Client) Download(ctx context.Context, offer *Offer, dest string, progress func(done, total int64)) error {
	if len(offer.Sources) == 0 {
		return errors.New("no source")
	}
	// A file kept from an earlier run is not fetched again if it still matches.
	if f, err := os.Open(dest); err == nil {
		err = verify(f, offer.File)
		f.Close()
		if err == nil {
			if progress != nil {
				progress(offer.File.Size, offer.File.Size)
			}
			return nil
		}
	}
	part := dest + ".part"
	f, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	done, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	size := offer.File.Size
	if done > size {
		if err := f.Truncate(0); err != nil {
			return err
		}
		done = 0
	}
	if progress != nil {
		progress(done, size)
	}

	// fetch fills the file from the sources, (source, route) pairs in turn; a
	// pair stays while it brings data. used collects the sources that did.
	fetch := func(sources []string, used map[string]bool) error {
		turn, idle := 0, 0
		var last error
		for done < size {
			if err := ctx.Err(); err != nil {
				return err
			}
			dials := c.dials()
			pairs := len(sources) * len(dials)
			if idle >= maxIdleRounds*pairs {
				return fmt.Errorf("download failed: %w", last)
			}
			source := sources[turn%pairs%len(sources)]
			dial := dials[(turn%pairs)/len(sources)]
			base := done
			n, err := fetchChunk(ctx, dial, source+"/"+offer.File.Name, f, done, size, func(got int64) {
				if progress != nil {
					progress(base+got, size)
				}
			})
			done += n
			if n > 0 {
				used[source] = true
			}
			slow := errors.Is(err, errTooSlow)
			if n > 0 && !slow {
				idle = 0
			}
			if err != nil {
				last = moreInformative(last, err)
				if n == 0 || slow {
					idle++
					turn++
				}
			}
		}
		return nil
	}
	restart := func() error {
		done = 0
		if progress != nil {
			progress(0, size)
		}
		return f.Truncate(0)
	}

	resumed := done > 0
	used := make(map[string]bool)
	if err := fetch(offer.Sources, used); err != nil {
		return err
	}
	err = verify(f, offer.File)
	if err != nil {
		// A source may serve wrong bytes under a valid manifest. Bytes from
		// several sources are mixed, so each remaining source is tried alone.
		bad := map[string]bool{}
		// A resumed file may hold bytes from a source that is not in used.
		if len(used) == 1 && !resumed {
			for source := range used {
				bad[source] = true
			}
		}
		for _, source := range offer.Sources {
			if ctx.Err() != nil {
				err = ctx.Err()
				break
			}
			if bad[source] {
				continue
			}
			if rerr := restart(); rerr != nil {
				return rerr
			}
			if ferr := fetch([]string{source}, map[string]bool{}); ferr != nil {
				err = ferr
				continue
			}
			if err = verify(f, offer.File); err == nil {
				break
			}
		}
	}
	if err != nil {
		if errors.Is(err, errMismatch) {
			f.Close()
			os.Remove(part)
		}
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(part, dest)
}

// recheckTimeout bounds a re-check that runs before or during a download.
const recheckTimeout = 30 * time.Second

// refresh asks the manifests again and returns the release to download: the
// newest one, or offer when the check fails or finds nothing newer than
// current. A changed file drops the partial download at its destination.
func (c *Client) refresh(ctx context.Context, offer *Offer, current, target string, dest func(File) string) *Offer {
	ctx, cancel := context.WithTimeout(ctx, recheckTimeout)
	defer cancel()
	fresh, err := c.Check(ctx, current, target)
	if err != nil || fresh == nil {
		return offer
	}
	if fresh.File != offer.File {
		os.Remove(dest(fresh.File) + ".part")
	}
	return fresh
}

// DownloadFresh is Download for an offer that may be stale: the manifests are
// checked again first, since the offered file may be gone by the time the user
// asks, and when the file is still reported gone (404 or 410) they are checked
// once more. Each download attempt re-checks at most twice. It returns the
// offer it downloaded or last tried, which differs from offer when a newer
// release came out. dest gives the path for a file.
func (c *Client) DownloadFresh(ctx context.Context, offer *Offer, current, target string, dest func(File) string, progress func(done, total int64)) (*Offer, error) {
	used := c.refresh(ctx, offer, current, target, dest)
	err := c.Download(ctx, used, dest(used.File), progress)
	if err == nil || !isGone(err) || ctx.Err() != nil {
		return used, err
	}
	fresh := c.refresh(ctx, used, current, target, dest)
	if fresh.Version == used.Version && fresh.File == used.File {
		return used, err
	}
	return fresh, c.Download(ctx, fresh, dest(fresh.File), progress)
}

var errMismatch = errors.New("downloaded file does not match the manifest")

func verify(f *os.File, want File) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != strings.ToLower(want.SHA256) {
		return errMismatch
	}
	return nil
}

// open starts a GET on its own connection. Stalled reads end the request:
// the returned reader fails when no data comes for stallTimeout.
func open(ctx context.Context, dial Dial, address, byteRange string) (*http.Response, io.Reader, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	stall := time.AfterFunc(stallTimeout, cancel)
	stop := func() { stall.Stop(); cancel() }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		stop()
		return nil, nil, nil, err
	}
	if byteRange != "" {
		req.Header.Set("Range", byteRange)
	}
	transport := &http.Transport{DialContext: dial, DisableKeepAlives: true, TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}}}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		stop()
		return nil, nil, nil, err
	}
	stall.Reset(stallTimeout)
	body := &watched{r: resp.Body, stall: stall, start: time.Now()}
	return resp, body, func() { resp.Body.Close(); stop() }, nil
}

type watched struct {
	r     io.Reader
	stall *time.Timer
	start time.Time
	bytes int64
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n > 0 {
		w.stall.Reset(stallTimeout)
		w.bytes += int64(n)
	}
	if err == nil {
		if el := time.Since(w.start); el >= rateWindow {
			if w.bytes*int64(time.Second) < minRate*int64(el) {
				return n, errTooSlow
			}
			w.start, w.bytes = time.Now(), 0
		}
	}
	return n, err
}

// counter reports the bytes written so far.
type counter struct {
	w    io.Writer
	n    int64
	note func(int64)
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	if n > 0 && c.note != nil {
		c.note(c.n)
	}
	return n, err
}

func fetchAll(ctx context.Context, dial Dial, address string) ([]byte, error) {
	resp, body, closeBody, err := open(ctx, dial, address, "")
	if err != nil {
		return nil, err
	}
	defer closeBody()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxManifest+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxManifest {
		return nil, errors.New("manifest too large")
	}
	return raw, nil
}

// fetchChunk appends up to chunkSize bytes at offset and returns how many it
// wrote, also when it fails partway. note gets the bytes written so far after
// every read.
func fetchChunk(ctx context.Context, dial Dial, address string, f *os.File, offset, size int64, note func(int64)) (int64, error) {
	want := min(size-offset, chunkSize)
	resp, body, closeBody, err := open(ctx, dial, address, fmt.Sprintf("bytes=%d-%d", offset, offset+want-1))
	if err != nil {
		return 0, err
	}
	defer closeBody()
	switch resp.StatusCode {
	case http.StatusPartialContent:
		if !strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", offset)) {
			return 0, errors.New("unexpected range in response")
		}
	case http.StatusOK: // the server ignored Range
		if _, err := io.CopyN(io.Discard, body, offset); err != nil {
			return 0, err
		}
	default:
		return 0, &statusError{address, resp.Status, resp.StatusCode}
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	out := &counter{w: f, note: note}
	n, err := io.Copy(out, io.LimitReader(body, want))
	if err == nil && n < want {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
