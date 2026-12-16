package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/mrgluek/passage/core/tunnel"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type release struct {
	key     ed25519.PublicKey
	offer   *Offer
	content []byte
	body    []byte
}

func newRelease(t *testing.T, version string, content []byte) release {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	file := File{Name: "app.apk", Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:])}
	body, err := Sign(Manifest{Version: version, Files: map[string]File{"arm64": file}}, private)
	if err != nil {
		t.Fatal(err)
	}
	return release{pub, &Offer{Version: version, File: file}, content, body}
}

func serve(t *testing.T, r release, wrap func(http.Handler) http.Handler) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/update.json", func(w http.ResponseWriter, _ *http.Request) { w.Write(r.body) })
	mux.HandleFunc("/app.apk", func(w http.ResponseWriter, req *http.Request) {
		http.ServeContent(w, req, "app.apk", time.Time{}, bytes.NewReader(r.content))
	})
	var h http.Handler = mux
	if wrap != nil {
		h = wrap(mux)
	}
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s.URL
}

func TestParseRejectsTampering(t *testing.T) {
	r := newRelease(t, "1.2.0", []byte("x"))
	if _, err := Parse(r.body, r.key); err != nil {
		t.Fatal(err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := Parse(r.body, other); err == nil {
		t.Fatal("accepted another key")
	}
	if _, err := Parse(bytes.Replace(r.body, []byte(`"manifest":"e`), []byte(`"manifest":"f`), 1), r.key); err == nil {
		t.Fatal("accepted a changed manifest")
	}
}

func TestSignRejectsUnsafeName(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(nil)
	f := File{Name: "../app.apk", Size: 1, SHA256: strings.Repeat("0", 64)}
	if _, err := Sign(Manifest{Version: "1.0.0", Files: map[string]File{"arm64": f}}, private); err == nil {
		t.Fatal("accepted a path as a file name")
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.10.0", "0.9.9", true}, {"0.6.0", "0.6.0", false}, {"0.6", "0.6.0", false},
		{"0.6.0.1", "0.6.0", true}, {"0.5.9", "0.6.0", false}, {"bad", "0.6.0", false}, {"1.0.0", "bad", false},
		{"0.6.0", "0.6.0-beta1", true}, {"0.5.0", "0.6.0-beta1", false}, {"0.7.0-beta1", "0.6.0", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestSources(t *testing.T) {
	ExtraSources = "https://b.example.org/repo/, ftp://c.example.org"
	defer func() { ExtraSources = "" }()
	got := Sources([]string{"https://a.example.org/", "https://b.example.org/repo"})
	want := "https://a.example.org https://b.example.org/repo " + DefaultSource
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v", got)
	}
}

// A manifest with more targets than a client knows (x86_64, a future one) is
// accepted, and each client gets the file of its own target.
func TestCheckExtraTargets(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	file := func(name string) File {
		sum := sha256.Sum256([]byte(name))
		return File{Name: name, Size: int64(len(name)), SHA256: hex.EncodeToString(sum[:])}
	}
	body, err := Sign(Manifest{Version: "1.2.0", Files: map[string]File{
		"arm64": file("a-arm64.apk"), "x86_64": file("a-x86_64.apk"), "riscv64": file("a-riscv64.apk"),
	}}, private)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body) }))
	defer srv.Close()
	c := &Client{Keys: []ed25519.PublicKey{pub}, Sources: []string{srv.URL}}
	for target, want := range map[string]string{"arm64": "a-arm64.apk", "x86_64": "a-x86_64.apk", "armv7": ""} {
		offer, err := c.Check(context.Background(), "1.1.0", target)
		if err != nil {
			t.Fatal(target, err)
		}
		if (want == "") != (offer == nil) || (offer != nil && offer.File.Name != want) {
			t.Fatalf("%s: offer %+v, want %q", target, offer, want)
		}
	}
}

func TestCheck(t *testing.T) {
	r := newRelease(t, "1.2.0", []byte("x"))
	dead := "http://127.0.0.1:1"
	c := &Client{Keys: []ed25519.PublicKey{r.key}, Sources: []string{dead, serve(t, r, nil)}}
	offer, err := c.Check(context.Background(), "1.1.0", "arm64")
	if err != nil || offer == nil || offer.Version != "1.2.0" || len(offer.Sources) != 1 {
		t.Fatalf("offer %+v, err %v", offer, err)
	}
	if offer, err := c.Check(context.Background(), "1.2.0", "arm64"); offer != nil || err != nil {
		t.Fatalf("same version: %+v, %v", offer, err)
	}
	if offer, err := c.Check(context.Background(), "1.1.0", "armv7"); offer != nil || err != nil {
		t.Fatalf("other target: %+v, %v", offer, err)
	}
	c.Sources = []string{dead}
	if _, err := c.Check(context.Background(), "1.1.0", "arm64"); err == nil {
		t.Fatal("no error with no source reached")
	}
}

func TestCheckReportsEverySource(t *testing.T) {
	r := newRelease(t, "1.2.0", []byte("x"))
	other, _, _ := ed25519.GenerateKey(nil)
	good := serve(t, r, nil)
	missing := httptest.NewServer(http.NotFoundHandler())
	defer missing.Close()
	c := &Client{Keys: []ed25519.PublicKey{other}, Sources: []string{good, missing.URL}}
	_, err := c.Check(context.Background(), "1.1.0", "arm64")
	if err == nil || !strings.Contains(err.Error(), "signature") || !strings.Contains(err.Error(), "404") {
		t.Fatal(err)
	}
}

func TestCheckRejectsForeignManifest(t *testing.T) {
	r := newRelease(t, "1.2.0", []byte("x"))
	other, _, _ := ed25519.GenerateKey(nil)
	c := &Client{Keys: []ed25519.PublicKey{other}, Sources: []string{serve(t, r, nil)}}
	if offer, err := c.Check(context.Background(), "1.1.0", "arm64"); err == nil || offer != nil {
		t.Fatalf("offer %+v, err %v", offer, err)
	}
}

func TestCheckUsesNextRoute(t *testing.T) {
	r := newRelease(t, "1.2.0", []byte("x"))
	var plain net.Dialer
	broken := func(context.Context, string, string) (net.Conn, error) { return nil, fmt.Errorf("filtered") }
	c := &Client{Keys: []ed25519.PublicKey{r.key}, Sources: []string{serve(t, r, nil)}, Dials: func() []Dial { return []Dial{broken, plain.DialContext} }}
	if offer, err := c.Check(context.Background(), "1.1.0", "arm64"); err != nil || offer == nil {
		t.Fatalf("offer %+v, err %v", offer, err)
	}
}

func content(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 31 >> 3)
	}
	return b
}

func TestDownloadSpansChunks(t *testing.T) {
	r := newRelease(t, "1.2.0", content(chunkSize*2+123))
	r.offer.Sources = []string{serve(t, r, nil)}
	dest := filepath.Join(t.TempDir(), "app.apk")
	var last int64
	c := &Client{Keys: []ed25519.PublicKey{r.key}}
	if err := c.Download(context.Background(), r.offer, dest, func(done, _ int64) { last = done }); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, r.content) || last != int64(len(r.content)) {
		t.Fatalf("got %d bytes, progress %d", len(got), last)
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatal("partial file left behind")
	}
}

// Every response breaks partway.
func TestDownloadResumesAfterCuts(t *testing.T) {
	r := newRelease(t, "1.2.0", content(200_000))
	var requests atomic.Int32
	r.offer.Sources = []string{serve(t, r, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			requests.Add(1)
			next.ServeHTTP(&cutWriter{w, 50_000}, req)
		})
	})}
	dest := filepath.Join(t.TempDir(), "app.apk")
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, r.content) {
		t.Fatal("wrong content")
	}
	if requests.Load() < 4 {
		t.Fatalf("%d requests", requests.Load())
	}
}

type cutWriter struct {
	http.ResponseWriter
	left int
}

func (w *cutWriter) Write(p []byte) (int, error) {
	if w.left <= 0 {
		panic(http.ErrAbortHandler)
	}
	if len(p) > w.left {
		p = p[:w.left]
	}
	w.left -= len(p)
	n, err := w.ResponseWriter.Write(p)
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
	return n, err
}

func TestDownloadContinuesPartialFile(t *testing.T) {
	r := newRelease(t, "1.2.0", content(100_000))
	var firstRange atomic.Value
	r.offer.Sources = []string{serve(t, r, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			firstRange.CompareAndSwap(nil, req.Header.Get("Range"))
			next.ServeHTTP(w, req)
		})
	})}
	dest := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(dest+".part", r.content[:40_000], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil); err != nil {
		t.Fatal(err)
	}
	if got := firstRange.Load(); got != "bytes=40000-99999" {
		t.Fatalf("range %v", got)
	}
}

func TestDownloadRejectsWrongContent(t *testing.T) {
	r := newRelease(t, "1.2.0", content(1000))
	bad := r
	bad.content = content(1000)
	bad.content[10]++
	r.offer.Sources = []string{serve(t, bad, nil)}
	dest := filepath.Join(t.TempDir(), "app.apk")
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil); err == nil {
		t.Fatal("accepted wrong content")
	}
	for _, p := range []string{dest, dest + ".part"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s stayed", p)
		}
	}
}

func TestDownloadMovesPastWrongBytes(t *testing.T) {
	r := newRelease(t, "1.2.0", content(chunkSize+500))
	bad := r
	bad.content = content(chunkSize + 500)
	bad.content[10]++
	r.offer.Sources = []string{serve(t, bad, nil), serve(t, r, nil)}
	dest := filepath.Join(t.TempDir(), "app.apk")
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, r.content) {
		t.Fatal("saved the wrong bytes")
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatal("partial file left behind")
	}
}

func TestDownloadResumedFileDoesNotBlameTheOnlySource(t *testing.T) {
	r := newRelease(t, "1.2.0", content(chunkSize+500))
	bad := r
	bad.content = content(chunkSize + 500)
	bad.content[10]++
	dest := filepath.Join(t.TempDir(), "app.apk")
	// An earlier run left a bad first chunk from a source that is gone.
	if err := os.WriteFile(dest+".part", bad.content[:chunkSize], 0o600); err != nil {
		t.Fatal(err)
	}
	r.offer.Sources = []string{serve(t, r, nil)}
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil); err != nil {
		t.Fatalf("the honest source was blamed for a bad prefix: %v", err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, r.content) {
		t.Fatal("saved the wrong bytes")
	}
}

func TestDownloadMovesToNextSource(t *testing.T) {
	r := newRelease(t, "1.2.0", content(1000))
	r.offer.Sources = []string{"http://127.0.0.1:1", serve(t, r, nil)}
	dest := filepath.Join(t.TempDir(), "app.apk")
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadGivesUp(t *testing.T) {
	r := newRelease(t, "1.2.0", content(1000))
	r.offer.Sources = []string{"http://127.0.0.1:1"}
	dest := filepath.Join(t.TempDir(), "app.apk")
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil); err == nil {
		t.Fatal("no error")
	}
}

func TestDownloadCancel(t *testing.T) {
	r := newRelease(t, "1.2.0", content(1000))
	r.offer.Sources = []string{serve(t, r, nil)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dest := filepath.Join(t.TempDir(), "app.apk")
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(ctx, r.offer, dest, nil); err == nil {
		t.Fatal("no error")
	}
}

func TestCheckPicksNewestSource(t *testing.T) {
	sum := sha256.Sum256([]byte("y"))
	file := File{Name: "app.apk", Size: 1, SHA256: hex.EncodeToString(sum[:])}
	pub, private, _ := ed25519.GenerateKey(nil)
	sign := func(version string) release {
		body, err := Sign(Manifest{Version: version, Files: map[string]File{"arm64": file}}, private)
		if err != nil {
			t.Fatal(err)
		}
		return release{key: pub, body: body}
	}
	c := &Client{Keys: []ed25519.PublicKey{pub}, Sources: []string{serve(t, sign("1.1.0"), nil), serve(t, sign("1.3.0"), nil)}}
	offer, err := c.Check(context.Background(), "1.0.0", "arm64")
	if err != nil || offer == nil || offer.Version != "1.3.0" {
		t.Fatalf("offer %+v, err %v", offer, err)
	}
}

func TestParseRejectsInvalidKeyLength(t *testing.T) {
	r := newRelease(t, "1.2.0", []byte("x"))
	for _, n := range []int{0, 1, ed25519.PublicKeySize - 1, ed25519.PublicKeySize + 1} {
		if _, err := Parse(r.body, make(ed25519.PublicKey, n)); err == nil {
			t.Fatalf("accepted key length %d", n)
		}
	}
}

func TestDownloadWrongBytesEverywhereBoundsRequests(t *testing.T) {
	r := newRelease(t, "1.2.0", content(1000))
	bad := r
	bad.content = content(1000)
	bad.content[10]++
	var n atomic.Int32
	count := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			n.Add(1)
			h.ServeHTTP(w, req)
		})
	}
	const sources = 4
	for i := 0; i < sources; i++ {
		r.offer.Sources = append(r.offer.Sources, serve(t, bad, count))
	}
	dest := filepath.Join(t.TempDir(), "app.apk")
	err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil)
	if !errors.Is(err, errMismatch) {
		t.Fatalf("err = %v", err)
	}
	if got := n.Load(); got > 2*sources {
		t.Fatalf("%d requests for %d sources", got, sources)
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatal("bad partial file stayed")
	}
}

func TestDownloadCancelDuringRetryReportsCancel(t *testing.T) {
	r := newRelease(t, "1.2.0", content(1000))
	bad := r
	bad.content = content(1000)
	bad.content[10]++
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var n atomic.Int32
	trip := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			h.ServeHTTP(w, req)
			if n.Add(1) == 1 {
				cancel() // after the first source served its wrong bytes in full
			}
		})
	}
	r.offer.Sources = []string{serve(t, bad, trip), serve(t, bad, trip), serve(t, bad, trip)}
	dest := filepath.Join(t.TempDir(), "app.apk")
	err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(ctx, r.offer, dest, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestRefusalSurvivesLaterFailures(t *testing.T) {
	r := newRelease(t, "1.2.0", content(1000))
	refused := func(context.Context, string, string) (net.Conn, error) { return nil, tunnel.ErrDestinationRefused }
	timeout := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("timeout") }
	c := &Client{Keys: []ed25519.PublicKey{r.key}, Sources: []string{"http://update.example.org"}, Dials: func() []Dial { return []Dial{refused, timeout} }}
	if _, err := c.Check(context.Background(), "1.1.0", "arm64"); !errors.Is(err, tunnel.ErrDestinationRefused) {
		t.Fatalf("check: %v", err)
	}
	r.offer.Sources = []string{"http://update.example.org"}
	err := c.Download(context.Background(), r.offer, filepath.Join(t.TempDir(), "app.apk"), nil)
	if !errors.Is(err, tunnel.ErrDestinationRefused) {
		t.Fatalf("download: %v", err)
	}
}

func TestSignatureErrorSurvivesEarlierRefusal(t *testing.T) {
	r, other := newRelease(t, "1.2.0", content(10)), newRelease(t, "1.2.0", content(10))
	source := serve(t, r, nil)
	refused := func(context.Context, string, string) (net.Conn, error) { return nil, tunnel.ErrDestinationRefused }
	plain := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	timeout := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("timeout") }
	for _, dials := range [][]Dial{{refused, plain}, {refused, plain, timeout}} {
		c := &Client{Keys: []ed25519.PublicKey{other.key}, Sources: []string{source}, Dials: func() []Dial { return dials }}
		_, err := c.Check(context.Background(), "1.1.0", "arm64")
		if !IsManifestError(err) || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("%d ways: %v", len(dials), err)
		}
	}
}

func signedBy(t *testing.T, version string, key ed25519.PrivateKey) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(version))
	file := File{Name: "app.apk", Size: 1, SHA256: hex.EncodeToString(sum[:])}
	body, err := Sign(Manifest{Version: version, Files: map[string]File{"arm64": file}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestParseAcceptsEitherTrustedKey(t *testing.T) {
	currentPub, current, _ := ed25519.GenerateKey(nil)
	nextPub, next, _ := ed25519.GenerateKey(nil)
	_, unknown, _ := ed25519.GenerateKey(nil)
	keys := []ed25519.PublicKey{currentPub, nextPub}
	for name, signer := range map[string]ed25519.PrivateKey{"current": current, "next": next} {
		if _, err := Parse(signedBy(t, "1.0.0", signer), keys...); err != nil {
			t.Fatalf("manifest signed by %s key: %v", name, err)
		}
	}
	if _, err := Parse(signedBy(t, "1.0.0", unknown), keys...); err == nil {
		t.Fatal("accepted a manifest signed by an unknown key")
	}
	// The release signed before the list existed still verifies.
	if _, err := Parse(signedBy(t, "0.9.12", current), currentPub); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(signedBy(t, "0.9.12", current), keys...); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(signedBy(t, "1.0.0", current)); err == nil {
		t.Fatal("accepted a manifest with no keys")
	}
	if _, err := Parse(signedBy(t, "1.0.0", current), currentPub, make(ed25519.PublicKey, 5)); err == nil {
		t.Fatal("accepted a malformed key in the list")
	}
}

func TestClientTrustsEveryKey(t *testing.T) {
	currentPub, _, _ := ed25519.GenerateKey(nil)
	nextPub, next, _ := ed25519.GenerateKey(nil)
	r := release{body: signedBy(t, "9.0.0", next), content: []byte("x")}
	c := &Client{Keys: []ed25519.PublicKey{currentPub, nextPub}, Sources: []string{serve(t, r, nil)}}
	offer, err := c.Check(context.Background(), "1.0.0", "arm64")
	if err != nil || offer == nil || offer.Version != "9.0.0" {
		t.Fatalf("offer %v, err %v", offer, err)
	}
	c.Keys = []ed25519.PublicKey{currentPub}
	if _, err := c.Check(context.Background(), "1.0.0", "arm64"); err == nil || !IsManifestError(err) {
		t.Fatal("a manifest of a key outside the list was accepted")
	}
}

func TestTrustedKeys(t *testing.T) {
	defer func(a, b string) { PublicKey, NextPublicKey = a, b }(PublicKey, NextPublicKey)
	a, _, _ := ed25519.GenerateKey(nil)
	b, _, _ := ed25519.GenerateKey(nil)
	enc := base64.RawURLEncoding.EncodeToString
	cases := []struct {
		current, next string
		want          int
		fail          bool
	}{
		{"", "", 0, true},
		{"junk", "", 0, true},
		{enc(a), "", 1, false},
		{enc(a), enc(b), 2, false},
		{enc(a), enc(a), 1, false},
		{enc(a), "junk", 0, true},
		{"", enc(b), 0, true},
	}
	for _, c := range cases {
		PublicKey, NextPublicKey = c.current, c.next
		keys, err := TrustedKeys()
		if (err != nil) != c.fail || len(keys) != c.want {
			t.Fatalf("%q %q: %d keys, err %v", c.current, c.next, len(keys), err)
		}
	}
}

// moving is a server whose release can change while clients hold an offer.
type moving struct {
	t        *testing.T
	private  ed25519.PrivateKey
	public   ed25519.PublicKey
	manifest atomic.Value // []byte
	files    atomic.Value // map[string][]byte
	hits     atomic.Int32
	url      string
}

func newMoving(t *testing.T) *moving {
	t.Helper()
	m := &moving{t: t}
	var err error
	if m.public, m.private, err = ed25519.GenerateKey(nil); err != nil {
		t.Fatal(err)
	}
	m.files.Store(map[string][]byte{})
	mux := http.NewServeMux()
	mux.HandleFunc("/update.json", func(w http.ResponseWriter, _ *http.Request) {
		m.hits.Add(1)
		w.Write(m.manifest.Load().([]byte))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		name := strings.TrimPrefix(req.URL.Path, "/")
		content, ok := m.files.Load().(map[string][]byte)[name]
		if !ok {
			http.NotFound(w, req)
			return
		}
		http.ServeContent(w, req, name, time.Time{}, bytes.NewReader(content))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	m.url = s.URL
	return m
}

// publish serves version with its file and returns the offer; only the files
// named in keep stay from before.
func (m *moving) publish(version string, content []byte, keep ...string) *Offer {
	m.t.Helper()
	sum := sha256.Sum256(content)
	name := "app-" + version + ".apk"
	file := File{Name: name, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:])}
	body, err := Sign(Manifest{Version: version, Files: map[string]File{"arm64": file}}, m.private)
	if err != nil {
		m.t.Fatal(err)
	}
	old := m.files.Load().(map[string][]byte)
	files := map[string][]byte{name: content}
	for _, k := range keep {
		files[k] = old[k]
	}
	m.files.Store(files)
	m.manifest.Store(body)
	return &Offer{Version: version, File: file, Sources: []string{m.url}}
}

func (m *moving) client() *Client {
	return &Client{Keys: []ed25519.PublicKey{m.public}, Sources: []string{m.url}}
}

func destIn(dir string) func(File) string {
	return func(f File) string { return filepath.Join(dir, f.SHA256+".apk") }
}

func TestDownloadFreshReplacesStaleOffer(t *testing.T) {
	m := newMoving(t)
	stale := m.publish("0.9.14", bytes.Repeat([]byte("a"), 3000))
	c := m.client()
	offer, err := c.Check(context.Background(), "0.9.10", "arm64")
	if err != nil || offer == nil || offer.Version != "0.9.14" {
		t.Fatal(offer, err)
	}
	fresh := m.publish("0.9.15", bytes.Repeat([]byte("b"), 4000)) // 0.9.14's file is gone
	dir := t.TempDir()
	if err := c.Download(context.Background(), stale, destIn(dir)(stale.File), nil); err == nil || !isGone(err) {
		t.Fatalf("plain download of the stale offer: %v", err)
	}
	got, err := c.DownloadFresh(context.Background(), offer, "0.9.10", "arm64", destIn(dir), nil)
	if err != nil || got.Version != "0.9.15" || got.File != fresh.File {
		t.Fatal(got, err)
	}
	if b, err := os.ReadFile(destIn(dir)(fresh.File)); err != nil || len(b) != 4000 {
		t.Fatal(len(b), err)
	}
}

func TestDownloadFreshRechecksAfterNotFound(t *testing.T) {
	m := newMoving(t)
	old := m.publish("0.9.14", bytes.Repeat([]byte("a"), 3000))
	c := m.client()
	var once atomic.Bool
	// Pre-check sees 0.9.14, the switch happens when the file is requested.
	c.Dials = func() []Dial {
		return []Dial{func(ctx context.Context, network, addr string) (net.Conn, error) {
			if m.hits.Load() >= 1 && !once.Swap(true) {
				m.publish("0.9.15", bytes.Repeat([]byte("b"), 4000))
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
	}
	dir := t.TempDir()
	got, err := c.DownloadFresh(context.Background(), old, "0.9.10", "arm64", destIn(dir), nil)
	if err != nil || got.Version != "0.9.15" {
		t.Fatal(got, err)
	}
	if hits := m.hits.Load(); hits != 2 {
		t.Fatalf("%d manifest requests, want a pre-check and one re-check", hits)
	}
}

func TestDownloadFreshStopsAfterOneRecheck(t *testing.T) {
	m := newMoving(t)
	offer := m.publish("0.9.14", bytes.Repeat([]byte("a"), 3000))
	m.files.Store(map[string][]byte{}) // the manifest stays, the file is never there
	c := m.client()
	got, err := c.DownloadFresh(context.Background(), offer, "0.9.10", "arm64", destIn(t.TempDir()), nil)
	if err == nil || !isGone(err) || got.Version != "0.9.14" {
		t.Fatal(got, err)
	}
	if hits := m.hits.Load(); hits != 2 {
		t.Fatalf("%d manifest requests, want 2 (pre-check and one re-check)", hits)
	}
}

func TestDownloadFreshKeepsOfferWhenCheckFails(t *testing.T) {
	m := newMoving(t)
	content := bytes.Repeat([]byte("a"), 2000)
	offer := m.publish("0.9.14", content)
	c := m.client()
	c.Sources = []string{m.url, "http://127.0.0.1:1"}
	offer.Sources = []string{m.url}
	m.manifest.Store([]byte("garbage")) // every manifest is unusable; the file is there
	got, err := c.DownloadFresh(context.Background(), offer, "0.9.10", "arm64", destIn(t.TempDir()), nil)
	if err != nil || got.Version != "0.9.14" {
		t.Fatal(got, err)
	}
}

func fastFloor(t *testing.T) {
	t.Helper()
	oldRate, oldWindow := minRate, rateWindow
	minRate, rateWindow = 4<<10, 300*time.Millisecond
	t.Cleanup(func() { minRate, rateWindow = oldRate, oldWindow })
}

// trickle sends a few bytes a second and honours Range like the real file.
func trickle(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/app.apk" {
			next.ServeHTTP(w, req)
			return
		}
		w.Header().Set("Content-Length", "1000000")
		w.WriteHeader(http.StatusOK)
		for {
			select {
			case <-req.Context().Done():
				return
			case <-time.After(40 * time.Millisecond):
			}
			if _, err := w.Write([]byte{0}); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	})
}

func TestDownloadTrickleRotatesToNextSource(t *testing.T) {
	fastFloor(t)
	r := newRelease(t, "1.2.0", content(chunkSize+5000))
	r.offer.Sources = []string{serve(t, r, trickle), serve(t, r, nil)}
	dest := filepath.Join(t.TempDir(), "app.apk")
	start := time.Now()
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, r.content) {
		t.Fatal("wrong content")
	}
}

func TestDownloadTrickleFailsWithinBound(t *testing.T) {
	fastFloor(t)
	r := newRelease(t, "1.2.0", content(chunkSize+5000))
	r.offer.Sources = []string{serve(t, r, trickle)}
	dest := filepath.Join(t.TempDir(), "app.apk")
	start := time.Now()
	err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil)
	if !errors.Is(err, errTooSlow) {
		t.Fatalf("error %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestDownloadAtNormalSpeedPassesTheFloor(t *testing.T) {
	fastFloor(t)
	r := newRelease(t, "1.2.0", content(2*chunkSize+7))
	r.offer.Sources = []string{serve(t, r, nil)}
	dest := filepath.Join(t.TempDir(), "app.apk")
	if err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, r.content) {
		t.Fatal("wrong content")
	}
}

// A trickle keeps the partial bytes, and a later download resumes after them.
func TestDownloadResumesAfterTrickleAbort(t *testing.T) {
	fastFloor(t)
	r := newRelease(t, "1.2.0", content(100_000))
	r.offer.Sources = []string{serve(t, r, trickle)}
	dest := filepath.Join(t.TempDir(), "app.apk")
	c := &Client{Keys: []ed25519.PublicKey{r.key}}
	if err := c.Download(context.Background(), r.offer, dest, nil); err == nil {
		t.Fatal("no error")
	}
	st, err := os.Stat(dest + ".part")
	if err != nil || st.Size() == 0 || st.Size() >= 100_000 {
		t.Fatalf("partial file %v %v", st, err)
	}
	// Resume with the trickled bytes replaced by the true prefix.
	if err := os.WriteFile(dest+".part", r.content[:st.Size()], 0o600); err != nil {
		t.Fatal(err)
	}
	r.offer.Sources = []string{serve(t, r, nil)}
	if err := c.Download(context.Background(), r.offer, dest, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, r.content) {
		t.Fatal("wrong content")
	}
}

func TestDownloadReportsProgressOnEveryRead(t *testing.T) {
	r := newRelease(t, "1.2.0", content(chunkSize/2))
	r.offer.Sources = []string{serve(t, r, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(&cutWriter{w, chunkSize}, req)
		})
	})}
	var calls int
	var last int64
	dest := filepath.Join(t.TempDir(), "app.apk")
	err := (&Client{Keys: []ed25519.PublicKey{r.key}}).Download(context.Background(), r.offer, dest, func(done, _ int64) {
		if done < last {
			t.Errorf("progress went back: %d after %d", done, last)
		}
		last = done
		calls++
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls < 4 || last != int64(len(r.content)) {
		t.Fatalf("%d calls, last %d", calls, last)
	}
}
