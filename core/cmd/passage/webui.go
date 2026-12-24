package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
)

const (
	maxWebRequest = 1 << 20
	maxImports    = 4
)

// webUI serves the window to a browser on loopback: it is the window of the
// Linux app, and of development builds elsewhere.
type webUI struct {
	app   *App
	token string
	run   string // tells the page that it talks to a restarted program
	quit  func()

	mu      sync.Mutex
	imports []string // links handed over at launch, taken by the next page
}

func newWebUI(a *App, quit func()) *webUI {
	return &webUI{app: a, token: randomHex(16), run: randomHex(8), quit: quit}
}

func (u *webUI) url(addr net.Addr) string { return fmt.Sprintf("http://%s/?t=%s", addr, u.token) }

// addImport queues a link for the next page, which asks before importing it.
func (u *webUI) addImport(link string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.imports) < maxImports {
		u.imports = append(u.imports, link)
	}
}

func (u *webUI) takeImports() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	links := u.imports
	u.imports = nil
	return links
}

func (u *webUI) valid(token string) bool {
	return subtle.ConstantTimeCompare([]byte(token), []byte(u.token)) == 1
}

func (u *webUI) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if !u.valid(r.URL.Query().Get("t")) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		fmt.Fprint(w, strings.Replace(indexHTML, "<head>", `<head><script>window.passageToken="`+u.token+`"</script>`, 1))
	})
	mux.HandleFunc("POST /call", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Token  string          `json:"token"`
			Method string          `json:"method"`
			Arg    json.RawMessage `json:"arg"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWebRequest)).Decode(&in) != nil || !u.valid(in.Token) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		res, err := u.call(in.Method, in.Arg)
		out := map[string]any{"result": res}
		if err != nil {
			out = map[string]any{"error": err.Error()}
		}
		json.NewEncoder(w).Encode(out)
		if in.Method == "quit" {
			u.quit() // the server finishes this answer before it stops
		}
	})
	return mux
}

// call adds what only the browser window needs to the app's calls.
func (u *webUI) call(method string, arg json.RawMessage) (any, error) {
	switch method {
	case "takeImport":
		return u.takeImports(), nil
	case "quit":
		return nil, nil
	}
	res, err := u.app.call(method, arg)
	if m, ok := res.(map[string]any); ok && method == "init" {
		m["web"], m["run"] = true, u.run
	}
	return res, err
}
