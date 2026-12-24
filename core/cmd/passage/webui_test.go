package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// noClipboard is a Linux desktop without a clipboard tool.
type noClipboard struct{ fakePlatform }

func (*noClipboard) copyText(string) error { return errors.New("no clipboard tool") }
func (*noClipboard) copiesInPage()         {}
func (*noClipboard) linuxTexts()           {}

func webCall(t *testing.T, srv *httptest.Server, token, method string, arg any) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"token": token, "method": method, "arg": arg})
	res, err := http.Post(srv.URL+"/call", "text/plain", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestWebUI(t *testing.T) {
	a := newApp(t.TempDir(), "test", "", "en", &noClipboard{})
	a.settings.Running = false
	quits := make(chan struct{}, 1)
	ui := newWebUI(a, func() { quits <- struct{}{} })
	srv := httptest.NewServer(ui.handler())
	defer srv.Close()

	for _, query := range []string{"", "?t=", "?t=wrong"} {
		res, err := http.Get(srv.URL + "/" + query)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden || strings.Contains(string(body), ui.token) {
			t.Fatalf("%q: %d", query, res.StatusCode)
		}
	}
	res, err := http.Get(srv.URL + "/?t=" + ui.token)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(page), `window.passageToken="`+ui.token+`"`) ||
		res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal(res.StatusCode, res.Header)
	}
	if code, _ := webCall(t, srv, "wrong", "quit", nil); code != http.StatusForbidden || len(quits) != 0 {
		t.Fatal("call without the token:", code)
	}
	if code, _ := webCall(t, srv, ui.token, "saveMy", strings.Repeat("a", maxWebRequest)); code == 200 {
		t.Fatal("oversized request accepted")
	}

	// The window learns it is in a browser and gets the Linux wording.
	_, out := webCall(t, srv, ui.token, "init", nil)
	result := out["result"].(map[string]any)
	strs := result["strings"].(map[string]any)
	if result["web"] != true || result["run"] != ui.run || ui.run == "" || strs["autostart_help"] != texts["en"]["autostart_help_linux"] ||
		strs["folder_help"] != texts["en"]["folder_help_linux"] || strs["link_file_help"] != texts["en"]["link_file_help_linux"] {
		t.Fatal("init:", result["web"], strs["autostart_help"])
	}
	// The shared table is not changed.
	if texts["en"]["autostart_help"] == texts["en"]["autostart_help_linux"] || table("en")["autostart_help"] != texts["en"]["autostart_help"] {
		t.Fatal("Windows wording changed")
	}

	// Each launch link is handed to one page, and only a few wait.
	for range maxImports + 3 {
		ui.addImport("passage://x")
	}
	if _, out = webCall(t, srv, ui.token, "takeImport", nil); len(out["result"].([]any)) != maxImports {
		t.Fatal("imports:", out)
	}
	if _, out = webCall(t, srv, ui.token, "takeImport", nil); out["result"] != nil {
		t.Fatal("imports taken twice:", out)
	}

	// Without a clipboard tool the report goes back to the page.
	_, out = webCall(t, srv, ui.token, "report", false)
	if r, _ := out["result"].(map[string]any); r == nil || !strings.Contains(r["copy_text"].(string), `"os": "test"`) {
		t.Fatal("report:", out)
	}

	if _, out = webCall(t, srv, ui.token, "quit", nil); out["error"] != nil {
		t.Fatal(out)
	}
	<-quits
}

func TestReportWithClipboard(t *testing.T) {
	fake := &fakePlatform{}
	a := newApp(t.TempDir(), "test", "", "en", fake)
	res, err := a.copyReport("text", nil)
	if res != nil || err != nil || fake.copied != "text" {
		t.Fatal(res, err, fake.copied)
	}
	init, err := a.call("init", nil)
	out := init.(map[string]any)
	if err != nil || out["strings"].(tr)["autostart_help"] != texts["en"]["autostart_help"] || out["web"] != nil {
		t.Fatal("native window got the browser wording")
	}
}

func TestWindowOfTheBrowser(t *testing.T) {
	for _, part := range []string{
		`<section class="card hidden" id="quitCard">`,
		`<div id="stopped" class="hidden" role="alert">`,
		`call("takeImport")`,
		`if (i.run !== info.run) location.reload()`,
		`if (info.web) watchRestart()`,
		`info.web ? copyByHand(text, message) : fail(e)`,
		`r.copy_text`,
	} {
		if !strings.Contains(indexHTML, part) {
			t.Errorf("window misses %q", part)
		}
	}
}
