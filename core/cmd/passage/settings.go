package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/mrgluek/passage/core/internal/stale"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/tunnel"
)

const (
	iniName  = "passage.ini"
	linkName = "link.txt"
	dataName = "data" // router state, iroh and WebView2 files
	host     = "127.0.0.1"
	// Below the ephemeral ranges of Linux (32768+) and Windows (49152+): a
	// client retrying a stopped proxy can't get the port as its source port.
	minPort = 20000
	maxPort = 32768 // exclusive
)

// Settings is what passage.ini keeps. The link is in link.txt.
type Settings struct {
	Port              int
	User              string
	Pass              string
	WhatsApp          bool
	WhatsAppChatPort  int
	WhatsAppMediaPort int
	Auth              bool
	SmartOff          bool     // smart strategies off
	OwnSites          []string // the user's own sites (tunnel.Config.OwnSites)
	Mode              string
	My                string
	Running           bool
	AutoUpdate        bool
	NextUpdate        time.Time
	DismissedUpdate   string
	// AutoInstall downloads and installs updates while the computer is idle;
	// it works only with AutoUpdate on.
	AutoInstall bool
	// SeenUpdate is the newest version offered, first at SeenAt.
	SeenUpdate string
	SeenAt     time.Time
	// PendingUpdate is the version being installed, until it has run.
	PendingUpdate string
	PendingSilent bool
	// FailedUpdates did not start (comma-separated): not installed by itself again.
	FailedUpdates string
	// UpdateNote is shown until closed: "updated:<version>" or "failed:<version>".
	UpdateNote string
	// Watch is what the update reminder remembers across restarts.
	Watch stale.Update
	// AutostartDismissed hides the home screen offer to start at sign-in.
	AutostartDismissed bool
	RoutesNotice       string
	// AppSeen is set once a chat app has sent traffic through the proxy.
	AppSeen bool
	// Lang is "en" or "ru" when chosen in the settings; empty follows the system.
	Lang string
	// BrowserPort is the loopback port of the browser listener; it stays the
	// same so the auto-config address does not change.
	BrowserPort int
	// SystemPAC is the wish to use Passage in the system proxy settings
	// (Windows, macOS, GNOME, KDE); SysBackup is kept while the system
	// address is ours.
	SystemPAC bool
	// BrowserConfirmed: the user said the browser is set up by hand.
	BrowserConfirmed bool
	SysBackup        sysBackup
	// SysPending: system proxy settings were being written; a start that
	// finds it set looks for what an interrupted write left.
	SysPending bool
	// Edits are local changes to the link's routes, by route ID.
	Edits map[string]tunnel.RouteEdit
	// StoreLost: the sealed private files could not be opened (key lost);
	// the window asks for the link again until it is imported.
	StoreLost bool
	// legacyPass: passage.ini still held the password (older versions).
	legacyPass bool
	// plainPass keeps pass= in passage.ini because sealing it failed.
	plainPass bool
}

func defaultSettings() Settings {
	s := Settings{Auth: true, Mode: tunnel.ModeAuto, Running: true, AutoUpdate: true}
	s.newAccess()
	return s
}

// newAccess picks a new port, username and password; apps set up with the
// old ones must be updated.
func (s *Settings) newAccess() {
	n, _ := rand.Int(rand.Reader, big.NewInt(maxPort-minPort))
	s.Port = minPort + int(n.Int64())
	for s.Port == s.WhatsAppChatPort || s.Port == s.WhatsAppMediaPort || s.Port == s.BrowserPort {
		s.Port = minPort + (s.Port-minPort+1)%(maxPort-minPort)
	}
	s.User = randomHex(4)
	s.Pass = randomHex(16)
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s Settings) listen() string { return fmt.Sprintf("%s:%d", host, s.Port) }

// proxyLink is the proxy as a tg://socks link, which some apps take in
// their proxy settings.
func (s Settings) proxyLink(scheme string) string {
	creds := ""
	if s.Auth {
		creds = "&user=" + s.User + "&pass=" + s.Pass
	}
	return fmt.Sprintf("%s?server=%s&port=%d%s", scheme, host, s.Port, creds)
}

// socksURL is the proxy as a socks5:// URL, which desktop apps take in
// their proxy settings.
func (s Settings) socksURL() string {
	creds := ""
	if s.Auth {
		creds = s.User + ":" + s.Pass + "@"
	}
	return fmt.Sprintf("socks5://%s%s:%d", creds, host, s.Port)
}

// veltaLink is the proxy as a velta://proxy/2 link (see Velta's SOCKS5 proxy
// link format): the user, password and label are unpadded base32.
func (s Settings) veltaLink() string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	link := fmt.Sprintf("velta://proxy/2/%s/%d", host, s.Port)
	if s.Auth && s.User != "" {
		link += "/U/" + enc.EncodeToString([]byte(s.User))
		if s.Pass != "" {
			link += "/W/" + enc.EncodeToString([]byte(s.Pass))
		}
	}
	return link + "/N/" + enc.EncodeToString([]byte("Passage"))
}

// loadSettings reads passage.ini; missing keys keep their defaults, and a
// missing port or credentials get new ones.
func loadSettings(path string) (Settings, bool, error) {
	s := Settings{Auth: true, Mode: tunnel.ModeAuto, Running: true, AutoUpdate: true}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return defaultSettings(), false, nil
	}
	if err != nil {
		return defaultSettings(), false, err
	}
	defer f.Close()
	sawAppSeen := false
	win := -1 // index of the unnamed (Windows) service in the backup
	winBackup := func() *serviceBackup {
		if win < 0 {
			win = len(s.SysBackup.Services)
			s.SysBackup.Services = append(s.SysBackup.Services, serviceBackup{})
		}
		return &s.SysBackup.Services[win]
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20) // own_sites is one long line
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == ';' || line[0] == '#' || line[0] == '[' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if id, ok := strings.CutPrefix(k, "route."); ok && links.ValidID(id) {
			if e, ok := parseRouteEdit(v); ok {
				if s.Edits == nil {
					s.Edits = map[string]tunnel.RouteEdit{}
				}
				s.Edits[id] = e
			}
			continue
		}
		switch k {
		case "port":
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 {
				s.Port = n
			}
		case "user":
			s.User = v
		case "pass":
			s.Pass, s.legacyPass = v, v != ""
		case "store_lost":
			s.StoreLost = v == "true" || v == "1"
		case "whatsapp":
			s.WhatsApp = v == "true" || v == "1"
		case "whatsapp_chat_port":
			s.WhatsAppChatPort, _ = strconv.Atoi(v)
		case "whatsapp_media_port":
			s.WhatsAppMediaPort, _ = strconv.Atoi(v)
		case "auth":
			s.Auth = v != "false" && v != "0"
		case "smart_off":
			s.SmartOff = v == "true" || v == "1"
		case "own_sites":
			s.OwnSites = tunnel.CleanOwnSites(strings.Split(v, ","))
		case "mode":
			s.Mode = v
		case "my_route":
			s.My = v
		case "auto_update":
			s.AutoUpdate = v != "false" && v != "0"
		case "routes_notice":
			s.RoutesNotice = v
		case "next_update":
			s.NextUpdate, _ = time.Parse(time.RFC3339, v)
		case "auto_install":
			s.AutoInstall = v == "true" || v == "1"
		case "update_seen":
			s.SeenUpdate = v
		case "update_seen_at":
			s.SeenAt, _ = time.Parse(time.RFC3339, v)
		case "update_pending":
			s.PendingUpdate = v
		case "update_pending_silent":
			s.PendingSilent = v == "true" || v == "1"
		case "update_failed":
			s.FailedUpdates = v
		case "update_note":
			s.UpdateNote = v
		case "dismissed_update":
			s.DismissedUpdate = v
		case "update_watch":
			if json.Unmarshal([]byte(v), &s.Watch) != nil {
				s.Watch = stale.Update{}
			}
		case "autostart_dismissed":
			s.AutostartDismissed = v == "true" || v == "1"
		case "running":
			s.Running = v != "false" && v != "0"
		case "app_seen":
			s.AppSeen, sawAppSeen = v == "true" || v == "1", true
		case "lang":
			if v == "en" || v == "ru" {
				s.Lang = v
			}
		case "browser_port":
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 {
				s.BrowserPort = n
			}
		case "system_pac":
			s.SystemPAC = v == "true" || v == "1"
		case "browser_confirmed":
			s.BrowserConfirmed = v == "true" || v == "1"
		case "sys_pending":
			s.SysPending = v == "true" || v == "1"
		case "sys_backup_ours":
			s.SysBackup.Ours = v
		case "sys_backup_prev":
			winBackup().PrevURL = v
		case "sys_backup_enable":
			winBackup().ProxyEnable = v == "true" || v == "1"
		case "sys_backup_server":
			winBackup().ProxyServer = v
		case "sys_backup_detect":
			winBackup().AutoDetect = v == "true" || v == "1"
		case "sys_backup_service":
			if sb, ok := parseServiceBackup(v); ok {
				s.SysBackup.Services = append(s.SysBackup.Services, sb)
			}
		}
	}
	// Settings written before this key existed: a proxy that was running was in use.
	if !sawAppSeen && s.Running {
		s.AppSeen = true
	}
	fresh := defaultSettings()
	if s.Port == 0 {
		s.Port = fresh.Port
	}
	// The password is not in passage.ini any more (see openStore): a missing
	// one keeps the user name and is replaced from the sealed file.
	if s.User == "" {
		s.User = fresh.User
	}
	if s.Pass == "" {
		s.Pass = fresh.Pass
	}
	s.SysBackup.Active = s.SysBackup.Ours != ""
	if s.SysBackup.Active && s.SysBackup.Services == nil {
		winBackup() // a Windows backup that had nothing to note but the address
	}
	if s.Mode == "" {
		s.Mode = tunnel.ModeAuto
	}
	return s, true, sc.Err()
}

// parseRouteEdit reads "20", "off" or "20,off".
func parseRouteEdit(v string) (tunnel.RouteEdit, bool) {
	var e tunnel.RouteEdit
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "off" {
			e.Off = true
		} else if n, err := strconv.ParseUint(part, 10, 16); err == nil {
			p := uint16(n)
			e.Priority = &p
		} else if part != "" {
			return e, false
		}
	}
	return e, e.Off || e.Priority != nil
}

// editLines is the route edits as passage.ini lines, in ID order.
func (s Settings) editLines() string {
	ids := make([]string, 0, len(s.Edits))
	for id := range s.Edits {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var b strings.Builder
	for _, id := range ids {
		e := s.Edits[id]
		var parts []string
		if e.Priority != nil {
			parts = append(parts, strconv.Itoa(int(*e.Priority)))
		}
		if e.Off {
			parts = append(parts, "off")
		}
		fmt.Fprintf(&b, "route.%s=%s\n", id, strings.Join(parts, ","))
	}
	return b.String()
}

func (s Settings) save(path string) error {
	text := fmt.Sprintf(`; Passage settings. Passage rewrites this file when you change them in its window.
[proxy]
port=%d
user=%s
auth=%t
whatsapp=%t
whatsapp_chat_port=%d
whatsapp_media_port=%d
mode=%s
my_route=%s
running=%t
auto_update=%t
next_update=%s
dismissed_update=%s
autostart_dismissed=%t
routes_notice=%s
app_seen=%t
lang=%s
browser_port=%d
system_pac=%t
browser_confirmed=%t
smart_off=%t
`, s.Port, s.User, s.Auth, s.WhatsApp, s.WhatsAppChatPort, s.WhatsAppMediaPort, s.Mode, s.My, s.Running, s.AutoUpdate, s.NextUpdate.Format(time.RFC3339), s.DismissedUpdate, s.AutostartDismissed, s.RoutesNotice, s.AppSeen, s.Lang, s.BrowserPort, s.SystemPAC, s.BrowserConfirmed, s.SmartOff)
	if len(s.OwnSites) > 0 {
		text += "own_sites=" + strings.Join(s.OwnSites, ",") + "\n"
	}
	if s.StoreLost {
		text += "store_lost=true\n"
	}
	if watch, err := json.Marshal(s.Watch); err == nil {
		text += "update_watch=" + string(watch) + "\n"
	}
	for _, kv := range [][2]string{
		{"auto_install", flagText(s.AutoInstall)}, {"update_seen", s.SeenUpdate}, {"update_seen_at", timeText(s.SeenAt)},
		{"update_pending", s.PendingUpdate}, {"update_pending_silent", flagText(s.PendingSilent)},
		{"update_failed", s.FailedUpdates}, {"update_note", s.UpdateNote},
	} {
		if kv[1] != "" {
			text += kv[0] + "=" + kv[1] + "\n"
		}
	}
	if s.plainPass {
		text += "pass=" + s.Pass + "\n"
	}
	if s.SysPending {
		text += "sys_pending=true\n"
	}
	if b := s.SysBackup; b.Active {
		text += fmt.Sprintf("sys_backup_ours=%s\n", oneLineValue(b.Ours))
		for _, sb := range b.Services {
			if sb.Name == "" {
				text += fmt.Sprintf("sys_backup_prev=%s\nsys_backup_enable=%t\nsys_backup_server=%s\nsys_backup_detect=%t\n", oneLineValue(sb.PrevURL), sb.ProxyEnable, oneLineValue(sb.ProxyServer), sb.AutoDetect)
			} else {
				text += "sys_backup_service=" + strconv.Quote(sb.Name) + " " + strconv.Quote(sb.PrevURL)
				if sb.Mode != "" {
					text += " " + strconv.Quote(sb.Mode)
				}
				text += "\n"
			}
		}
	}
	text += s.editLines()
	return writeFile(path, []byte(text))
}

// oneLineValue keeps a registry value from breaking the ini format.
func oneLineValue(v string) string { return strings.NewReplacer("\r", "", "\n", "").Replace(v) }

// parseServiceBackup reads a sys_backup_service value: the service's name
// and the address before, each a quoted string, so names keep their spaces
// and tabs exactly. The older form, name and address split by a tab, is
// still read.
func parseServiceBackup(v string) (serviceBackup, bool) {
	if q, err := strconv.QuotedPrefix(v); err == nil {
		name, _ := strconv.Unquote(q)
		sb := serviceBackup{Name: name}
		rest := strings.TrimSpace(v[len(q):])
		if p, err := strconv.QuotedPrefix(rest); err == nil {
			sb.PrevURL, _ = strconv.Unquote(p)
			if mode, err := strconv.Unquote(strings.TrimSpace(rest[len(p):])); err == nil {
				sb.Mode = mode
			}
		}
		return sb, name != ""
	}
	name, prev, _ := strings.Cut(v, "\t")
	return serviceBackup{Name: name, PrevURL: prev}, name != ""
}

// writeFile replaces path through a temporary file, so a crash never
// leaves half a file.
func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// portableDir uses Application Support on macOS and linuxSettingsDir on
// Linux. Elsewhere it prefers the program's folder, falling back to the
// user's config directory.
func portableDir(override string) (string, error) {
	if override != "" {
		dir, err := filepath.Abs(override)
		if err == nil {
			err = os.MkdirAll(dir, 0700)
		}
		return dir, err
	}
	exe, err := programExe()
	if runtime.GOOS == "linux" {
		base, cerr := os.UserConfigDir()
		if cerr != nil {
			return "", cerr
		}
		programDir := ""
		if err == nil {
			programDir = filepath.Dir(exe)
		}
		dir := linuxSettingsDir(programDir, base)
		return dir, os.MkdirAll(dir, 0700)
	}
	if err == nil && runtime.GOOS != "darwin" {
		dir := filepath.Dir(exe)
		if persist := managedDataDir(dir); persist != "" {
			return persist, os.MkdirAll(persist, 0700)
		}
		if writable(dir) {
			return dir, nil
		}
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "Passage")
	return dir, os.MkdirAll(dir, 0700)
}

func writable(dir string) bool {
	f, err := os.CreateTemp(dir, ".passage-*")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

// flagText and timeText write nothing for the default.
func flagText(on bool) string {
	if on {
		return "true"
	}
	return ""
}

func timeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}
