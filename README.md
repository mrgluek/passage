# Passage

**You shall pass.**

A local SOCKS5 proxy for messaging apps on Android, Windows, Linux and macOS.
Apps that support a SOCKS5 proxy connect to it on `127.0.0.1`, and Passage
picks the best available connection for them automatically. Android,
Windows 10+, macOS 13+ and Linux have an app; Linux, macOS and Windows can
also run it as `passage-cli` ([On a computer](#on-a-computer)).

Website: <https://passage.gluek.info>

## Use

1. Install the APK for your phone from
   [Releases](https://github.com/mrgluek/passage/releases) (`arm64` for most
   phones, `armv7` for older 32-bit ones, `universal` if unsure, `x86_64` for
   Android on PCs, for example Waydroid) and check it against `SHA256SUMS`.
2. Tap the start button. Allow notifications and running in the background.
   If you received a link (`https://passage.gluek.info/link#…` or
   `passage://…`), open it or paste it in Settings: it adds a tunnel for
   networks where nothing else gets through. Passage works without one too.
3. Tap **Copy proxy link** and paste it into the proxy settings of the other
   app, or tap **Open proxy link** if the app adds proxies from links.

If something doesn't connect, **Test network** in the menu shows what works on
the current network; **Share** sends the result.

### Verify the APK

The package name and the SHA-256 of the signing certificate:

```
info.gluek.passage
C3:C9:73:50:37:FF:A5:00:6D:D9:88:AB:29:D6:11:D6:A4:41:31:E5:3F:D8:1D:FA:CF:06:49:4C:33:61:41:FA
```

- With [AppVerifier](https://github.com/soupslurpr/AppVerifier): copy the two
  lines above, then in AppVerifier pick Passage and tap
  **Verify from clipboard**.
- With `apksigner`: `apksigner verify --print-certs passage-<version>-arm64.apk`
  shows the same SHA-256.
- With the GitHub CLI, against the release's attestation:
  `gh release verify-asset v<version> passage-<version>-arm64.apk -R mrgluek/passage`.

Passage shows the same fingerprint in Settings → About.

### Verify downloads

`SHA256SUMS` in each release lists the SHA-256 of every file, and
`SHA256SUMS.sig` is its OpenSSH signature. It covers the APKs, the desktop
archives and `update.json`, including the Windows and macOS programs, which
are not code-signed yet. `ssh-keygen` is already on Windows 10+, macOS and
Linux, so no download is needed. Save `allowed_signers` with this line (also
in [release/allowed_signers](release/allowed_signers)):

```
passage-release namespaces="passage-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH8vqk5cbQP4DqRSBc5BDiys11NiEkarR5TisPa2Lnbu
```

The key's fingerprint is `SHA256:fbd8yugRPUcnI9KHc8uwmH6IvOeVVpiZNQ8QqhRjLIs`.
Put `allowed_signers`, `SHA256SUMS` and `SHA256SUMS.sig` in one folder and run:

```
ssh-keygen -Y verify -f allowed_signers -I passage-release -n passage-release -s SHA256SUMS.sig < SHA256SUMS
```

It must print `Good "passage-release" signature`. Then compare the file's
SHA-256 with its line in `SHA256SUMS`:

- Linux: `sha256sum <file>`
- macOS: `shasum -a 256 <file>`
- Windows: `certutil -hashfile <file> SHA256`

For an APK, also check the signing certificate as described above.

#### Who builds the files

GitHub Actions builds the release files from the signed tag. A good signature
on `SHA256SUMS` shows the files are the ones the author published, not that the
author built them. Each file also has a build attestation naming the workflow
and commit that made it:

```
gh attestation verify <file> --repo mrgluek/passage
```

Some builds can be repeated byte for byte. The Go programs (`passage-cli` and
`passage.exe`) are built with `CGO_ENABLED=0`, `-trimpath` and no build ID.
Check out the tag, use the Go version in `core/go.mod`, build as below with
the keys in `release/keys.env`, and compare with the program inside the
release archive. For 0.9.12 this gave an identical Linux `passage-cli`.
The command is for the Linux and macOS `passage-cli`; the flags must match
`scripts/build-cli.sh` exactly, because Go records them in the binary.

```
cd core
set -a; . ../release/keys.env; set +a
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o passage-cli \
  -ldflags="-X github.com/mrgluek/passage/core/tunnel.AuthorKey=$PASSAGE_LINK_AUTHOR_KEY -X github.com/mrgluek/passage/core/update.PublicKey=$PASSAGE_UPDATE_PUBLIC_KEY -X github.com/mrgluek/passage/core/update.NextPublicKey=$PASSAGE_UPDATE_NEXT_PUBLIC_KEY -X main.version=<version> -s -w -buildid=" \
  ./cmd/passage-cli
sha256sum passage-cli   # compare with the file in the archive
```

Differences: Windows builds leave out `-s -w`, and `passage.exe` is built from
`./cmd/passage` with `-H windowsgui` after `go-winres` adds its icon and
manifest. When the release sets `PASSAGE_UPDATE_SOURCES`, add
`-X github.com/mrgluek/passage/core/update.ExtraSources=<value>` after the
`NextPublicKey` flag.

Not repeatable today, or not checked: the APKs
(Gradle, NDK and signing), the macOS app (cgo, native window), the `passage-iroh`
helper (Rust) and the archives themselves (they hold the helper). For these,
rely on the signature and the attestation.

A new signing key is announced in a release signed by the old key; for one
release `allowed_signers` holds both lines, then only the new one.

### Updates in the app

Settings → **Updates** checks for a new version, downloads it and asks Android
to install it. With the proxy on, the app also checks once a day and shows a
notification; this can be turned off on the same screen.

### Updates with F-Droid

Passage has its own F-Droid repository. Open
<https://passage.gluek.info> on the phone and tap **Add repository**, or
scan the QR code there with F-Droid, Droid-ify or Neo Store. The page also
shows the repository address and fingerprint for adding it by hand.

### Updates with Obtainium

[Obtainium](https://github.com/ImranR98/Obtainium) installs Passage from
the GitHub releases and keeps it up to date:

1. In Obtainium, tap **Add app** and enter
   `https://github.com/mrgluek/passage`, or open
   `obtainium://add/https://github.com/mrgluek/passage` on the phone.
2. Under **Filter APKs by regular expression**, enter `arm64` (`armv7`
   for a 32-bit phone, `x86_64` for Android on a PC), so it always picks the APK for your phone.
3. Tap **Add**, then **Install**.

Android only installs an update signed with the same key as the installed
app, so a tampered APK can't replace Passage.

### My route

Settings → **My route** takes the address of your own SOCKS5 proxy: for
example `127.0.0.1:9050` or `user:password@host:port`, or a pasted
`socks5://…` or `t.me/socks` link. Passage tries it first when it needs a
route, then the link's routes. To use only My route, choose it in the route
menu.

`passage-cli -my <address>` sets the same route, tried first, with the link's
routes as fallback. To use only My route, add `-mode my`.

With Tor as My route, `-pass-separator` gives each app its own circuit:

```bash
passage-cli -my 127.0.0.1:9050 -mode my -user u -pass p -pass-separator _
```

Apps use the username `u_<anything>` and the password `p`. Passage sends
`<anything>` to Tor as both username and password, and Tor keeps apps with
different ids on different circuits. A username without the separator or
with an empty id is refused. The whole username (user, separator and id) is
at most 255 bytes, so the id is at most 255 minus the lengths of the user
and the separator. The id is never logged.

`-pass-separator` needs `-my` and `-mode my`, a `-my` address without its own
user and password (the id replaces them), a `-user` that does not contain or
overlap the separator, and a separator of visible characters without spaces.
In this mode every connection goes through My route, listed sites included.
Without `-pass-separator` nothing changes.

### Proxy access

The proxy listens on `127.0.0.1` with a random port, username and password
made on the phone. Settings can turn the password off for apps that can't
send one, or make a new port and password.

### Your own sites

In Settings, under **Smart direct**, you can add up to 256 sites of your own.
A site and its subdomains then open directly on every port, with tuning while
Smart direct is on, and never through the proxy routes. What your
subscription covers is the exception: a site in its site list, or a host and
port in one of its app lists, goes as the subscription says, even if you add
it here, and your list marks such a site. It applies to apps and browsers
that use Passage. It does not get past every block: a site blocked by its
address, a connection that freezes after the first data, or a site that
refuses visitors itself may still not open. The list stays on your device, and reports
name these sites by number only. The network test checks at most 16 of them,
the first ones in your list that the subscription does not already list.
`passage-cli` takes them as
`-own-sites example.org,example.net`. With `-pass-separator`, every
connection takes your `-my` proxy, these sites too.

## On a computer

On Windows 10 or later, unpack `passage-<version>-windows-amd64.zip` and run
`passage.exe`; there is nothing else to install. It shows a window like the
phone app's and keeps running in the notification area when the window is
closed. Everything stays in the unpacked folder: settings in `passage.ini`,
the app history in `passage.log`, and the link, subscriptions and proxy
password encrypted in `link.bin`, `subscription.bin` and `secrets.bin`, with
their key in `portable.bin` (made on first start; never send these files to
anyone). Put a new `link.txt` there to update the link (one link per line);
Passage reads it within a few seconds, stores it encrypted and deletes the
file. Because `portable.bin` sits beside the data, a copy or backup of the
whole folder, or another Windows user who can read the folder, can read
everything; the encryption hides the link from programs that scan files for
text keys and from reports, and it does not stop a program that runs as you.
A Scoop install keeps the key in `key.dpapi`, protected for your Windows
account, so a copy of the data without it is unreadable; the macOS app keeps
the key in the login Keychain. The window uses the Microsoft Edge WebView2
Runtime that comes with Windows; on a system without it, Passage offers the
download and the proxy keeps working. SmartScreen may warn about an unsigned
program first. When a route that needs the helper `passage-iroh` is used for
the first time, Windows Firewall may ask whether to allow it. On a route that
only uses the relay the helper makes outgoing connections only, so you can
choose Cancel; Passage works either way. On a route marked `direct` (see
below) Cancel blocks incoming UDP to the helper, so the direct path may work
less often; the relay keeps working. The prompt can come back after an update.

Some antivirus engines may flag `passage.exe`. Microsoft Defender has reported
it as `Trojan:Win32/Wacatac.C!ml`, a machine-learning heuristic that reacts to
new, unsigned programs; it is not a match with known malware. To check your
download, compare its SHA-256 with `SHA256SUMS`, verify `SHA256SUMS.sig` and
the build attestation as described in
[Verify downloads](#verify-downloads). If Defender
removes the file, you can report the false positive at
<https://www.microsoft.com/wdsi/filesubmission> (choose "Software developer"),
and tell us in an [issue](https://github.com/mrgluek/passage/issues) with the
version and the detection name.

With [Scoop](https://scoop.sh), install or update with
`scoop install https://passage.gluek.info/scoop/passage.json` and
`scoop update passage`. Quit Passage from its notification area icon before
updating. Settings are kept in Scoop's persist folder, and the app shows the
update command instead of replacing its own files.

Settings → **Updates** checks for a new version and installs it: Passage
replaces its program files in the same folder and starts again, keeping
`passage.ini`, the encrypted files and the app history. If the new version does not
start, the previous one comes back.

The Windows zip copy can also do this by itself: turn on **Download and update
automatically** under **Check daily while the proxy runs** (off by default).
Passage then downloads and installs a new version only while the computer is
idle: no keyboard or mouse input for 15 minutes or the screen locked, no
full-screen app or presentation, little traffic through the proxy for 5
minutes, no network test running, the Passage window closed, and at least 48
hours after the version was first seen. It restarts in the background, so open
connections through the proxy are interrupted briefly and, with the system
proxy switch on, programs connect directly during those seconds. A version
that did not start is not installed automatically again. The switch needs a
folder Passage can write to; a Scoop install, macOS and Linux do not have it.
On a computer that is never idle, or goes to sleep before those 15 minutes
without locking first, Passage only reminds you as before.

On macOS 13 or later, unpack `passage-<version>-darwin-arm64.zip` for Apple
silicon or `passage-<version>-darwin-amd64.zip` for Intel Macs.
Move `Passage.app` to Applications before enabling **Start Passage when I
sign in** in its settings. It starts in the menu bar at login and restores
the saved proxy state. Opening Passage again shows its existing window.
The website's **Open in Passage** button opens received `passage://` links
in the app. Passage asks for confirmation before importing them.
After replacing a build, quit the old copy and open the installed app once
to register its link handler.

The macOS app checks for updates once a day while the proxy runs. Turn this
off in Settings → Updates, or check from the main window. Downloads start
only when you choose Download; Install and restart keeps your settings.

**The macOS app is not signed with an Apple Developer ID and is not
notarized.** macOS may block it on first launch. After trying to open it,
use **System Settings → Privacy & Security → Open Anyway**
([Apple's instructions](https://support.apple.com/en-gb/102445)). Alternatively,
remove quarantine from this app in Terminal, then open it:

```bash
xattr -dr com.apple.quarantine /Applications/Passage.app
open /Applications/Passage.app
```

Adjust the path if you installed it elsewhere. This removes the downloaded
app's quarantine flag; it does not disable Gatekeeper for other apps.

With [Homebrew](https://brew.sh) the app installs without these steps:

```bash
brew install --cask mrgluek/passage/passage
```

Homebrew 6.0.0 and newer taps and trusts the repository by itself. On older
versions run `brew tap mrgluek/passage`, `brew trust mrgluek/passage` (5.1.15
and newer) and then `brew install --cask passage`. The app updates itself as
described above.

### Linux app

For 64-bit Linux with a desktop, on `amd64` or `arm64`. The programs are
static and need no libraries; the window opens in your default browser.

**Install.** Unpack `passage-<version>-linux-amd64.tar.gz` (or `-arm64`) into
a folder where it can stay, and run `passage`:

```bash
mkdir -p ~/Apps
tar -C ~/Apps -xzf passage-<version>-linux-amd64.tar.gz
~/Apps/passage-<version>-linux-amd64/passage
```

Keep `passage-iroh` next to `passage`: some links need it. Use a folder
without spaces in its path: some window managers cannot open links otherwise.

**Run.** At the first start Passage adds itself to the applications menu and
opens `passage://` links from then on. A link is imported only after you
confirm it in the window. Passage keeps running when you close the browser
tab; starting it again opens the window. Desktops with a system tray (KDE,
Xfce, Cinnamon, most window manager bars) show a tray icon with the window,
start and stop, the route and Quit. GNOME shows it only with an AppIndicator
extension; without one, use the window: **Quit Passage** at its bottom stops
the program. In a terminal `passage -quit` does the same and `passage -url`
prints the window's address. Without a
desktop session (over SSH, for example) Passage prints the address instead of
opening a browser; it answers only on `127.0.0.1` and only to your own user.

**System proxy.** When your subscription lists sites for the browser, GNOME
and KDE show **Add Passage as the system proxy** under Browsers. It sets the
desktop's automatic configuration (PAC) address and puts your previous
settings back when you clear it, quit, or uninstall. A proxy or address you
already have is left alone, as are settings you change afterwards. On KDE it
sets GNOME's settings (`gsettings`) too, where installed, because Firefox
reads those; restart a Firefox that was already running. If it still does not
use Passage, enter the address the window shows in Firefox's network
settings. Konqueror does not support automatic configuration. After a
crash or a reboot the next start restores or sets it again; if Passage does
not start at sign-in, a small sign-in entry restores the settings instead.
On other desktops set the proxy in each app, or the auto-config address in
the browser as the window shows.

The settings, the app history and the encrypted link are in
`~/.config/Passage` (or `$XDG_CONFIG_HOME/Passage`). For a portable copy,
create an empty `passage.ini` next to `passage` before the first start, and
everything stays in that folder. The key to the encrypted files is
`portable.bin` in the settings folder: a copy of the folder can be read.

**Start at sign-in.** Turn on **Start Passage when I sign in** in Settings.
It writes `~/.config/autostart/info.gluek.passage.desktop`; Passage then
starts without opening a window.

**Update.** Settings → **Updates** checks for a new version, downloads it
and, after you confirm, replaces `passage` and `passage-iroh` in the same
folder and restarts; the open window reloads and **Start Passage when I sign
in** stays on. If the new version does not start, the previous one comes
back. Passage checks once a day while the proxy runs, which you can turn off
there. In a folder you cannot write to, the new archive is saved to your
download folder instead. To update by hand, quit Passage, unpack the new
version and start it once; if the folder's name changed, turn start at
sign-in on again.

**Uninstall.** Run `passage -uninstall`, which stops Passage, restores the
system proxy settings and removes the menu entry, the sign-in entries and the
icon. Then delete the program's folder,
and `~/.config/Passage` to remove the settings too.

Releases also have `passage-cli` for Linux and macOS (`amd64`, `arm64`) and
Windows (`amd64`): the same proxy without the app. Unpack the archive for
your system and run

```
passage-cli -link-file link.txt
```

with links saved in `link.txt`, one per line (blank lines and lines starting
with `#` are ignored), or no flags to run without one. `-link <link>` does the
same and can be repeated; it cannot be combined with `-link-file`. The links
are added to the saved subscriptions, and one run imports all the ones given.
Then set
the SOCKS5 proxy `127.0.0.1:18000` in the other app. `passage-cli -h` lists
the options. Keep `passage-iroh` next to `passage-cli`: some links need it.
`-test` runs the network test once and prints it as JSON; `-extended` adds
extended diagnostics when a subscription gives test sources: files of growing
size are downloaded directly from every source and through each route from the
first (about 8 MB for each, at most 100 MB per run).
`passage-cli` keeps its subscription state, what the router learned and the
iroh files in the user cache directory (`passage` inside it); `-state-dir
<path>` or the `PASSAGE_STATE_DIR` environment variable chooses another
directory. Keep the path short: iroh's socket path has a length limit.
On macOS, allow the unsigned binaries once with
`xattr -dr com.apple.quarantine <unpacked folder>`. On Windows,
`passage-cli.exe` is in the same archive as `passage.exe`; run it from a
terminal in the unpacked folder.

On OpenWrt and other routers, use the `linux/amd64` or `linux/arm64` archive:
the binary is static and needs no libc. Under procd there is no terminal, so
stderr keeps the JSON status line and `logread` shows it; skip `-log-file`
there. Without `HOME` the state goes to `/tmp/passage` (lost at reboot), so
set `-state-dir` to a path on a mounted disk to keep it. If you do want a log
file, keep it off the flash: `-log-file /tmp/passage.log -log-max-size 512KB
-log-keep 1` (the default `auto` writes up to 20 MB into the state directory).
A minimal init script:

```sh
#!/bin/sh /etc/rc.common
START=95
USE_PROCD=1
start_service() {
	procd_open_instance
	procd_set_param command /usr/bin/passage-cli -link-file /etc/passage/link.txt -state-dir /mnt/sda1/passage
	procd_set_param stderr 1
	procd_set_param respawn
	procd_close_instance
}
```

To start `passage-cli` at login or boot on Linux, use a systemd user unit.
Run `passage-cli -link-file link.txt` by hand once: the subscription is saved
in the state directory, so the unit needs no link. Keep the link out of the
unit file and the shell history, and delete `link.txt` afterwards. Save
this as `~/.config/systemd/user/passage.service`, with the unpacked folder at
`~/passage` (`%h` is your home directory):

```ini
[Unit]
Description=Passage local proxy

[Service]
ExecStart=%h/passage/passage-cli -listen 127.0.0.1:18000 -quiet -log-file auto
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
```

Then run `systemctl --user daemon-reload && systemctl --user enable --now
passage`, and `loginctl enable-linger $USER` to start at boot without a
login. The log is in `journalctl --user -u passage` and in `passage.log` in
the state directory. `passage-iroh` must be next to `passage-cli`, or given
with `-iroh <path>`. A system service has no `HOME`: add an absolute
`-state-dir`, or the state goes to `/tmp/passage` and is lost at reboot.
Set the SOCKS5 proxy `127.0.0.1:18000` in the system or browser proxy
settings.

What it prints: on a terminal, `passage-cli` shows a short status block (state,
routes, tunnel, connections and traffic) that updates in place every two
seconds; events are printed above it. `NO_COLOR` turns the colour off and
`TERM=dumb` stops the in-place update (plain blocks, one per `-status`
interval, 1 minute by default). Without a terminal (a file, a pipe, a service
log) stderr still gets the older line `HH:MM:SS status {json} session=...`
every `-status` interval, plus one notice at start: in the next release that
output becomes plain text. `-status-format json` keeps the JSON line,
`-status-format human` prints the text everywhere and `-status-format auto`
(the default) picks by terminal. For scripts and wrappers, `-status-json
<file>` writes the whole status as JSON and replaces the file each interval
(a temporary file in the same directory, renamed, mode 0600, so a reader never
sees half a file); `-status-json auto` uses `status.json` in the state
directory, and `-status-json -` writes one JSON document per line to stdout.

`-log-file <path>` also writes a log to a file (`-log-file auto`: `passage.log`
in the state directory); without it nothing is written. The file is mode 0600,
holds the start lines, warnings, all router events and one status line per
`-status` interval (a minute if that is 0), and every line has links, keys and
addresses redacted the way the app redacts the logs you send in. It rotates:
when a write would pass `-log-max-size` (5MB by default) `passage.log` becomes
`passage.log.1`, `.1` becomes `.2`, and so on, and `-log-keep` rotated files
(3 by default) are kept, so at most 20MB. A file that cannot be opened at
start stops `passage-cli` (exit 2); a write or rotation error later does not
stop the proxy: one warning is printed and the client goes on. `-quiet`
prints only errors, warnings and what you need to act on (no status, no
events, no start line) and `-verbose` adds one line per resolver path to the
status (as `-paths`) and the JSON status line to the log file. They cannot be
combined. `-quiet` does not change the log file, `-status-json` or
`-status-format`'s validation; it only silences the terminal.

With Homebrew on macOS or Linux, `brew install mrgluek/passage/passage-cli`
installs it with the helper next to it; no `xattr` step is needed. On Homebrew
older than 6.0.0, run `brew tap mrgluek/passage` and
`brew trust mrgluek/passage` first.

## Build

See [AGENTS.md](AGENTS.md).

Build the macOS menu bar app with Go, Rust and Xcode command line tools:

```bash
scripts/build-mac.sh dev build/mac
ditto -x -k build/mac/passage-dev-darwin-arm64.zip build/mac
open build/mac/Passage.app
```

Use `amd64` as the script's third argument on Intel Macs and in the archive
name. The bundle includes the iroh helper and uses the same window as the
Windows app. Closing the window keeps Passage running in the menu bar;
choose Open Passage to show it again, or Quit to stop it. Settings and
the encrypted link live in `~/Library/Application Support/Passage`; the key is in the login Keychain. The executable
also accepts `-dir <folder>` for a separate test configuration.

Builds use an ad hoc signature, without an Apple Developer ID or notarization.
See the first-launch instructions under [On a computer](#on-a-computer).

The native build also needs Python 3.12+ and Rust 1.99.1 with rustup.
It builds the pinned iroh helper for all three Android ABIs from source.
Set `PASSAGE_LINK_AUTHOR_KEY` to the author’s raw Ed25519 public key
(base64url without padding) to recognize signed v2 links. CI and releases
read it from `release/keys.env` (see `RELEASING.md`). Without it,
imports require the unverified-author confirmation.

V2 links add routes or replace the saved set after confirmation. Connections
try routes in priority order. Importing while running restarts the proxy.
The route menu shows each route's priority, ID and type. Selecting one uses
only that route; `passage-cli` accepts `-mode route:<id>` too.
The shared link codec is copied from `passage-link` with
`scripts/sync-link-codec.sh`; builds do not need that checkout.

Experimental HTTP routes use streaming HTTPS GET requests and can be selected
with `-mode http`. They require a matching `passage-http-exit` origin and a v2 link.

An iroh route with the route key `direct: true` (next to `wire` and
`priority`, not in `params`) may move from the relay to a direct UDP path to
its exit when the network allows it; the relay still carries the start and
stays the fallback. If no direct path works within two minutes, new
connections use only the relay for 30 minutes or until the network changes.
Open connections stay on the helper they started on, so a route can briefly
run two helper processes; the old one stops when its last connection closes,
and after 10 minutes at the latest (2 minutes after a failed direct trial)
it closes what is left. On a direct
route the exit sees the device's public and local network addresses, the
relay sees its public address, and the helper listens for UDP on all
interfaces while it runs. Mark only exits whose operator you trust with
that. Older apps ignore the key and use the relay. The status (`tunnels`,
`iroh_path`) shows the share of time each such route went direct.

## License

[MIT](LICENSE)
