# Changelog

## 0.9.28

- Windows (zip copy): optional automatic updates, off by default. Turn on **Download and update automatically** in Settings and Passage installs a new version while the computer is idle, at least 48 hours after it first saw it, and restarts in the background. A version that does not start is rolled back and not installed automatically again. After an update the previous files are kept for at least a day.
- Settings: the header changes with the language at once, not only after you leave Settings.

## 0.9.27

- Stronger encryption for sessions through relay, WebSocket and HTTP routes whose subscription gives the exit's own public key. Routes without a key work as before. Exits make a key with `genkey`; update an exit before its routes name one.
- Windows: the `passage-iroh` helper no longer needs the Visual C++ Redistributable. Without it the helper did not start, and the routes that use it failed.
- When the helper does not start, Passage and its report now say why, with a short code and what to try.
- Settings, under Smart direct: add your own sites (up to 256) to open directly, with tuning, never through the proxy routes. A site your subscription covers, in its site or app lists, goes as the subscription says, and your list marks it. In `passage-cli`: `-own-sites`.
- A Linux app for `amd64` and `arm64` (`passage-<version>-linux-<arch>.tar.gz`): the window opens in your browser, with a tray icon where the desktop has a system tray, a menu entry, `passage://` links, start at sign-in and in-app updates. On GNOME and KDE it can add itself as the system proxy (on KDE Firefox follows it too; Konqueror does not support automatic configuration).
- macOS: copied reports and other text in Russian no longer paste as unreadable characters.
- A connection that has received less than 4 KB is no longer closed when it goes quiet after an earlier reply, so an idle app does not reconnect about every 30 seconds.
- Built with Go 1.27.5 and updated libraries, with fixes for known security issues in the Go standard library. `passage-cli` for macOS now needs macOS 13 or later.
- A link that cannot be imported is explained in the app's language.
- Windows and macOS: the update buttons in Settings no longer touch each other.
- Relay credentials: routes with the same provider settings now use one guest together, so only one request runs at a time and the hourly limit, the registration pause and guest replacement apply to them as a whole, not to each route.
- Network test: a relay route that shares its guest with another one is no longer shown as failing while it waits for its turn to get credentials.
- A relay route is no longer set aside as failed when getting its credentials takes long.
- Report, relay routes: a failed credential request names the step it failed at and shows the HTTP status, what was wrong with the reply and whether a stored guest was kept, with the guest's age, the requests in the last hour, the time of the last success and when the network last changed.
- Reports: more detail when an HTTP or WebSocket route fails its TLS handshake in the network test. Reports also say which route served each listed site, by number and to 10 minutes, and on Android how much memory a process used when the system closed it.
- Extended diagnostics: a run now takes at most 100 MB instead of 48 MB. With many routes every path is tried up to 1 MB first, then 2 MB and 4 MB follow while the limit lasts, so later routes are measured with larger files too. A run can take longer on a slow network, and is no longer cut off after 20 minutes.
- A quiet connection that stayed on a slower route after the direct way recovered, keeping an Android phone awake, is now reconnected.
- Reports: the event history now also records route changes, what keeps the phone awake and which helper was restarted.
- The `passage-iroh` helper no longer keeps memory for connections that have closed, and has fixes for known security issues in its QUIC library.
- A saved route that this version cannot run, for example one kept by a newer version, is now left out and noted in the report; the other routes and subscriptions stay.
- Report: when a connection is closed for getting no reply while data it sent is still queued, the report now says whether any of it was acknowledged since the last check, how many retransmissions there were and how long ago the last acknowledgement came, where the system tells. Route statistics count these closes (`later_unacked`), and those where the queue could not be read (`later_queue_unknown`). What gets closed does not change.

## 0.9.26

- Windows and macOS: when another program replaces or removes Passage's system proxy setting, the home screen says so and offers a button to restore it.
- A reminder on the home screen when routes have not been refreshed for more than 5 days and a new try has failed too, with a “Refresh now” button. Subscriptions show the last successful check and the date of the installed route list.
- A reminder when a newer version has been known for 14 days and the update card is hidden, with “Update” and “Remind me later”; on Android also a silent notification, at most once in 14 days. If updates could not be checked for 14 days, Passage says so.
- `passage-cli`: when routes have not been refreshed for more than 5 days and a new try has failed, says so on the terminal and in the status, and writes it to the log once a day.
- Request headers of credential providers can be set by the route; default updated.
- Relay routes: when UDP twice in a row does not connect or passes no data, the app tries TCP, then TLS, with the same relay credentials; if only UDP is offered, it tries the same host, also on port 443. A transport that works is kept until the network changes, at most 6 hours. A route that names a transport is not changed.
- `passage-cli`: `-mode` stays in force when a subscription adds its routes after start, instead of falling back to `auto`.
- A legacy link no longer drops saved subscriptions or their DNS servers and address lists, and a replace link lets them apply again on the next refresh.
- `passage-cli`: a closed subscription in `-link-file` is skipped with a note instead of stopping every start, and its Sites and Apps rules end with it. `-subscribe-remove` takes the 8-character ID that status shows. A BOM in `-link-file` is ignored, and a malformed link no longer appears in the error.
- A route that is cooling down or stalled no longer counts as an alternative, so the only working route is not refused for 30 seconds after a drop. A reply that arrives while a write is still running no longer closes the connection as a late stall.
- Relay credentials: a paused registration or hourly limit no longer lengthens the backoff after the next real error, expired credentials are not reused when a refresh fails, and entries without registration steps get their own guest files.
- Addresses with an IPv6 zone are not accepted as public. Saved state keeps only lists a subscription supplied, not `-canaries`, `-references` or static link settings.
- Stall checks log one line per change instead of one per period.
- Relay credentials: attempts that never connect to the external call service no longer use up the hourly limit, so the route is back soon after the network is. Refreshing credentials that still work no longer makes a connection wait.
- A reserve route is tried when a regular route fails in a browser connection, is busy or is still waiting for credentials.
- Your own proxy (`my`) is not paused after an attempt that was only cancelled because another route was faster.
- A destination that one route refuses while another route is down no longer marks every route as failed.
- An upload that gets stuck is noticed after about 40 seconds on a plain TCP connection (Android, Linux, macOS).
- `passage-cli`: a link given at every start no longer stops it when a subscription holds a route with the same id; the subscription's route is kept.
- Report, relay routes: the transport in use (UDP, TCP or TLS), how many relay addresses of each are offered, why paths ended before or after the first data, and each provider's last error. A registration pause also shows while the provider is in error.
- Report and log, site list: the tunnel is named with its route, a connection moved to another route says which, attempts and replies are counted per route, and "refused by exit" is now "not allowed", "unreachable" or "network".
- Extended diagnostics, off by default, offered when a subscription provides test sources: a switch next to the network test (and `passage-cli -extended`) also downloads files of growing size, directly from each source and through each route, and shows what passed, how long it took and the speed of large downloads. About 8 MB of extra traffic per source and route, at most 48 MB per run. Computers show the amount and ask before the start; Android asks only on a metered network, and otherwise shows the amount under the arrow next to the switch.

## 0.9.25

- Relay credentials: registration attempts that get no reply are retried after 5 to 30 minutes and start over when the tunnel restarts on another network; refusals and server errors keep the longer wait.
- The report says why the relay provider is paused (registration or hourly limit) and when it is tried next.
- Android: the shared report keeps up to 200 recent events instead of 40.
- Report: connections closed after a later quiet period are counted as `later` and no longer in `fails`; `fails` counts failed dials and first-reply stalls.
- Report: the line for such a close shows the size of the last write and its delay after the last reply, and each route counts `later_reopen`, new connections to the same destination within 10 seconds of such a close, since the tunnel started (the other route counts cover the last 50 events).
- `passage-cli`: `-link` can be given several times and `-link-file` holds one link per line (blank and `#` lines ignored); all of them are added to the saved subscriptions in one run, and an error names the argument or line. Using `-link` and `-link-file` together is an error, and a value with extra text or a newline is rejected with a hint. Only a link that replaces the saved routes must be given alone; route links that merge can be combined with others. A route id or signer collision is an error naming the argument or line, and nothing is saved.
- Report: when a route has 4 late closes within 2 minutes, the log shows "late burst: would demote" and the route counts `late_burst_would_demote` since the tunnel started. Route order does not change.

## 0.9.24

- Home screen: while everything works, only the channel line is shown under the status, without the extra sentence.
- HTTP route: the session token header has a new name; the exit accepts both names.
- Custom transports announce HTTP/1.1.
- HTTP route: downloads are read through a larger buffer.
- Android: an x86_64 APK for Android on PCs, for example Waydroid; the universal APK includes x86_64.
- Android: the status screen refreshes with less work and keeps a single window when opened from a notification; the report shows heap and window counts.

## 0.9.23

- Subscriptions can be fetched as a compressed file that holds more routes and sites; older versions keep using the previous file. A copy that came from the previous file takes the compressed file of the same revision once.
- Android: the update offer is shown above the status on the home screen, like on desktop.
- A turn-v2 route can be marked as a normal route, so it sits in the usual priority order instead of after all other routes; a normal turn-v2 route is left out of start-up probes until it has carried a connection; older versions keep treating it as a backup route.
- The home screen no longer calls a manually chosen route a backup route; the status text is split into separate lines.
- The exit accepts a destination list of up to 1024 rules, IPv4 ranges down to /14 and IPv6 ranges down to /32.
- The exit refuses ranges with host bits set (write `192.0.2.0/24`, not `192.0.2.1/24`), IPv6 ranges that reach into IPv4-mapped addresses, special-use ranges and malformed host rules in its destination list.

## 0.9.22

- Idle multipath connections use fewer resources.
- The status line of a `turn-v2` route shows the number of paths the session
  keeps now (`target`) next to the planned number while the route is quiet.
  The exit's default limit on source addresses over all sessions is 1024.
- A route with the top priority that keeps losing the race to a later route
  without answering no longer delays every new connection by two seconds:
  after three such losses in a row it is tried after the other routes for 3
  minutes (10, then 30 on repeats). It returns first after that period, on a
  network change, or as soon as it wins a connection. A single slow answer
  changes nothing.
- Updates: a download that crawls (under 4 KiB/s for 10 seconds) moves to the
  next update source and route, and fails with a clear error when none is
  faster. Download progress is reported on every read.
- The status data in reports shows the iroh `direct` setting and the last
  path.
- After an upgrade, subscriptions saved by an older version are read again, so
  new route settings (such as `direct`) are picked up even when the revision
  number did not change.
- Closing a browser tab to a listed site before the first reply no longer
  marks the current way as bad.
- A new multipath relay route type, `turn-v2`, is added (private preview);
  older versions skip it.
- `passage-turn-exit` serves multi-path `turn-v2` sessions, with an optional
  second listener address and per-session limits (see its README).
  It can print a periodic status line with the time sessions spent at
  1-2, 3-4, 5-8 and 9+ paths (`v2_report_sec`).
- The subscription refreshes more reliably when its source is blocked.

## 0.9.21

- An iroh route its publisher marks `direct` switches from the relay to a
  direct connection to the exit when the network allows it, with the relay
  as the fallback; after two minutes without a direct path, new connections
  use only the relay for 30 minutes or until the network changes; open ones
  stay on the old connection for up to 2 minutes (10 minutes when a
  relay-only connection is being replaced). On such a route the exit
  operator sees the device's public and local addresses. The status data in
  reports (`iroh_path`) shows the share of time it went direct.

- Smart direct strategies: a connection that froze or stalled right after its
  first reply no longer counts as a success for its strategy. Freezes and
  early stalls count as failures (at most three per site a day) and show in
  the report as `freeze=N`, so a strategy that keeps freezing drops down the
  order.
- A new "Reset strategies for this network" button in the settings (Android
  and desktop) and `passage-cli -reset-strategies` forget the ratings and the
  remembered strategy of the current network, and the router looks for a
  strategy again. Other networks and the route holds are kept. The button
  needs the proxy running. `passage-cli -reset-strategies` starts its own
  router, so stop the running proxy first and give the same `-operator` and
  `-system-dns` flags; it prints the network label the report shows.
- A new "Smart direct" switch (on by default) in the settings, and
  `passage-cli -smart=false`. With it off, no strategy is used: a site set
  to smart goes direct, or to the tunnel where its list allows it, and the
  apps' smart route is not used either. The report says "smart strategies:
  disabled by user".
- A mode that pins a route (`always`, `my`, a route id) no longer steps out to
  direct during a slow period, and switching the mode clears that period.
- passage-cli: `-mode my` without `-my` exits with status 2.

- passage-cli: `-pass-separator S` (with `-user` and `-pass`) lets each app
  pick its own isolation id in the proxy username, `<user>S<id>`. The id is
  sent to the My route as its username and password, so Tor puts apps with
  different ids on different circuits.

## 0.9.20

- passage-cli: warnings that appear while it runs (a status file or log
  file that cannot be written, a subscription that cannot be saved) now stay
  on screen above the status block instead of being erased by its redraw.
- passage-cli: log lines and events that happen in the same instant are no
  longer skipped. Status and reports may carry a new `seq` number on events;
  older readers ignore it.
- Android: when the PAC browser port cannot get a free local port, the
  switch goes back without restarting the running proxy. While the proxy
  restarts after the switch is turned on, the screen no longer flashes "not
  listening".
- A site set to tunnel or tunnel-only now opens when an earlier exit accepts
  an HTTPS connection and then drops it before the first reply: the
  browser's first request is sent again through the next exit, and the exit
  that dropped it is skipped for that site for 30 seconds. Plain HTTP
  connections are not retried this way.
- A destination that an exit refused is skipped on that exit for 10 minutes
  instead of 30 seconds, and forgotten at once on a network change.
- The route that last carried a listed site is tried first for an hour
  instead of ten minutes. If that route fails for the site, it is forgotten
  at once and the next route takes over.
- Desktop: the Telegram tab no longer links Telegram X (FOSS), which is
  Android-only. The note that Telegram calls do not use the proxy stays.
- Mail on ports 143, 587 and 25: a connection that gets the server greeting
  but is cut by the server before the TLS handshake no longer counts as
  working, also when the relay is tried again after its pause. After two such
  cuts the relay moves to the tunnel. Connections the app or the router
  closes itself, and short plain sessions that end normally, are not counted.

## 0.9.19

- Site names: a name from the site list that no local resolver could answer
  is tried once more through the tunnel, so the exit looks it up. A failed
  lookup no longer marks a route as bad.
- Site names are now looked up over both DNS-over-TLS and DNS-over-HTTPS. A
  subscription can bring its own servers of both kinds, which are asked
  first; the built-in ones follow. The lookup starts afresh on a network
  change, and the plain system resolver, the last resort, always gets at
  least one second. When a listed name has to go to it, the report log says
  so with what the other servers answered, at most once in ten minutes for a
  name.
- Smart ways: the app keeps a 7-day score of how often each way worked on
  each network and tries the better ones first on new sites; the scores,
  without site names, are in the report.
- Older apps ignore the new subscription fields, so a subscription with
  its own DNS servers still works for them.

## 0.9.18

- Updates: pressing Update after the offered release has been replaced by a
  newer one no longer ends in "404 Not Found". The app checks the release
  list again before it downloads, and once more if the file is gone, then
  continues with the newest release and shows its version. This holds on
  Windows, macOS and Android.
- Website: the desktop app ZIPs of the three previous releases stay next to the
  latest one, so an offer made a few days ago still downloads.
- Site list on the main port, on all platforms: a name from the site list
  that an app asks for on port 80 or 443 now follows the list's rule (smart:
  direct, then the smart ways, never the tunnel; tunnel: direct, then the
  tunnel; tunnel-only: the tunnel). Such names no longer make route groups or
  checks, so they cannot push out mail relays, and a new host of a listed
  site starts with the route that just worked for its siblings. Other names,
  IP addresses and other ports behave as before, and app groups still come
  first. The status and the report count these connections, still without
  site names.
- Hosts without a site-list entry (mail relays and other names) now keep up to
  32 routes at once instead of 8, so a burst of web names no longer pushes out
  the mail relays. A route in use is never dropped. The checks stay bounded:
  one round probes at most 8 of these hosts, groups with trouble first, then
  groups in use, then the least recently probed, so there are at most 48 such
  probes a minute, as before. When a route is dropped the report logs "relay
  group evicted" at most once a minute with a count, and the JSON status (in
  reports and `passage-cli -status-json`) has the total.
- Report: a SOCKS client that closes the connection no longer shows as a bare
  "socks: EOF". The line now says where it closed (before the greeting, during
  method negotiation, after the method reply with no credentials, during
  auth, before or during the request), and "no acceptable auth method" lists
  the method codes the client offered. Passwords are never logged.
- The browser proxy file no longer offers a SOCKS4 fallback.
- Android: a new setting, "Port for browsers with a PAC (Firefox, IronFox)",
  opens a second loopback port. It is off by default and has its own random
  port; Settings shows the PAC address, which you can tap to copy. The port
  reaches only the names in the site list, on ports 80 and 443, and refuses
  everything else, so apps that send a password use the main port. Any app on
  the phone can use this port. The status shows its port and counters, and
  the site list line says it applies on the main port.
- Android: if the saved routes can no longer be read, the app now starts
  without them instead of crashing, keeps a copy of the damaged data (the last
  three) and tells you; the original is not overwritten until you change
  something.
- `passage-cli`: new `-state-dir` option (and `PASSAGE_STATE_DIR`) keeps the
  subscription state, the router's state and the iroh files in another
  directory. When the state directory cannot be written, the error now names
  the directory and the reason instead of "subscription state not saved":
  a directory you chose stops the start, the default one only warns unless a
  subscription needs saving, and a later save failure is printed once. When
  the default directory falls back to the temp directory, it says so.
- `passage-cli`: a saved subscription file that cannot be read is no longer
  replaced by an empty one. A damaged or undecryptable file is kept as a copy
  next to it (the last three stay) and one line names the directory and the
  copy; the list stays empty until you add the link again. A file that
  cannot be opened because of its permissions is left alone and not saved over.
- `passage-cli` shows a short status block on a terminal (state, routes,
  tunnel, traffic) that updates in place; `NO_COLOR` and `TERM=dumb` are
  honoured. Without a terminal it still prints the JSON status line to stderr
  this release, with one notice at start that the next release prints plain
  text there; `-status-format json` keeps the JSON line, `-status-format
  human` or `auto` (the default) choose the text.
- `passage-cli -status-json <file>` writes the whole status as JSON, replaced
  atomically each interval, for scripts and wrappers; `auto` uses
  `status.json` in the state directory and `-` writes one JSON line per
  interval to stdout.
- `passage-cli -log-file <path>` (or `auto`: `passage.log` in the state
  directory) writes a redacted log with the events and a status line, mode
  0600, rotated by `-log-max-size` (5MB) keeping `-log-keep` files (3). A log
  that cannot be opened at start stops `passage-cli` (exit 2); a write or
  rotation error later is reported once and does not stop the proxy.
  `-quiet` shows only errors on the terminal, `-verbose` adds the resolver path
  lines; they cannot be used together.
- Telegram setup: a note that the latest Telegram does not send voice and
  video calls through the proxy, and that Telegram X (FOSS) with "Use proxy
  for calls" can.
- The desktop app and `passage-cli` now share one status text (route,
  channel and health wording); the app looks and behaves as before.

## 0.9.17

- Opening an invite whose built-in routes are older than the subscription
  already stored (for example a QR invite opened after the full subscription
  was fetched) now keeps the newer routes without an error. The invite's name
  and sources still update.
- Desktop, Android and `passage-cli`: when an iroh helper starts, leftover
  `iroh-*` folders (a per-run node key and socket) from runs that ended
  without a clean stop are removed, if nothing uses them and they are at least
  a minute old (five minutes if they have no socket). On Windows a folder that
  another program holds open is kept.
- Sites: each subdomain of a listed site now keeps its own route memory, so
  subdomains of a site set to the tunnel no longer fail when the main site is
  blocked. When an exit refuses a site set to the tunnel, that connection is
  tried directly (or with the smart route); this does not apply to tunnel-only
  sites or when Always tunnel or a chosen route is set.

## 0.9.16

- Desktop and `passage-cli`: the subscription (routes, keys and the invite that
  Share shows), the saved link text and the local proxy password are no longer
  stored as plain text. They are kept in encrypted files (`subscription.bin`,
  `link.bin`, `secrets.bin`; the CLI keeps `subscription.bin`), and
  `passage.ini` no longer has the password. The key is `portable.bin`, made on
  first start in the same folder (permissions 0600 on Linux and macOS); a Scoop
  install keeps it in `key.dpapi` in the persist folder, protected for your
  Windows account (DPAPI); the macOS app keeps it in the login Keychain, on
  this Mac only.
- What this protects, and what not. Encrypted files copied without their key
  are unreadable: a Scoop install (the key is tied to your Windows account) and
  the macOS app (the key is in the login Keychain) keep it that way for a copy or
  backup of the data folder. A zip or Linux folder keeps `portable.bin` beside
  the data, so a copy or backup of the whole folder, or another local user who
  can read it (on Windows the folder's own permissions apply), can read
  everything. In every mode the link is hidden from programs that scan files for
  text keys, and reports never include these files. Nothing here stops a
  program that runs as you: it can use the same key.
- First start of this version moves the old files in: `subscriptions.json`,
  `link.txt` and the password line of `passage.ini` are checked after
  encryption and kept as `.migrated` for one more start, then deleted. An older
  version cannot read the new files; to go back, restore the `.migrated`
  copies. `link.txt` still works as an inbox: a valid file is read, stored
  encrypted and deleted (the one found at start is kept as `.migrated` until
  the next start); an invalid one stays so it can be fixed.
- If the key is missing or no longer works (a restored backup, the folder moved
  to another computer or Windows user), Passage says so: the saved link must be
  imported again and the proxy password is new. The unreadable files are kept as
  `.lost`. If the Keychain does not answer (locked or denied), nothing is
  changed and the message asks to unlock it and restart.
- Moving a folder between a zip and a Scoop install moves the key as well.
- Bug reports on Android and on desktop also hide bare `invite` fields, not only
  invite links.

## 0.9.15

- Uploads are no longer closed as stalled while their send queue is still
  draining, and an upload over 128 KB is not closed as an early freeze. A
  queue that stays full and stops shrinking, or silence after it empties, is
  still a stall. The stall log line shows the send queue size
  where it can be read: TCP routes on Linux, Android and macOS, and the local
  helper's socket on Linux and Android. On Windows, and for the helper on
  macOS, it cannot be read: the queue rules do not apply there (only the
  128 KB rule does) and the line leaves the queue out.
- Routes that answer "network unreachable" for IPv6 are not sent IPv6
  destinations for 30 minutes; IPv4 and the other routes are not affected.
- The report shows the number of subscriptions (`subscription_count`).
- The main screen shows a hint when no subscription is set.
- Share subscription: in Settings, a subscription added from 0.9.15 on can be
  shared as a QR code and a link: copied to the clipboard on desktop, sent
  through the system share sheet on Android. For older subscriptions the app
  asks you to paste the link once.

## 0.9.14

- Desktop: a change of only the address on the same interface and gateway no
  longer restarts the router. On Windows the same holds for a change of only
  the DNS servers of virtual adapters (when a physical adapter has DNS
  servers). The router rechecks routes at once and keeps its counters. A new
  interface, gateway or DNS server of a physical adapter still restarts it.
- Desktop: on every network change the log names which part changed (DNS,
  interface, gateway or address, by name only) and whether the router
  restarted.
- macOS: the menu bar tooltip is always "Passage" and is set once; the status
  text ("Passage: working", the route line) is the first, disabled line of the
  menu, refreshed when the menu opens and when the status changes. This ends
  the stale tooltip that stuck after the window had been opened.
- Route errors in logs and reports tell the failure apart: name lookup,
  connection, TLS (with the alert name, a certificate problem, a non-TLS
  answer or a handshake timeout), timeout, and a server refusal with its HTTP
  status, for both the WSS and the HTTP route. They never contain addresses.
- The iroh route uses the transport helper 0.41.1: a dead pooled connection is
  noticed by the helper's own keepalive (3 s on desktop, 5 s on Android)
  instead of a patched idle limit, and the pool no longer has an upper size.
- On Linux, macOS and Android the helper is stopped with SIGTERM first (and
  killed if it has not exited in 2 seconds), so it closes its connection
  cleanly. On Windows it is still ended at once.
- The soar route uses soar v0.2.6: queries on slow resolvers wait long enough
  for their answers instead of expiring first, and a path that answers late
  is kept instead of being dropped as dead. It works with servers on v0.2.4.
- README, Windows: a note that some antivirus engines may flag `passage.exe`,
  how to verify the download and how to report a false positive.
- Windows: some antivirus engines, for example Microsoft Defender
  (`Trojan:Win32/Wacatac.C!ml`, a machine-learning heuristic), may flag
  `passage.exe` because it is new and unsigned. Check the download against
  `SHA256SUMS`, `SHA256SUMS.sig` and the build attestation (README, "Verify
  downloads"). To report a false positive, use the Microsoft Security
  Intelligence file submission page and open an issue with the detection name.

## 0.9.13

- Android: the network test in a report gets up to a minute, like on desktop.
  The report text says "up to a minute" on both.
- Android: the "Return to automatic route choice" button no longer touches
  the start button.
- Desktop: the tray tooltip and the window title are set only when their text
  changes. On macOS this stops a stale status tooltip from sticking to the
  cursor after the window was opened.
- A connection whose response stops in the middle of a TLS record, early on,
  is closed after 10 seconds so the app retries at once. For sites in the
  list the way is marked as after any other early stall. Reports count these
  by route, group, network mask and size.
- The iroh route uses a newer transport helper: faster connection setup for
  Windows and a lighter load on the exit.
- The iroh helper no longer runs network probes in relay-only mode: after the
  start it makes only the relay connection, which is also up sooner. A dead
  pooled connection is dropped and redialed within about 10 seconds
  (`--mux-idle-timeout`), a slow upload is no longer cut after its last
  byte is sent, and the helper closes its connection on SIGTERM.
- On networks that list IPv6 DNS servers first but have no IPv6, the iroh route
  could not connect; the helper now uses an IPv4 DNS server, and an IPv6 one
  only when there is an IPv6 route.
- Windows: if the helper's port is taken before it binds it, the app starts it
  again on another port.
- About lists the versions of soar, dumbpipe-over-chatmail and iroh, read from
  the helper file itself, with links and their licenses. Reports and the status
  show them too, and say so when the helper is missing or is not the version
  this build expects. `passage-cli -version` prints the same.
- Updates: the app trusts a list of update keys (the current one and a next
  one for rotation). Releases signed by the current key verify as before.
- Release files carry a build attestation: `gh attestation verify <file>
  --repo mrgluek/passage` shows the workflow and commit that built them.
- The release workflow builds only from a signed tag whose commit is on
  `main`, and reads the public keys from `release/keys.env`.

## 0.9.12

- Desktop: Settings > Browsers shows the sites in the list by kind (smart,
  tunnel, tunnel-only) with the numbers reports use; click a host to copy it.
  The list stays in the window and is never in a report.
- Releases include `SHA256SUMS.sig`, an OpenSSH signature of `SHA256SUMS`, so
  downloads from mirrors can be verified by hand; see the README.
- Desktop: the iroh helper ends when the app quits. On macOS, a helper left by
  a crash or a force quit is stopped at the next launch; on Windows it ends
  with the app in any case.
- Reports and the log now sum up connections to plain IP addresses by network
  and port (outcomes: replied, no reply, failed, refused), never by address.
  The details screen on this device lists those addresses in full; they are not
  copied or shared with a report.
- Desktop: fewer freezes. A stuck DNS-path socket can no longer block the
  status, new connections or quitting, and IPv6 resolvers are skipped, also
  after a network change, while the device has no IPv6 route.
- A subscription can list app groups: address ranges and names for apps that
  connect by IP address. A group goes direct first and through the tunnel after
  the usual delay, or only through the tunnel; where lists overlap, the
  tunnel-only one wins. The home screen shows each group by its label and the
  route that carries it.

## 0.9.11

- Desktop: a subscription can list browser sites that only ever go through the
  tunnel, never directly.
- Desktop: the report can be saved as a text file in Downloads, with the recent
  log, instead of only copied.
- Subscriptions that share routes: removing one hands its routes to the others
  right away, and Settings says how many routes another subscription provides.
- Android: fewer router restarts on a mobile network. Network callbacks are
  coalesced, and late updates of the same network wait at least 10 seconds
  after a restart; a different network still restarts after 3 seconds.
- The tunnel's warm-up and confirmation probes no longer try Telegram addresses
  on port 80, where they are always refused.
- Desktop: the update error no longer says "selected route" when no route was
  selected, and keeps a route's refusal when the other ways then fail.
- Desktop, Windows: the WSL restart note shows only with a WSL 2 distribution
  and says the restart may be asked.

## 0.9.10

- Desktop: fewer freezes. Closing a connection no longer waits on a stalled
  upload, the iroh helper's exit no longer waits on pipes a child holds open,
  the browser port pauses after repeated accept errors, and a step that runs
  over 30 seconds writes the program's stacks to `passage-stall.txt` next to
  the log.
- Desktop, macOS: the window no longer waits on the app's state from the main
  thread, and Quit ends the app after 15 seconds even if it is stuck.
- Desktop: a site name with no usable address fails cleanly, and a site that
  did not reply to a plain request is no longer tried first next time.
- Desktop: the system proxy switch shows the real state after a refusal, and
  the home steps update when an app connects.
- Desktop, macOS: the system proxy switch copes with network services that
  cannot be read at start, a failed write after a network change, and a
  backup with no services.
- Desktop: with a pinned route, the update check and download also try a
  direct connection and the other routes when that route refuses them, and
  Settings says so.
- Desktop and `passage-cli` count listed sites, not groups; site numbers in
  reports follow the stored order (smart sites, then tunnel sites, each
  sorted).
- The routes notice goes away after a day, and one saved without a time is
  cleared at start.
- A route that answers its upgrade with HTTP 404 or 410 rests for ten minutes,
  and one refused or timed-out dial no longer reports "no route" while another
  route is up. A refusal by an exit's address policy does not count against a
  group, and a failure within a minute of a success does not change the
  status. With the mode off or a route pinned, another route that is up no
  longer makes the status say it works.
- Desktop, Windows: with WSL installed, the system proxy switch notes that WSL
  asks to restart after the change.
- Also from 0.9.9: the desktop network test checks the listed sites, takes up
  to a minute, and names them in copied reports as `site #N`; `passage-cli`
  has `-browser-listen`; HTTP and WSS route failures name the stage; the home
  screen shows a Browser tab when the subscription lists sites; macOS puts
  the system proxy settings back when a signal stops the app.
- Android: a Quick Settings tile turns the proxy on and off.

## 0.9.9

- Desktop: browsers can use Passage for the sites your subscription lists.

## 0.9.8

- An HTTP or WSS route with a fixed server address tries the host's other
  addresses when that address stops answering, and returns to it later. The
  addresses are looked up over an encrypted connection first.
- In automatic mode, names that do not exist no longer appear as relays.
- A failing iroh helper is restarted at most three times in 30 minutes.
- Applying an unchanged subscription after an update no longer restarts the
  proxy.
- Windows: `passage://` links keep opening in the running app after an
  in-app update.
- An update download interrupted while another source is tried keeps its
  partial file, and a cancel is reported as a cancel.

## 0.9.7

- A subscription saved by an older version is applied again after the update,
  so new settings in it take effect.
- One outdated source no longer stops the other sources from being asked.
- An update source that serves a wrong file no longer blocks the update; the
  next source is tried.
- Desktop: turning authentication off applies without a restart.
- The "network limited" line no longer disappears for a short time every ten
  minutes.
- One mail server that cannot be reached directly no longer turns off the
  tuned direct route for the others.
- Windows: a link opened by a second start goes only to the running Passage of
  the same user.
- The relay helper no longer keeps memory for connections that went silent. It needs `passage-iroh`
  from this release; an older one refuses the new option.

## 0.9.6

- The home screen shows when the network is limited.

## 0.9.5

- Android: after the phone restarts and is unlocked, Passage turns the proxy
  back on if it was on. Settings has a switch for it (on by default); if the
  start fails, a notification offers to open Passage. Some phones also need
  Autostart allowed for Passage.
- Windows and macOS: while the proxy runs, the home screen offers to start
  Passage when you sign in; Don't show again hides the offer.
- Subscription refreshes are faster. A source that answers busy is skipped
  for the rest of that refresh, and for as long as it asks (up to an hour).
- A subscription updated within the last day no longer shows "Could not
  connect" when a check fails; it says the last check failed.

## 0.9.4

- Windows and macOS: a new version is offered on the home screen with the
  download progress and the install button there, like on Android; Skip this
  version hides the offer for that version (Settings still has it). A copy installed with Scoop shows the
  `scoop update passage` command instead.
- Android: the button that hides an offered update says Skip this version
  (the offer stays in Settings; its notification still brings the card back).
- A reserve route is now also used when some routes are down and the others
  refuse a destination, not only when all are down.
- The iroh helper is no longer stopped again right after a failed first
  connection that started it following an idle stop.

## 0.9.3

- Android, Windows and macOS: the home screen has the same four tabs: Delta
  Chat, Telegram, WhatsApp and Other. Other shows the host, port and password
  for any other app, and says that Signal and SimpleX servers are allowed. On
  Android it also holds the Molly settings.
- A slow connection no longer fails when the way tried first fails right
  away: Passage falls back to the other way. A second try that has already
  failed is not repeated for the same connection.
- Subscription updates again fetch directly a source that a route does not
  allow.
- Android: cancelling an update while Passage is still looking for the new
  version no longer starts the download.
- The network test no longer changes the state of a route or its count of
  failures.
- Reports show recent wins, losses, connection times and stalls for each
  tunnel route.
- Telegram: direct access counts as working only when at least two targets
  answer, and repeated failed direct connections count against a lone
  answer, so the route no longer flips back and forth when only some
  Telegram servers are reachable.
- Passage uses less memory when an iroh route is idle: its helper stops after
  ten minutes without traffic and starts again at the next connection, which
  then takes about a second longer.
- Reports list a tunnel connection that timed out as a timeout with its own
  waiting time, not as a refusal, and keep the lines about a restarted
  helper.
- Android: a phone from a maker whose name only contains the name of another
  (OUKITEL) no longer gets that maker's setup hint, and the report shows
  which settings screen the hint opened.
- Windows: Passage can be installed and updated with Scoop. A copy installed
  that way keeps its settings in Scoop's persist folder, starts at sign-in
  through the `current` folder and shows the `scoop update passage` command
  instead of updating itself.
- macOS: Passage can be installed with Homebrew from the
  `mrgluek/passage` tap (the app as a cask, `passage-cli` as a formula, also
  for Linux).

## 0.9.2

- Slow connections to chat servers no longer make messages wait: when a
  direct connection takes long to open, Passage tries another way at the same
  time and keeps whichever connects first. After a few slow ones in a row it
  prefers the other way for a while.
- A messenger connection that is only waiting, for example after an
  acknowledgement that gets no answer, is no longer closed after 20 seconds.
  This means fewer reconnects in WhatsApp and Telegram.
- Android: phones of makers that stop background apps show a setup hint in
  advance, and a stronger one when the system has stopped Passage.
- Android: a new version is offered on the home screen, with the download
  progress and the install button there.
- Android, Windows and macOS: when a route is chosen by hand, the home screen
  says so and has a button to return to automatic choice. The route hint in
  settings is clearer.
- Passage uses less memory when idle and hands unused memory back to the
  system.
- Subscription updates are more reliable: a source that a route does not
  allow is fetched directly.
- Reports show the app's memory use and how the system stopped the app, tell
  a timed-out connection from a refused one, and include more detail about
  connections that were closed. The "What's in the report?" text lists it.

## 0.9.1

- Servers that send only their own certificate, such as the one Molly uses,
  are no longer shown as unreachable, so such apps stay on the direct route
  when it works.
- Android: the Molly tab explains first why the password switch is there, and
  lists the full details for another app below the setup steps.

## 0.9.0

- A proxy for WhatsApp on Android, Windows and macOS: turn it on in the new
  WhatsApp tab or in Settings, then enter the address and the two ports it
  shows in WhatsApp's proxy settings.
- A Molly tab on Android with its settings, and a switch for apps that cannot
  send a password. Velta moved into the Delta Chat tab.
- The status line lists the channels separately (Mail, Tg, WA, Molly), and
  shortens to route names when three or more are active. The user's own route
  reads "via my route".
- The status title reads "Proxy works" without the app name, and the green dot
  gets a ripple while traffic flows.
- Servers with their own certificates are no longer treated as unreachable, so
  such apps stay on the direct route when it works.
- With the password off, apps that always send one still connect.
- Android: the notification and the home screen ask for a link while there is
  none; the battery samples are gone from the report.
- Windows: the window is taller.

## 0.8.2

- The status line shows which way each channel goes, for example "Mail:
  direct, Tg: via iroh tunnel (berry)", on the home screen, in the
  notification and in the tray. The notification on the lock screen shows only
  the title.
- Without a link the status says "add your link" instead of "connecting", and
  an unused proxy says "proxy is on" after a few seconds instead of "connecting"
  for a minute and a half.
- Windows: a passage:// link opens in the app, also when it is already running.
- Settings: the link and subscriptions come first.
- The proxy retries for a few seconds when its port is busy at start.
- The background check of a subscription no longer counts the sources that lost
  the race as failures.
- The language of the Mac menu follows the language setting right away.
- Fixes from a code review: stricter checks of update keys, DNS data and cached
  updates, fewer secrets and local addresses in reports, and a few leaks in the
  tray.

## 0.8.1

- A route that stops answering now recovers by itself after an interruption,
  without stopping and starting the proxy.
- Clearer route status: a route you pinned by hand shows as pinned, the others
  as not used, and one that does not reply as not answering.
- The history notes when a route was restarted or skipped.
- Opening a link from a message on Android now asks to apply it right away,
  instead of leaving it in the field to find Save.

## 0.8.0

- A new home screen in four steps: add your link, turn the proxy on, add it to
  your chat app, and send a report if something is wrong. Tabs for Delta Chat,
  Velta, Telegram and other apps each show what to paste or tap.
- The status says in plain words whether Passage works, is connecting, or has a
  problem; the dot pulses while traffic flows. The notification says the same.
- A Details screen with routes, connections and the app log. The report is
  shared as one file, and it no longer includes your own network addresses.
- Language choice in Settings: System, English or Russian. Settings are grouped
  in cards, and the saved routes are shown as plain ticks until you edit them.
- Steadier route switching, also after the app restarts, and a subscription is
  now read from several sources at once.
- Subscription names and tg:// or velta:// links are handled more carefully.

## 0.7.2

- Steadier route switching: a slow connection that is simply idle no longer
  sends everything through another route. Each kind of traffic is judged on
  its own, and a route you pinned by hand stays in use.
- Faster start on a new network: Passage remembers which networks needed a
  tunnel and begins there, and a network change on the computer no longer
  restarts it for harmless adapter changes.
- Routes from a subscription link are loaded right after you add it, and the
  list is fetched faster when one address does not answer.
- Home shows a Start button when routes are loaded but the proxy is stopped.
- IPv6 addresses that the exit cannot reach no longer mark a working tunnel
  as unhealthy.

## 0.7.1

- On the computer, a subscription from the author now also takes over a route
  with the same name from an old link file at start, as it does on refresh.
- A gap between the Refresh now and Remove buttons.
- The "routes updated" notice is a bubble with a close button.
- Settings order: Route, My route, Saved routes, Link, Subscriptions, then
  the rest.

## 0.7.0

- A link can now refresh itself. A subscription link carries an address from
  which Passage loads the current list of routes, so routes can change without
  a new link. Your own edits (a route switched off, a changed priority) stay.
  Settings shows each subscription, with Refresh now and Remove, on Android,
  Windows and macOS. The owner can also close a subscription.
- Adds a new connection type for links (TURN).
- Passage notices a route that accepts a connection but never answers, uses
  another route, and tries the silent one last for a while.
- Fixes garbled arrows in the connect help on Android.

## 0.6.4

- Faster and steadier HTTP connection type: it reuses its connections.

## 0.6.3

- Faster uploads over the HTTP connection type, about eight times in our tests.
- HTTP routes in a link can set the TLS server name.
- Edit routes: turn a saved route off or change its priority, on Android,
  Windows and macOS. Edits stay on the device.
- Saved routes are listed the same way on every platform, and adding or
  replacing routes from a link works the same on a computer as on a phone.

## 0.6.2

- Android: a dark theme. Choose System, Light or Dark in Settings; by default
  the app follows the system.
- Android: unsaved text in Settings stays when the screen rotates or the theme
  changes.

## 0.6.1

- Passage can check for a new version and install it from inside the app, in
  Settings → Updates, on Android, Windows and macOS. The download continues
  where it stopped.
- Passage for macOS: a menu bar app for Apple silicon and Intel, with launch
  at login and connection-link imports.
- macOS builds have no Apple Developer ID signature or notarization.
  First-launch instructions are included in the ZIP.
- Fixes a crash on older Android versions when a link route starts its helper.
- Copy proxy link on Android now gives a socks5:// link, as on a computer. On
  a computer, the second link button also opens the link in an app that
  handles it.

## 0.6.0

- Adds a new connection type for links (HTTP).
- A shorter route bar lists individual link routes with their priorities.
- Passage for Windows: `passage.exe` shows a window like the phone app's and
  keeps running in the notification area. It is portable: settings and the
  link stay next to it, in `passage.ini` and `link.txt`.
- Auto remembers each network where it needed a server route and starts
  there at once the next time, instead of checking again first.
- Choosing another server route type now moves open connections to it at
  once.
- The network test shows how far each server route gets, step by step.
- `passage-cli -test` runs the network test once and prints it as JSON.

## 0.5.2

- When a server route cannot reach an address, Passage tries that route
  again for it after a few seconds instead of half a minute, so apps no
  longer stay on a slower route after a single failed connection.
- The app title and the `passage-cli` start line show the Passage version.

## 0.5.1

- On a computer, `passage-iroh` now listens only on the computer itself, so
  macOS and Windows no longer ask to allow incoming network connections.
- The website lists the downloads for Linux, macOS and Windows.

## 0.5.0

- My route: set the address of your own SOCKS5 proxy in Settings (for
  example 127.0.0.1:9050). It is tried first, then the link's routes, and
  can be chosen as the only route.
- `passage-cli` for Linux, macOS and Windows: the same proxy on a computer,
  with all connection types, in the release downloads.
- When a server refuses a connection, quick retries from apps are answered
  at once and no longer make Passage treat the connection as broken.

## 0.4.0

- Adds a new connection type for links (WSS).
- With several connections in a link, a backup starts after 2 seconds
  instead of waiting for a stuck connection to time out.
- The main screen lets you choose how Passage connects: automatically,
  through one of the link's connections, or directly.
- Proxy settings are shown as values you can tap to copy, with buttons to
  copy or open the proxy link.
- The status line is easier to read.
- A bug report button checks the network and shares a full report.
- Start and stop sit next to the proxy status.
- The CPU is kept awake only while a connection needs it; the separate
  setting is gone. Reports include battery readings.
- Fixes the proxy sometimes failing to restart for a minute after a stop.

## 0.3.2

- Fixes automatic routing when only the tunnel is reachable, including
  stalled Telegram connections and incorrect direct/offline status.
- Shows Telegram's route and connection checks when no mail app is connected.

## 0.3.1

- Adds an option to let the CPU sleep while Passage runs; keeping it awake
  remains enabled by default for reliable background connections.
- Fixes a crash when rotating the screen during a network test and keeps
  the test result across rotation.
- Saves startup errors, crashes and restart history for shared reports.
- Checks the background service less often while it is working; network
  changes still trigger a check.
- Fixes connections failing while a tunnel is still starting.
- Stops retrying refused destinations through iroh and keeps other
  destinations on their preferred connection.
- Limits local connections and closes pending connections when stopped.

## 0.3.0

- One link can carry several connections. Passage tries them in order and
  moves to the next when one doesn't get through.
- Links signed by the author are marked as verified; others ask before
  import.
- The status shows which connection mail and Telegram use, and the state of
  each one.
- Test network checks each connection separately.
- Simpler settings: probe hosts and the query-length option are gone.
- Links from earlier versions keep working.

## 0.2.1

- Improves automatic connection checks.
- Handles IPv4-only networks more reliably.
- Tunnel links can specify server IPv6 support.
- Starts the tunnel only when needed and stops it when unused.
- Smaller APKs.

## 0.2.0

- More ways to connect: when a direct connection doesn't get through,
  Passage tries other ways before the tunnel, and remembers per network
  what worked.
- Each mail server, and Telegram, gets its own route, so one server's
  trouble doesn't slow down the others.
- Works without a link: install it and start it; a link adds the tunnel.
- Links like `https://passage.gluek.info/link#…` open Passage and fill in
  the connection.
- **Test network** in the menu checks every server and every way at once;
  the result can be shared. **Check now** checks right away.
- The notification shows the current routes.
- After an update, the proxy turns itself back on if it was running.
- Explains why it needs notifications and running in the background.
- About lists the open-source licenses.

## 0.1.0

First public version.

- Local SOCKS5 proxy on `127.0.0.1` for other apps on the phone, with a
  random port, username and password; **Copy proxy link** sets up an app
  in one paste.
- Picks the connection automatically, or set it by hand: Auto, Always
  tunnel, Never tunnel.
- Set up with a `passage://` link: paste it, or tap it to open the app.
- Status screen, **Check now**, and a report you can send from the app.
- About shows the version and the signing certificate fingerprint.
- English and Russian.
- Android 7.0 and newer, 64-bit and 32-bit ARM phones.
