#!/usr/bin/env bash
# Checks the Linux app's system proxy switch with the real GNOME and KDE
# settings tools (on KDE both are set), throwaway settings and a session bus of its own: on, off,
# quit, a signal, a crash, sign-in restore and uninstall. Needs Linux, curl,
# dbus-run-session, gsettings with the GNOME schema and dconf, and for KDE
# kwriteconfig5 or 6; a desktop whose tools are missing fails the run unless
# it is left out of the second argument.
# Usage: test-linux-proxy.sh <passage-...-linux-<arch>.tar.gz> ["gnome kde"]
set -euo pipefail

[[ $# -ge 1 ]] || { echo "usage: $0 <archive.tar.gz> [\"gnome kde\"]" >&2; exit 2; }

if [[ -z ${PASSAGE_PROXY_TEST:-} ]]; then
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  mkdir -p "$work/home" "$work/run"
  chmod 700 "$work/run"
  tar -C "$work" -xzf "$1"
  # The bus starts dconf with this environment, so it writes to the home here.
  env -u DISPLAY -u WAYLAND_DISPLAY -u XDG_CONFIG_HOME -u XDG_DATA_HOME -u XDG_CACHE_HOME \
    HOME="$work/home" XDG_RUNTIME_DIR="$work/run" PASSAGE_PROXY_TEST="$work" \
    dbus-run-session -- "$0" "$@"
  exit 0
fi

work=$PASSAGE_PROXY_TEST
apps=("$work"/passage-*/passage)
app=${apps[0]}
settings="$HOME/.config/Passage"
restore="$HOME/.config/autostart/info.gluek.passage-restore-proxy.desktop"
pid=""
trap '[[ -z $pid ]] || kill "$pid" 2>/dev/null || true' EXIT

fail() {
  echo "FAIL: $*" >&2
  cat "$work/app.log" "$settings/passage.log" >&2 || true
  exit 1
}
wait_for() { # <seconds> <command...>
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < end)) || return 1
    sleep 0.2
  done
}
gone() { ! kill -0 "$1" 2>/dev/null; }
absent() { [[ ! -e $1 ]]; }
start() {
  "$app" >"$work/app.log" 2>&1 &
  pid=$!
  wait_for 20 "$app" -url >"$work/url" 2>/dev/null || fail "did not start"
  url=$(tail -1 "$work/url")
  base=${url%%/\?t=*}
  token=${url##*t=}
}
call() { # <method> [json argument]
  curl -sf --max-time 30 --data-binary "{\"token\":\"$token\",\"method\":\"$1\",\"arg\":${2:-null}}" "$base/call"
}
quit() {
  "$app" -quit >/dev/null 2>&1 || fail "-quit"
  wait_for 20 gone "$pid" || fail "still running"
  pid=""
}
pac() { sed -n 's/^browser_port=/http:\/\/127.0.0.1:/p' "$settings/passage.ini" | sed 's/$/\/proxy.pac/'; }

# state prints the settings as "kind address"; previous sets the user's own
# proxy settings, unused, before the switch is touched.
gnome_state() { echo "$(gsettings get org.gnome.system.proxy mode) $(gsettings get org.gnome.system.proxy autoconfig-url)"; }
gnome_previous() {
  gsettings set org.gnome.system.proxy autoconfig-url 'http://old.example.org/p.pac'
  gsettings set org.gnome.system.proxy mode none
}
# shellcheck disable=SC2034 # read through $name
gnome_before="'none' 'http://old.example.org/p.pac'"
gnome_on() { echo "'auto' '$(pac)'"; }
gnome_manual() { gsettings set org.gnome.system.proxy mode manual; }
gnome_manual_state() { echo "'manual' 'http://old.example.org/p.pac'"; }

kread() { "kreadconfig$kv" --file kioslaverc --group "Proxy Settings" --key "$1"; }
kwrite() { "kwriteconfig$kv" --file kioslaverc --group "Proxy Settings" --key "$1" "$2"; }
# On KDE the switch sets gsettings too; a manual change there is to KDE only.
kde_state() { echo "$(kread ProxyType) $(kread 'Proxy Config Script') | $(gnome_state)"; }
kde_previous() {
  gnome_previous
  kwrite 'Proxy Config Script' 'http://old.example.org/p.pac'
  kwrite ProxyType 0
}
# shellcheck disable=SC2034 # read through $name
kde_before="0 http://old.example.org/p.pac | $gnome_before"
kde_on() { echo "2 $(pac) | $(gnome_on)"; }
kde_manual() { kwrite ProxyType 1; }
kde_manual_state() { echo "1 http://old.example.org/p.pac | $gnome_before"; }

kv=""
for v in 6 5; do
  if command -v "kwriteconfig$v" >/dev/null && command -v "kreadconfig$v" >/dev/null; then kv=$v && break; fi
done

for desktop in ${2:-gnome kde}; do
  echo "== $desktop"
  export XDG_CURRENT_DESKTOP=${desktop^^}
  [[ $desktop != kde || -n $kv ]] || fail "no kwriteconfig"
  # Not all of .config: the running dconf service holds its database there.
  rm -rf "$HOME/.config/Passage" "$HOME/.config/autostart" "$HOME/.config/kioslaverc"
  "${desktop}_previous"
  name="${desktop}_before"
  before=${!name}
  [[ $("${desktop}_state") == "$before" ]] || fail "cannot set up: $("${desktop}_state")"
  is() { [[ $("${desktop}_state") == "$1" ]]; }
  expect() { wait_for 10 is "$1" || fail "$2: $("${desktop}_state"), want $1"; }

  start
  call view | grep -q '"system":true' || fail "no switch"
  call setSystemPAC true >/dev/null || fail "switch on"
  expect "$("${desktop}_on")" "on"
  curl -sf --max-time 5 "$(pac)" | grep -q FindProxyForURL || fail "no proxy.pac at the address"
  wait_for 10 test -s "$restore" || fail "no sign-in restore entry"
  grep -qF "Exec=$app -restore-proxy" "$restore" || fail "restore entry: $(cat "$restore")"
  call setSystemPAC false >/dev/null || fail "switch off"
  expect "$before" "off"
  wait_for 10 absent "$restore" || fail "restore entry kept after off"

  call setSystemPAC true >/dev/null
  quit
  expect "$before" "quit"
  [[ ! -e $restore ]] || fail "restore entry kept after quit"

  start # the switch is still on
  expect "$("${desktop}_on")" "next start"
  kill -TERM "$pid"
  wait_for 20 gone "$pid" || fail "SIGTERM did not stop it"
  pid=""
  expect "$before" "SIGTERM"

  start
  expect "$("${desktop}_on")" "start after a signal"
  wait_for 10 test -s "$restore" || fail "no restore entry"
  kill -9 "$pid"
  wait_for 10 gone "$pid" || fail "kill"
  pid=""
  is "$("${desktop}_on")" || fail "changed by itself after a crash"
  "$app" -restore-proxy >"$work/restore.log" 2>&1 || fail "-restore-proxy: $(cat "$work/restore.log")"
  expect "$before" "sign-in restore after a crash"
  [[ ! -e $restore ]] || fail "restore entry kept after restoring"
  grep -q '^system_pac=true' "$settings/passage.ini" || fail "the switch was forgotten"

  start
  expect "$("${desktop}_on")" "start after a restore"
  # A running Passage looks after its own settings.
  "$app" -restore-proxy >/dev/null 2>&1 || fail "-restore-proxy while running"
  is "$("${desktop}_on")" || fail "restored under a running Passage"
  # What the user changes afterwards is left alone.
  "${desktop}_manual"
  manual=$("${desktop}_manual_state")
  quit
  expect "$manual" "quit after the user chose a manual proxy"

  # And a manual proxy is not replaced.
  start
  call view | grep -q '"on":false' || fail "switch shown on over a manual proxy"
  call setSystemPAC true >/dev/null || fail "switch call"
  is "$manual" || fail "a manual proxy was replaced: $("${desktop}_state")"
  quit

  "${desktop}_previous"
  start
  call setSystemPAC true >/dev/null
  expect "$("${desktop}_on")" "on before uninstall"
  "$app" -uninstall >"$work/uninstall.log" 2>&1 || fail "uninstall"
  wait_for 20 gone "$pid" || fail "uninstall left it running"
  pid=""
  expect "$before" "uninstall"
  [[ ! -e $restore ]] || fail "restore entry left by uninstall"

  # Uninstall after a crash restores too.
  start
  expect "$("${desktop}_on")" "start after uninstall"
  kill -9 "$pid"
  wait_for 10 gone "$pid" || fail "kill"
  pid=""
  "$app" -uninstall >"$work/uninstall.log" 2>&1 || fail "uninstall after a crash"
  expect "$before" "uninstall after a crash"
done
echo "test-linux-proxy: ok"
