#!/usr/bin/env bash
# Runs the Linux app from its release archive with throwaway settings and
# checks starting, a second start, passage:// links, quitting and the desktop
# files. Needs Linux and curl; the check against another user needs
# passwordless sudo, or root with runuser.
# Usage: test-linux.sh <passage-...-linux-<arch>.tar.gz>
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: $0 <archive.tar.gz>" >&2; exit 2; }
work=$(mktemp -d)
pid=""
cleanup() {
  [[ -z $pid ]] || kill "$pid" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
tar -C "$work" -xzf "$1"
apps=("$work"/passage-*/passage)
app=${apps[0]}
test -x "$app"
test -x "$(dirname "$app")/passage-iroh"

export HOME="$work/home dir" XDG_RUNTIME_DIR="$work/run"
unset XDG_CONFIG_HOME XDG_DATA_HOME DISPLAY WAYLAND_DISPLAY
mkdir -p "$HOME" "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
settings="$HOME/.config/Passage"

fail() {
  echo "FAIL: $*" >&2
  cat "$work"/*.log >&2 || true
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
start() { # [args...]: the first Passage, in the background
  "$app" "$@" >"$work/first.log" 2>&1 &
  pid=$!
  wait_for 20 "$app" -url >"$work/url" 2>/dev/null || fail "did not start"
  url=$(tail -1 "$work/url")
  base=${url%%/\?t=*}
  token=${url##*t=}
}
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@" || true; }
call() { # <method> [json argument]
  curl -sf --max-time 10 --data-binary "{\"token\":\"$token\",\"method\":\"$1\",\"arg\":${2:-null}}" "$base/call"
}

echo "== headless start"
start
grep -q "Open this address in a browser" "$work/first.log" || fail "no address printed"
grep -qF "$url" "$work/first.log" || fail "another address printed"
[[ $url == http://127.0.0.1:*/?t=* ]] || fail "unexpected address $url"
test -f "$settings/passage.ini" || fail "settings not in ~/.config/Passage"
[[ $(stat -c %a "$settings") == 700 ]] || fail "settings folder is open to others"
[[ $(stat -c %a "$settings/passage.lock") == 600 ]] || fail "lock file is open to others"
[[ $(status "$url") == 200 ]] || fail "window refused"
[[ $(status "$base/") == 403 ]] || fail "window without the token"
call init | grep -q '"web":true' || fail "init"

echo "== another user"
other=()
if [[ $EUID -eq 0 ]] && command -v runuser >/dev/null; then
  other=(runuser -u nobody --)
elif sudo -n -u nobody true 2>/dev/null; then
  other=(sudo -n -u nobody)
fi
if [[ ${#other[@]} -gt 0 ]]; then
  code=$("${other[@]}" curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$url" || true)
  [[ $code == 000 ]] || fail "another user got $code with the token"
  [[ $(status "$url") == 200 ]] || fail "window refused after it"
else
  echo "skipped: cannot run as another user"
fi

echo "== second start"
"$app" >"$work/second.log" 2>&1 || fail "second start"
grep -qF "$url" "$work/second.log" || fail "second start gave another address"
"$app" 'passage://add/#v2.test' >"$work/link.log" 2>&1 || fail "second start with a link"
call takeImport | grep -q 'passage://add#v2.test' || fail "link not handed over"
call takeImport | grep -q '"result":null' || fail "link handed over twice"
"$app" 'https://example.org/' >"$work/bad.log" 2>&1 || fail "second start with another address"
call takeImport | grep -q 'passage://invalid' || fail "a foreign address was passed on"

echo "== crash, then start"
kill -9 "$pid"
wait_for 10 gone "$pid" || fail "still running"
start
[[ $(status "$url") == 200 ]] || fail "window after a crash"

echo "== quit from the window"
call quit >/dev/null || fail "quit"
wait_for 20 gone "$pid" || fail "did not stop"
pid=""
"$app" -url >/dev/null 2>&1 && fail "-url without a running Passage"

echo "== desktop session"
mkdir "$work/bin"
for tool in xdg-open update-desktop-database; do
  printf '#!/bin/sh\necho "$@" >>"%s/%s.args"\n' "$work" "$tool" >"$work/bin/$tool"
done
# shellcheck disable=SC2016 # $1 and $@ belong to the stub
printf '#!/bin/sh\n[ "$1" = default ] && echo "$@" >>"%s/xdg-mime.args"\nexit 0\n' "$work" >"$work/bin/xdg-mime"
chmod +x "$work/bin"/*
system_path=$PATH
export PATH="$work/bin:$PATH" DISPLAY=:99
start 'passage://add/#v2.cold'
wait_for 10 test -s "$work/xdg-open.args" || fail "no browser opened"
grep -qF "$url" "$work/xdg-open.args" || fail "browser got another address"
! grep -qF "$url" "$work/first.log" || fail "address printed although the browser opened"
! tr '\0' ' ' <"/proc/$pid/cmdline" | grep -q 'passage://' || fail "the link stays on the command line"
call takeImport | grep -q 'passage://add#v2.cold' || fail "link from the first start"
entry="$HOME/.local/share/applications/info.gluek.passage.desktop"
wait_for 10 test -s "$work/xdg-mime.args" || fail "link handler not set"
grep -qF "Exec=$app %u" "$entry" || fail "menu entry"
grep -q '^MimeType=x-scheme-handler/passage;' "$entry" || fail "menu entry type"
test -s "$HOME/.local/share/icons/hicolor/scalable/apps/info.gluek.passage.svg" || fail "icon"
if command -v desktop-file-validate >/dev/null; then
  desktop-file-validate "$entry" || fail "menu entry is not valid"
fi

# The generic xdg-open of window managers reads the entry itself.
if [[ -x /usr/bin/xdg-open && -x /usr/bin/xdg-mime ]]; then
  echo "== xdg-open passage://"
  # Older xdg-utils split their folders at spaces, so a path without one.
  ln -s "$HOME/.local/share" "$work/data"
  generic=(env "PATH=$system_path" XDG_CURRENT_DESKTOP=X-Generic "XDG_DATA_HOME=$work/data")
  "${generic[@]}" /usr/bin/xdg-mime default info.gluek.passage.desktop x-scheme-handler/passage
  "${generic[@]}" timeout 20 /usr/bin/xdg-open 'passage://add/#v2.xdg' >"$work/xdg.log" 2>&1 </dev/null || true
  call takeImport | grep -q 'passage://add#v2.xdg' || fail "xdg-open did not reach Passage"
fi

echo "== sign-in entry"
auto="$HOME/.config/autostart/info.gluek.passage.desktop"
call setAutostart true >/dev/null || fail "autostart on"
grep -qF "Exec=$app -autostart" "$auto" || fail "sign-in entry"
call settings | grep -q '"autostart":true' || fail "autostart not shown as on"
if command -v desktop-file-validate >/dev/null; then
  desktop-file-validate "$auto" || fail "sign-in entry is not valid"
fi
"$app" -quit >/dev/null 2>&1 || fail "-quit"
wait_for 5 gone "$pid" || fail "-quit left it running"
: >"$work/xdg-open.args"
"$app" -autostart >"$work/first.log" 2>&1 &
pid=$!
wait_for 20 "$app" -url >"$work/url" 2>/dev/null || fail "did not start at sign-in"
sleep 1
[[ ! -s $work/xdg-open.args ]] || fail "a window at sign-in"
[[ ! -s $work/first.log ]] || fail "output at sign-in"

echo "== uninstall"
"$app" -uninstall >"$work/uninstall.log" 2>&1 || fail "uninstall"
wait_for 5 gone "$pid" || fail "uninstall left it running"
pid=""
for f in "$entry" "$auto" "$HOME/.local/share/icons/hicolor/scalable/apps/info.gluek.passage.svg"; do
  [[ ! -e $f ]] || fail "$f left"
done
test -f "$settings/passage.ini" || fail "settings removed"

echo "== portable copy"
unset DISPLAY
touch "$(dirname "$app")/passage.ini"
start
grep -qF "settings in $(dirname "$app")" "$work/first.log" || fail "not portable"
"$app" -quit >/dev/null 2>&1 || fail "-quit"
wait_for 5 gone "$pid" || fail "still running"
pid=""
echo "test-linux: ok"
