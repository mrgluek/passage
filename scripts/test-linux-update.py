#!/usr/bin/env python3
"""Checks the Linux app's update with a throwaway key and a local release.

Builds versions of the app, serves a signed update.json on 127.0.0.1 and
drives the running app through its window: an update, one whose program does
not start, a wrong signature and a folder that cannot be written, with the
system proxy switch on (a stand-in gsettings). Needs Linux and Go; nothing
outside a temporary folder is touched.
"""
import functools
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "core"
ROLLED_BACK = "The new version did not start, so Passage went back to the previous one."
OLD_PAC = "http://old.example.org/p.pac"
# gsettings keeping org.gnome.system.proxy in a file.
GSETTINGS = """#!/usr/bin/env python3
import json, pathlib, sys
store = pathlib.Path(sys.argv[0]).with_name("gsettings.json")
values = json.loads(store.read_text())
command, key = sys.argv[1], sys.argv[3]
if command == "get":
    print("'" + values[key] + "'")
elif command == "writable":
    print("true")
elif command == "set":
    values[key] = sys.argv[4].strip("'")
    store.write_text(json.dumps(values))
"""


def go(*args, **kwargs):
    return subprocess.run(["go", *args], check=True, cwd=CORE, **kwargs)


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Window:
    """The calls of the app's window."""

    def __init__(self, url):
        self.url = url
        self.base, self.token = url.split("/?t=")
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def call(self, method, arg=None):
        body = json.dumps({"token": self.token, "method": method, "arg": arg}).encode()
        with self.open(self.base + "/call", body, timeout=10) as response:
            out = json.load(response)
        if out.get("error"):
            raise RuntimeError(f"{method}: {out['error']}")
        return out["result"]

    def wait(self, what, probe, seconds=90):
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            try:
                last = probe()
                if last:
                    return last
            except (OSError, ValueError) as error:  # restarting
                last = error
            time.sleep(0.3)
        raise AssertionError(f"timed out waiting for {what}: {last}")

    def update_state(self, *states):
        def probe():
            update = self.call("view")["update"]
            return update if update["state"] in states else None
        return self.wait(f"update {states}", probe)

    def restarted(self, run):
        def probe():
            init = self.call("init")
            return init if init["run"] != run else None
        return self.wait("the restart", probe)


def main():
    if os.uname().sysname != "Linux":
        raise SystemExit("run on Linux")
    arch = subprocess.check_output(["go", "env", "GOARCH"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="passage-update-") as temporary:
        run(Path(temporary), arch)


def run(work, arch):
    dist = work / "dist"
    dist.mkdir()

    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def copyfile(self, source, output):
            try:
                super().copyfile(source, output)
            except (BrokenPipeError, ConnectionResetError):
                pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=str(dist)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    source = f"http://127.0.0.1:{server.server_port}"

    def keys():
        out = subprocess.check_output(["go", "run", "./cmd/passage-update-manifest", "keygen"], cwd=CORE, text=True)
        return dict(line.split("=", 1) for line in out.splitlines())

    key, other_key = keys(), keys()
    flags = (f"-X github.com/mrgluek/passage/core/update.PublicKey={key['PASSAGE_UPDATE_PUBLIC_KEY']} "
             f"-X github.com/mrgluek/passage/core/update.ExtraSources={source}")

    # Stand-ins: a helper that only has to run, and a program that does not start.
    stubs = work / "stubs"
    stubs.mkdir()
    (stubs / "helper.go").write_text('package main\nimport "fmt"\nvar v string\nfunc main() { fmt.Println("stub", v) }\n')
    (stubs / "broken.go").write_text('package main\nimport "os"\nfunc main() { os.Exit(3) }\n')
    env = dict(os.environ, CGO_ENABLED="0")

    def build(name, ldflags, what):
        out = work / name
        go("build", "-ldflags", ldflags, "-o", str(out), str(what), env=env)
        return out

    programs = {v: build(f"passage-{v}", f"{flags} -X main.version={v}", "./cmd/passage") for v in ("9.0.1", "9.0.2", "9.0.4")}
    programs["9.0.3"] = build("broken", "", stubs / "broken.go")
    helpers = {v: build(f"helper-{v}", f"-X main.v={v}", stubs / "helper.go") for v in programs}

    def archive(version):
        top = f"passage-{version}-linux-{arch}"
        path = dist / f"{top}.tar.gz"
        with tarfile.open(path, "w:gz") as out:
            out.add(programs[version], f"{top}/passage")
            out.add(helpers[version], f"{top}/passage-iroh")
            data = f"license of {version}\n".encode()
            entry = tarfile.TarInfo(f"{top}/LICENSE")
            entry.size = len(data)
            out.addfile(entry, io.BytesIO(data))
        return path

    def publish(version, signer):
        archive(version)
        others = ("arm64.apk", "armv7.apk", "x86_64.apk", "windows-amd64.zip", "darwin-arm64.zip", "darwin-amd64.zip",
                  f"linux-{'arm64' if arch == 'amd64' else 'amd64'}.tar.gz")
        for suffix in others:
            (dist / f"passage-{version}-{suffix}").write_bytes(b"fixture")
        go("run", "./cmd/passage-update-manifest", "sign", version, str(dist), env=dict(os.environ, **signer))

    with tarfile.open(archive("9.0.1")) as first:
        first.extractall(work / "my apps", filter="data")
    folder = work / "my apps" / f"passage-9.0.1-linux-{arch}"
    app = folder / "passage"

    home = work / "home"
    runtime = work / "run"
    (home / ".config/Passage").mkdir(parents=True)
    (home / "Downloads").mkdir()
    runtime.mkdir(mode=0o700)
    ini = home / ".config/Passage/passage.ini"
    ini.write_text("[proxy]\nrunning=false\nauth=true\nport=24567\nuser=keep\npass=keep\nauto_update=false\n")
    env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME")}
    bin_dir = work / "bin"
    bin_dir.mkdir()
    (bin_dir / "gsettings").write_text(GSETTINGS)
    (bin_dir / "gsettings").chmod(0o755)
    proxy = bin_dir / "gsettings.json"
    proxy.write_text(json.dumps({"mode": "none", "autoconfig-url": OLD_PAC}))
    env.update(HOME=str(home), XDG_RUNTIME_DIR=str(runtime), XDG_CURRENT_DESKTOP="GNOME",
               PATH=f"{bin_dir}{os.pathsep}{env['PATH']}")
    log = (work / "app.log").open("w")

    def address():
        out = subprocess.run([str(app), "-url"], env=env, capture_output=True, text=True, timeout=30)
        return out.stdout.strip()

    process = subprocess.Popen([str(app)], env=env, stdout=log, stderr=log, start_new_session=True)
    try:
        deadline = time.monotonic() + 30
        while not (url := address()):
            check(time.monotonic() < deadline, "did not start")
            time.sleep(0.2)
        window = Window(url)
        first = window.call("init")
        check(first["version"] == "9.0.1", first["version"])
        window.call("setAutostart", True)
        window.call("setSystemPAC", True)
        ours = json.loads(proxy.read_text())
        check(ours["mode"] == "auto" and ours["autoconfig-url"].endswith("/proxy.pac"), f"system proxy: {ours}")

        def files(version, what):
            check(digest(app) == digest(programs[version]), f"{what}: program")
            check(digest(folder / "passage-iroh") == digest(helpers[version]), f"{what}: helper")
            left = sorted(p.name for p in folder.iterdir())
            check(left == ["LICENSE", "passage", "passage-iroh"], f"{what}: {left}")

        def install(version):
            window.call("updateCheck")
            update = window.update_state("available", "error")
            check(update["version"] == version and update["state"] == "available", update)
            window.call("updateDownload")
            check(window.update_state("ready", "error")["state"] == "ready", "download")
            window.call("updateInstall")

        def same_process(version, what):
            check(process.poll() is None, f"{what}: the process ended")
            check(os.readlink(f"/proc/{process.pid}/exe") == str(app), f"{what}: another program in the process")
            check(address() == url, f"{what}: a second start reaches another instance")
            settings = window.call("settings")
            check(settings["autostart"] is True, f"{what}: start at sign-in is off")
            text = ini.read_text()
            check("port=24567" in text and "user=keep" in text, f"{what}: settings changed: {text}")
            view = window.call("view")
            check(view["pass"] == "keep", f"{what}: password changed")
            window.wait(f"{what}: the system proxy", lambda: json.loads(proxy.read_text()) == ours, 30)
            files(version, what)

        print("== update")
        publish("9.0.2", key)
        install("9.0.2")
        second = window.restarted(first["run"])
        check(second["version"] == "9.0.2", second["version"])
        same_process("9.0.2", "update")
        check(window.call("view")["subscription_notice"] == "", "a notice after a good update")

        print("== a version that does not start")
        publish("9.0.3", key)
        install("9.0.3")
        third = window.restarted(second["run"])
        check(third["version"] == "9.0.2", third["version"])
        same_process("9.0.2", "rollback")
        check(window.call("view")["subscription_notice"] == ROLLED_BACK, window.call("view")["subscription_notice"])

        print("== another signature")
        publish("9.0.4", other_key)
        window.call("updateCheck")
        update = window.update_state("error", "available", "current")
        check(update["state"] == "error" and "signature" in update["detail"] and source in update["detail"], update)
        files("9.0.2", "signature")

        if os.geteuid() != 0:
            print("== a folder that cannot be written")
            publish("9.0.4", key)
            folder.chmod(0o555)
            try:
                install("9.0.4")
                update = window.update_state("error", "manual")
                check(update["state"] == "manual" and str(folder) in update["error"], update)
                check(not update["ready"] and not update["home_action"], update)
                saved = home / "Downloads" / f"passage-9.0.4-linux-{arch}.tar.gz"
                check(digest(saved) == digest(dist / saved.name), "the archive is not in Downloads")
                check(window.call("init")["run"] == third["run"], "restarted")
                files("9.0.2", "read only")
            finally:
                folder.chmod(0o755)
        else:
            print("== a folder that cannot be written: skipped as root")

        window.call("quit")
        check(process.wait(timeout=30) == 0, "quit")
        after = json.loads(proxy.read_text())
        check(after == {"mode": "none", "autoconfig-url": OLD_PAC}, f"system proxy after quit: {after}")
        print("test-linux-update: ok")
    except BaseException:
        log.flush()
        print((work / "app.log").read_text())
        raise
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        subprocess.run([str(app), "-quit"], env=env, capture_output=True, timeout=60)
        server.shutdown()
        server.server_close()
        log.close()
        shutil.rmtree(work / "my apps", ignore_errors=True)


if __name__ == "__main__":
    main()
