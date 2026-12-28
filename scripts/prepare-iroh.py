#!/usr/bin/env python3
"""Build the pinned iroh helper with explicit relay selection.

No arguments: the Android ABIs, 16-KB aligned, into the Android project.
`desktop <rust-target> <out-file>`: one Linux or macOS binary for passage-cli.
`test`: the tests of the patched QUIC crate.
"""
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
REV = "f82b67aa19b2afad0be02eb91a441d4867dbc722"
DIGEST = "2c207355486b64130097fc215c32106eabd6ef7cb5e12bd7cdf130b57b19e169"
IROH = "0.35.0"
QUIC = "0.13.0"
# The version line `passage-iroh --version` prints after the program name. The
# apps read it and compare it with their own copy of this file.
LABEL = (ROOT / "core/tunnel/iroh-helper.txt").read_text().strip()
TARGETS = {"arm64-v8a": ("aarch64-linux-android", "aarch64-linux-android"),
           "armeabi-v7a": ("armv7-linux-androideabi", "armv7a-linux-androideabi"),
           "x86_64": ("x86_64-linux-android", "x86_64-linux-android")}
def aligned(path):
    if not path.exists(): return False
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[5] != 1: return False
    wide = data[4] == 2
    offset = struct.unpack_from("<Q" if wide else "<I", data, 32 if wide else 28)[0]
    size, count = struct.unpack_from("<HH", data, 54 if wide else 42)
    loads = []
    for i in range(count):
        at = offset + i * size
        if struct.unpack_from("<I", data, at)[0] == 1:
            loads.append(struct.unpack_from("<Q" if wide else "<I", data, at + (48 if wide else 28))[0])
    return bool(loads) and min(loads) >= 16384

def prepare(work):
    archive = work / "source.tar.gz"
    with urllib.request.urlopen("https://codeload.github.com/weavedwires/dumbpipe-over-chatmail/tar.gz/" + REV, timeout=60) as response:
        archive.write_bytes(response.read(4 * 1024 * 1024))
    if hashlib.sha256(archive.read_bytes()).hexdigest() != DIGEST:
        raise SystemExit("helper source checksum mismatch")
    with tarfile.open(archive) as source: source.extractall(work, filter="data")
    source = work / ("dumbpipe-over-chatmail-" + REV)
    manifest = source / "Cargo.toml"
    package = re.search(r'^version = "([^"]+)"', manifest.read_text(), re.M).group(1)
    expected = "%s (%s), iroh %s, patches " % (package, REV[:7], IROH)
    if not LABEL.startswith(expected) or not LABEL[len(expected):].isdigit():
        raise SystemExit("core/tunnel/iroh-helper.txt does not match the pinned source: %r, expected %r<n>" % (LABEL, expected))
    manifest.write_text(manifest.read_text().replace('iroh = { version = "0.35", default-features = false }', 'iroh = { version = "0.35", default-features = false, features = ["test-utils"] }'))
    main = source / "src/main.rs"
    text = re.sub(r'const DEFAULT_RELAYS: &\[&str\] = &\[.*?\];', 'const DEFAULT_RELAYS: &[&str] = &[];', main.read_text(), flags=re.S)
    text = text.replace('builder = builder.relay_mode(RelayMode::Custom(DEFAULT_RELAY_MAP.clone()));', 'anyhow::bail!("an explicit relay is required");')
    text = text.replace('let endpoint = builder.bind().await.context("failed to bind endpoint")?;', 'if common.no_direct { builder = builder.path_selection(iroh::endpoint::PathSelection::RelayOnly); }\n    let endpoint = builder.bind().await.context("failed to bind endpoint")?;')
    # A slow upload must not be cut after local EOF: wait for the peer's acknowledgement as long as the forwarding idle timeout (a lost peer ends the wait through the connection idle limit).
    stopped = "const STOPPED_TIMEOUT: Duration = Duration::from_secs(10);"
    if text.count(stopped) != 1: raise SystemExit("helper stop timeout not found")
    text = text.replace(stopped, "const STOPPED_TIMEOUT: Duration = Duration::from_secs(2400);")
    # SIGTERM closes the endpoint like SIGINT does.
    signal = "                if tokio::signal::ctrl_c().await.is_ok() {\n                    cancel.cancel();\n                }\n"
    if text.count(signal) != 1: raise SystemExit("helper signal handler not found")
    text = text.replace(signal, "                #[cfg(unix)]\n                if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {\n                    let cancel = cancel.clone();\n                    tokio::spawn(async move {\n                        term.recv().await;\n                        cancel.cancel();\n                    });\n                }\n" + signal)
    # With direct paths on: one stderr line per change of the connection type to the remote, read by the app (core/tunnel/iroh_path.go).
    dial = "    let addr = dial_addr(&args.ticket, args.common.no_direct);\n"
    online = "async fn wait_online(endpoint: &Endpoint) {"
    if text.count(dial) != 3 or text.count(online) != 1: raise SystemExit("helper connect code not found")
    text = text.replace(dial, dial + "    if !args.common.no_direct {\n        report_path(&endpoint, addr.node_id);\n    }\n")
    text = text.replace(online, """/// Prints the connection type to the remote on stderr whenever it changes.
fn report_path(endpoint: &Endpoint, node: iroh::NodeId) {
    let endpoint = endpoint.clone();
    tokio::spawn(async move {
        let mut last = "";
        while !endpoint.is_closed() {
            if let Ok(mut watcher) = endpoint.conn_type(node) {
                while let Ok(kind) = watcher.get() {
                    let name = match kind {
                        iroh::endpoint::ConnectionType::Direct(_) => "direct",
                        iroh::endpoint::ConnectionType::Relay(_) => "relay",
                        iroh::endpoint::ConnectionType::Mixed(..) => "mixed",
                        iroh::endpoint::ConnectionType::None => "none",
                    };
                    if name != last {
                        eprintln!("passage-iroh path {name}");
                        last = name;
                    }
                    if watcher.updated().await.is_err() {
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });
}

""" + online)
    if text.count("#[clap(version)]") != 1: raise SystemExit("helper version attribute not found")
    text = text.replace("#[clap(version)]", '#[clap(version = "%s")]' % LABEL)
    main.write_text(text)
    crate = work / "iroh.crate"
    with urllib.request.urlopen("https://static.crates.io/crates/iroh/iroh-%s.crate" % IROH, timeout=60) as response:
        crate.write_bytes(response.read(4 * 1024 * 1024))
    if hashlib.sha256(crate.read_bytes()).hexdigest() != "6ca758f4ce39ae3f07de922be6c73de6a48a07f39554e78b5745585652ce38f5":
        raise SystemExit("iroh source checksum mismatch")
    vendor = source / "vendor"
    vendor.mkdir()
    with tarfile.open(crate) as archive: archive.extractall(vendor, filter="data")
    utilities = vendor / "iroh-0.35.0/src/test_utils.rs"
    utilities.write_text(utilities.read_text().replace("let config = ServerConfig {", "let config = ServerConfig {\n        metrics_addr: None,", 1))
    # No port mapping requests to the local router, also with direct paths on.
    magicsock = vendor / "iroh-0.35.0/src/magicsock.rs"
    old = "portmapper::Client::with_metrics(Default::default(), metrics)"
    if old not in magicsock.read_text(): raise SystemExit("iroh port mapper not found")
    magicsock.write_text(magicsock.read_text().replace(old, "portmapper::Client::with_metrics(portmapper::Config { enable_upnp: false, enable_pcp: false, enable_nat_pmp: false }, metrics)"))
    # The fixed relay becomes the home relay before any report, so the start
    # never waits for probes and addresses are exchanged through it. Relay
    # only (--no-direct): no network probes at all, so no probe packets or
    # requests go to the relay host.
    text = magicsock.read_text()
    for old, new in (
        ("    net_report_config: net_report::Options,\n", "    net_report_config: net_report::Options,\n    relay_only: bool,\n"),
        ("                    net_report_config,\n", "                    net_report_config,\n                    relay_only: matches!(path_selection, PathSelection::RelayOnly),\n"),
        ("        let relay_map = self.msock.relay_map.clone();\n        let opts = self.net_report_config.clone();\n",
         "        if self.msock.my_relay().is_none() || self.relay_only {\n            let relay = self.pick_relay_fallback();\n            self.set_nearest_relay(relay);\n        }\n"
         "        if self.relay_only {\n            self.msg_sender.send(ActorMessage::NetReport(Ok(None), why)).await.ok();\n            return;\n        }\n"
         "        let relay_map = self.msock.relay_map.clone();\n        let opts = self.net_report_config.clone();\n"),
    ):
        if text.count(old) != 1: raise SystemExit("iroh network report code not found: " + old.strip())
        text = text.replace(old, new)
    magicsock.write_text(text)
    # Data goes on a direct path only once a ping confirmed it: an unconfirmed
    # or outdated address gets pings, and the data stays on the relay, so a
    # network that drops UDP to the exit does not get every packet twice.
    node_state = vendor / "iroh-0.35.0/src/magicsock/node_map/node_state.rs"
    text = node_state.read_text(encoding="utf-8")
    for old in (
        "                trace!(%addr, \"UdpSendAddr is outdated, use it together with relay\");\n                (Some(addr), self.relay_url())\n",
        "                trace!(%addr, \"UdpSendAddr is unconfirmed, use it together with relay\");\n                (Some(addr), self.relay_url())\n",
    ):
        if text.count(old) != 1: raise SystemExit("iroh send address code not found: " + old.strip())
        text = text.replace(old, old.replace("(Some(addr), self.relay_url())", "match self.relay_url() {\n                    Some(relay) => (None, Some(relay)),\n                    None => (Some(addr), None),\n                }"))
    node_state.write_text(text, encoding="utf-8")
    # iroh never removes the RTT entry of a closed connection, so memory grows with every connection: wake all entries every 30 s and end those of closed connections.
    rtt_actor = vendor / "iroh-0.35.0/src/endpoint/rtt_actor.rs"
    text = rtt_actor.read_text(encoding="utf-8")
    for old, new in (
        ("use crate::{magicsock::ConnectionType, metrics::MagicsockMetrics, watchable::WatcherStream};\n",
         "use crate::{\n    magicsock::ConnectionType,\n    metrics::MagicsockMetrics,\n    watchable::{Watchable, WatcherStream},\n};\n\n"
         "/// How often the entries of closed connections are removed.\nconst SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);\n"),
        ("            connection_events: Default::default(),\n",
         "            connection_events: Default::default(),\n            sweep: Watchable::new(0),\n"),
        ("    connection_events: MergeUnbounded<MappedStream>,\n",
         "    connection_events: MergeUnbounded<MappedStream>,\n    /// Bumped to wake every entry, so those of closed connections can end.\n    sweep: Watchable<u64>,\n"),
        ("    stream: WatcherStream<ConnectionType>,\n",
         "    stream: WatcherStream<ConnectionType>,\n    sweep: WatcherStream<u64>,\n"),
        ("        match Pin::new(&mut self.stream).poll_next(cx) {\n",
         "        // Poll until pending so the sweep waker stays registered.\n        let mut swept = false;\n"
         "        while let Poll::Ready(Some(_)) = Pin::new(&mut self.sweep).poll_next(cx) {\n            swept = true;\n        }\n"
         "        if swept && !self.connection.is_alive() {\n            debug!(\"dropping the entry of a closed connection\");\n            return Poll::Ready(None);\n        }\n"
         "        match Pin::new(&mut self.stream).poll_next(cx) {\n"),
        ("        loop {\n            tokio::select! {\n",
         "        let mut sweep_tick = n0_future::time::interval(SWEEP_INTERVAL);\n        let mut sweeps = 0u64;\n        loop {\n            tokio::select! {\n"),
        ("                event = self.connection_events.next(), if !self.connection_events.is_empty() => {\n",
         "                _ = sweep_tick.tick() => {\n                    sweeps += 1;\n                    self.sweep.set(sweeps).ok();\n                }\n"
         "                event = self.connection_events.next(), if !self.connection_events.is_empty() => {\n"),
        ("            stream: conn_type_changes,\n",
         "            stream: conn_type_changes,\n            sweep: self.sweep.watch().stream_updates_only(),\n"),
    ):
        if text.count(old) != 1: raise SystemExit("iroh rtt actor code not found: " + old.strip())
        text = text.replace(old, new)
    rtt_actor.write_text(text, encoding="utf-8")
    # QUIC fixes that no iroh-quinn-proto release for iroh 0.35 has.
    crate = work / "iroh-quinn-proto.crate"
    with urllib.request.urlopen("https://static.crates.io/crates/iroh-quinn-proto/iroh-quinn-proto-%s.crate" % QUIC, timeout=60) as response:
        crate.write_bytes(response.read(4 * 1024 * 1024))
    if hashlib.sha256(crate.read_bytes()).hexdigest() != "929d5d8fa77d5c304d3ee7cae9aede31f13908bd049f9de8c7c0094ad6f7c535":
        raise SystemExit("iroh-quinn-proto source checksum mismatch")
    with tarfile.open(crate) as archive: archive.extractall(vendor, filter="data")
    quic = vendor / ("iroh-quinn-proto-" + QUIC)
    # The ceiling keeps git from treating the folder as part of an outer repository.
    subprocess.run(["git", "-c", "core.autocrlf=false", "apply", str(ROOT / "scripts/iroh-quinn-proto.patch")],
                   cwd=quic, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(vendor)), check=True)
    with manifest.open("a") as manifest_file:
        manifest_file.write('\n[patch.crates-io]\niroh = { path = "vendor/iroh-0.35.0" }\niroh-quinn-proto = { path = "vendor/iroh-quinn-proto-%s" }\n' % QUIC)
    shutil.copyfile(ROOT / "scripts/iroh.Cargo.lock", source / "Cargo.lock")
    return source

def android():
    outputs = {abi: ROOT / "android/app/src/main/nativeLibs" / abi / "libpassage_iroh.so" for abi in TARGETS}
    stamp = ROOT / "android/app/src/main/nativeLibs/.iroh-build"
    # Rebuild when the script, the lockfile or a patch file changes.
    inputs = hashlib.sha256(b"".join((ROOT / "scripts" / name).read_bytes() for name in ("prepare-iroh.py", "iroh.Cargo.lock", "iroh-quinn-proto.patch"))).hexdigest()
    expected = REV + " 16384 " + LABEL + " " + inputs
    if stamp.exists() and stamp.read_text().strip() == expected and all(aligned(p) for p in outputs.values()):
        return
    ndk = Path(os.environ["ANDROID_HOME"]) / "ndk/27.2.12479018/toolchains/llvm/prebuilt" / ("darwin-x86_64" if platform.system() == "Darwin" else "linux-x86_64")
    with tempfile.TemporaryDirectory(prefix="passage-iroh-build-") as temporary:
        source = prepare(Path(temporary))
        for abi, (target, clang) in TARGETS.items():
            env = dict(os.environ)
            env.setdefault("CARGO_TARGET_DIR", str(ROOT / "android/build/iroh-target"))
            name = target.upper().replace("-", "_")
            compiler = str(ndk / "bin" / (clang + "24-clang"))
            env["CARGO_TARGET_" + name + "_LINKER"] = compiler
            env["CC_" + target.replace("-", "_")] = compiler
            env["AR_" + target.replace("-", "_")] = str(ndk / "bin/llvm-ar")
            flags = "-C link-arg=-Wl,-z,max-page-size=16384"
            if env.get("PASSAGE_RUST_SYSROOT"):
                flags += " --sysroot=" + env["PASSAGE_RUST_SYSROOT"]
            else:
                subprocess.run(["rustup", "target", "add", target], check=True)
            env["CARGO_TARGET_" + name + "_RUSTFLAGS"] = flags
            subprocess.run(["cargo", "build", "--locked", "--release", "--target", target], cwd=source, env=env, check=True)
            binary = Path(env["CARGO_TARGET_DIR"]) / target / "release/dumbpipe"
            if not aligned(binary): raise SystemExit("helper does not have 16-KB alignment")
            outputs[abi].parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(binary, outputs[abi]); outputs[abi].chmod(0o755)
    stamp.write_text(expected + "\n")

def desktop(target, output):
    with tempfile.TemporaryDirectory(prefix="passage-iroh-build-") as temporary:
        source = prepare(Path(temporary))
        env = dict(os.environ)
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "core/build/iroh-target"))
        if target.endswith("-musl"):
            env.setdefault("CC_" + target.replace("-", "_"), "musl-gcc")
        if target.endswith("-windows-msvc"):
            # Link the C runtime in: Windows does not include VCRUNTIME140.dll.
            name = "CARGO_TARGET_%s_RUSTFLAGS" % target.upper().replace("-", "_")
            env[name] = (env.get(name, "") + " -C target-feature=+crt-static").strip()
        if shutil.which("rustup"):
            subprocess.run(["rustup", "target", "add", target], check=True)
        subprocess.run(["cargo", "build", "--locked", "--release", "--target", target], cwd=source, env=env, check=True)
        output = Path(output)
        output.parent.mkdir(parents=True, exist_ok=True)
        binary = "dumbpipe.exe" if "windows" in target else "dumbpipe"
        shutil.copyfile(Path(env["CARGO_TARGET_DIR"]) / target / "release" / binary, output)
        output.chmod(0o755)
        if "windows" in target:
            subprocess.run([sys.executable, "-I", str(ROOT / "scripts/check-pe-imports.py"), str(output)], check=True)
        # Runs when the host can execute the target (cross builds are skipped).
        try:
            printed = subprocess.run([str(output.resolve()), "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
        except OSError:
            print("skipping the helper version check: the target does not run on this host")
            return
        print("helper version: " + printed)
        if printed.split(" ", 1)[-1] != LABEL:
            raise SystemExit("helper prints %r, core/tunnel/iroh-helper.txt says %r" % (printed, LABEL))

def test():
    with tempfile.TemporaryDirectory(prefix="passage-iroh-build-") as temporary:
        source = prepare(Path(temporary))
        env = dict(os.environ)
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "core/build/iroh-target"))
        crate = source / "vendor" / ("iroh-quinn-proto-" + QUIC)
        # Start from the pinned versions; cargo adds the test dependencies.
        shutil.copyfile(ROOT / "scripts/iroh.Cargo.lock", crate / "Cargo.lock")
        subprocess.run(["cargo", "test"], cwd=crate, env=env, check=True)

if len(sys.argv) == 4 and sys.argv[1] == "desktop":
    desktop(sys.argv[2], sys.argv[3])
elif sys.argv[1:] == ["test"]:
    test()
elif len(sys.argv) == 1:
    android()
else:
    raise SystemExit("usage: prepare-iroh.py [desktop <rust-target> <out-file> | test]")
