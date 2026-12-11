# iOS prototype

SwiftUI app over the Go core, linked as an xcframework. Foreground only: no Network Extension, no background modes, no paid entitlements. The iroh route is not available on iOS (it needs a helper process, which iOS does not allow); iroh routes in a link are skipped. Requires iOS 15 or newer.

## Build

Requires Xcode, Go (version from `core/go.mod`) and XcodeGen 2.46.0.

```bash
bash ios/build-core.sh           # builds ios/build/Passage.xcframework
cd ios && xcodegen generate
xcodebuild -project Passage.xcodeproj -scheme Passage \
  -destination 'platform=iOS Simulator,name=iPhone 17' build test
```

`project.yml` is the source of truth; the generated project and `build/` are ignored.

## Run on an iPhone with a free Apple ID

Builds signed with a free Personal Team expire after 7 days; install again from Xcode.

1. Run the build steps above, then open `ios/Passage.xcodeproj`.
2. Xcode > Settings > Accounts: add your Apple ID.
3. Select the Passage target > Signing & Capabilities: leave "Automatically manage signing" on and pick your Personal Team.
4. If Xcode says the Bundle Identifier is not available, change it (for example `info.gluek.passage.dev.yourname`).
5. To keep the team and bundle ID across `xcodegen generate`, copy `Local.xcconfig.example` to `Local.xcconfig` (ignored by git) and fill it in.
6. Connect the iPhone and trust the computer. On iOS 16 and newer, enable Settings > Privacy & Security > Developer Mode and restart when asked; iOS 15 has no Developer Mode step.
7. Pick the iPhone as the run destination and press Run.
8. On the phone: Settings > General > VPN & Device Management > your Apple ID > Trust.

## What it does

- Paste a Passage link and press "Add or replace routes"; press "Start proxy".
- It runs a local SOCKS5 proxy on `127.0.0.1` with the port, user and password shown on the screen (the "Proxy access" section; text is selectable).
- Point another app at it by hand: for example, in Telegram or Delta Chat add a SOCKS5 proxy with host `127.0.0.1`, that port, user and password.
- There is no system-wide VPN: only apps with their own proxy setting use it.

## Limits

- The proxy runs only while Passage is on screen. iOS suspends the app soon after it goes to the background, and the proxy stops answering; open Passage again to resume (it rechecks the network on activation).
- The iroh route is off. Other routes work as on other platforms.
- Settings are kept in the Keychain on the device.
