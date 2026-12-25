module github.com/mrgluek/passage/core

go 1.27.5

require (
	github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/text v0.45.0 // indirect
)

require (
	fyne.io/systray v1.12.2
	github.com/coder/websocket v1.8.17
	github.com/flynn/noise v1.1.0
	github.com/fxamacker/cbor/v2 v2.10.0
	github.com/getlantern/soar v0.2.6
	github.com/godbus/dbus/v5 v5.2.4
	github.com/jchv/go-webview2 v0.0.0-20260205173254-56598839c808
	github.com/mrgluek/passage-link v0.0.0
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
	golang.getoutline.org/sdk v0.1.1
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
)

replace github.com/mrgluek/passage-link => ./third_party/passage-link
