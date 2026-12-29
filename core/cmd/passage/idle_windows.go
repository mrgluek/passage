package main

import (
	"errors"
	"path/filepath"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	winDesktop atomic.Pointer[desktop]

	getLastInputInfo          = user32.NewProc("GetLastInputInfo")
	getTickCount              = kernel32.NewProc("GetTickCount")
	queryNotificationState    = windows.NewLazySystemDLL("shell32.dll").NewProc("SHQueryUserNotificationState")
	wtsapi32                  = windows.NewLazySystemDLL("wtsapi32.dll")
	wtsQuerySessionInfomation = wtsapi32.NewProc("WTSQuerySessionInformationW")
	wtsFreeMemory             = wtsapi32.NewProc("WTSFreeMemory")
)

// machine needs no administrator rights.
func (winPlatform) machine() (machineState, error) {
	var m machineState
	d := winDesktop.Load()
	if d == nil {
		return m, errors.New("no desktop")
	}
	in := struct{ size, time uint32 }{size: 8}
	if r, _, err := getLastInputInfo.Call(uintptr(unsafe.Pointer(&in))); r == 0 {
		return m, err
	}
	now, _, _ := getTickCount.Call()
	m.InputIdle = time.Duration(uint32(now)-in.time) * time.Millisecond // wraps with the counter
	var state int32
	if err := queryNotificationState.Find(); err != nil {
		return m, err
	}
	if r, _, _ := queryNotificationState.Call(uintptr(unsafe.Pointer(&state))); int32(r) < 0 {
		return m, errors.New("notification state unknown")
	}
	m.FullScreen = fullScreenState(state)
	m.Locked = sessionLocked()
	m.WindowOpen = d.windowOpen()
	exe, err := programPath()
	if err != nil {
		return m, err
	}
	m.SinceInstall = sinceInstall(filepath.Dir(exe), time.Now())
	return m, nil
}

// sessionLocked is false when unknown: then the input time decides.
func sessionLocked() bool {
	const currentSession, sessionInfoEx = 0xFFFFFFFF, 25
	var buf *[5]int32 // WTSINFOEXW: Level, padding, SessionId, SessionState, SessionFlags
	var n uint32
	if wtsQuerySessionInfomation.Find() != nil {
		return false
	}
	r, _, _ := wtsQuerySessionInfomation.Call(0, currentSession, sessionInfoEx,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return false
	}
	defer wtsFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	return n >= uint32(unsafe.Sizeof(*buf)) && buf[0] == 1 && buf[4] == 0 // WTS_SESSIONSTATE_LOCK
}
