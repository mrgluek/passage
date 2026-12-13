package main

import (
	"path/filepath"
	"testing"
)

func TestSmartOffSettingRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), iniName)
	s := defaultSettings()
	if s.SmartOff {
		t.Fatal("smart bypass is off by default")
	}
	s.SmartOff = true
	if err := s.save(path); err != nil {
		t.Fatal(err)
	}
	got, _, err := loadSettings(path)
	if err != nil || !got.SmartOff {
		t.Fatalf("loaded %+v, %v", got.SmartOff, err)
	}
	s.SmartOff = false
	s.save(path)
	if got, _, _ := loadSettings(path); got.SmartOff {
		t.Fatal("switched on again, but loaded off")
	}
}
