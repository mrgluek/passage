package vault

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DPAPIName is the key file of a Scoop install.
const DPAPIName = "key.dpapi"

var dpapiEntropy = []byte("passage vault key v1")

// DPAPI keeps the key under the Windows data protection of the current
// user. The file is useless on another machine, for another user, and after
// a restore that brings back a different profile.
type DPAPI struct{ Path string }

func (DPAPI) Kind() string { return "dpapi" }

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func (d DPAPI) Load() ([]byte, error) {
	b, err := os.ReadFile(d.Path)
	if os.IsNotExist(err) {
		return nil, ErrNoKey
	}
	if err != nil {
		return nil, err
	}
	var out windows.DataBlob
	if err = windows.CryptUnprotectData(blob(b), nil, blob(dpapiEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		// Another user, another machine or a restored profile: permanent.
		return nil, errors.Join(ErrKeyLost, err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	key := make([]byte, out.Size)
	copy(key, unsafe.Slice(out.Data, out.Size))
	return key, nil
}

func (d DPAPI) Save(key []byte) error {
	var out windows.DataBlob
	if err := windows.CryptProtectData(blob(key), nil, blob(dpapiEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return writeAtomic(d.Path, append([]byte(nil), unsafe.Slice(out.Data, out.Size)...))
}

func (d DPAPI) Remove() error {
	err := os.Remove(d.Path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
