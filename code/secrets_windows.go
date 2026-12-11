//go:build windows

package main

// Windows: the wrap key is protected with DPAPI (CryptProtectData), which ties it to the
// signed-in Windows user, and the protected blob is stored in <dir>/secrets.key. Another
// account on the PC, or a copy of the directory on another PC, cannot unprotect it.
// Called through syscall the same way the clipboard code calls Win32.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	procLocalFree          = kernel32.NewProc("LocalFree")
)

const cryptprotectUIForbidden = 0x1

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func newBlob(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

func (b *dataBlob) bytes() []byte {
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

var dpapiEntropy = []byte("backchannel secrets v1")

func dpapiProtect(plain []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := procCryptProtectData.Call(uintptr(unsafe.Pointer(newBlob(plain))), 0,
		uintptr(unsafe.Pointer(newBlob(dpapiEntropy))), 0, 0, cryptprotectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, fmt.Errorf("CryptProtectData: %v", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return out.bytes(), nil
}

func dpapiUnprotect(sealed []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := procCryptUnprotectData.Call(uintptr(unsafe.Pointer(newBlob(sealed))), 0,
		uintptr(unsafe.Pointer(newBlob(dpapiEntropy))), 0, 0, cryptprotectUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, fmt.Errorf("CryptUnprotectData: %v", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return out.bytes(), nil
}

func platformKeyStores() []keyStore { return []keyStore{dpapiStore{}} }

type dpapiStore struct{}

func (dpapiStore) name() string { return "dpapi" }

func (dpapiStore) where(dir, _ string) string {
	return filepath.Join(dir, "secrets.key") + " (protected with DPAPI for this Windows user)"
}

func (dpapiStore) get(dir, _ string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, "secrets.key"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoKey
	}
	if err != nil {
		return nil, err
	}
	return dpapiUnprotect(b)
}

func (dpapiStore) set(dir, _ string, key []byte) error {
	sealed, err := dpapiProtect(key)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, "secrets.key"), sealed, 0o600)
}

func (dpapiStore) del(dir, _ string) error {
	err := os.Remove(filepath.Join(dir, "secrets.key"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
