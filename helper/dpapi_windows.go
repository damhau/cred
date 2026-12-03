//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// dpapi calls CryptProtectData the way .NET's ProtectedData does (current user, no UI), so the blobs PowerShell made
// open here and the other way round.
type dpapi struct{}

func (dpapi) protect(data, entropy []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptProtectData(blob(data), nil, optional(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return take(&out), nil
}

func (dpapi) unprotect(data, entropy []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(data), nil, optional(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return take(&out), nil
}

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func optional(b []byte) *windows.DataBlob {
	if b == nil {
		return nil
	}
	return blob(b)
}

// take copies DPAPI's output, then wipes and frees the buffer DPAPI allocated.
func take(out *windows.DataBlob) []byte {
	if out.Data == nil {
		return []byte{}
	}
	buf := unsafe.Slice(out.Data, out.Size)
	b := make([]byte, len(buf))
	copy(b, buf)
	clear(buf)
	windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.Data))))
	return b
}
