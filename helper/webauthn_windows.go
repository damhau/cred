//go:build windows

package main

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	webauthnDLL         = windows.NewLazySystemDLL("webauthn.dll")
	procGetAPIVersion   = webauthnDLL.NewProc("WebAuthNGetApiVersionNumber")
	procMakeCredential  = webauthnDLL.NewProc("WebAuthNAuthenticatorMakeCredential")
	procGetAssertion    = webauthnDLL.NewProc("WebAuthNAuthenticatorGetAssertion")
	procFreeAttestation = webauthnDLL.NewProc("WebAuthNFreeCredentialAttestation")
	procFreeAssertion   = webauthnDLL.NewProc("WebAuthNFreeAssertion")
	procGetErrorName    = webauthnDLL.NewProc("WebAuthNGetErrorName")
)

// windowsWebAuthn reaches the YubiKey and Windows Hello: since Windows 10 1903 a program that is not admin cannot open a
// FIDO key itself.
type windowsWebAuthn struct{}

func (windowsWebAuthn) version() (uint32, error) {
	if procGetAPIVersion.Find() != nil {
		return 0, errors.New("webauthn.dll is not available (needs Windows 10 1903 or later)")
	}
	v, _, _ := procGetAPIVersion.Call()
	return uint32(v), nil
}

func (w windowsWebAuthn) versionWithPRF() (uint32, error) {
	api, err := w.version()
	if err == nil && api < minAPI {
		err = fmt.Errorf("this Windows has no PRF support (webauthn.dll API %d, needs %d): update Windows", api, minAPI)
	}
	return api, err
}

func (w windowsWebAuthn) makeCredential(rpID string, salts, exclude [][]byte, platform bool) (deviceAnswer, error) {
	api, err := w.versionWithPRF()
	if err != nil {
		return deviceAnswer{}, err
	}
	client, err := newClientData("webauthn.create", rpID)
	if err != nil {
		return deviceAnswer{}, err
	}
	var out *credentialAttestation
	hr, _, _ := procMakeCredential.Call(
		uintptr(windows.GetForegroundWindow()),
		uintptr(unsafe.Pointer(newRP(rpID))),
		uintptr(unsafe.Pointer(newUser())),
		uintptr(unsafe.Pointer(newCOSEParameters())),
		uintptr(unsafe.Pointer(client)),
		uintptr(unsafe.Pointer(newMakeCredentialOptions(api, salts, exclude, platform))),
		uintptr(unsafe.Pointer(&out)))
	if err := webauthnError(hr, out == nil); err != nil {
		return deviceAnswer{}, err
	}
	defer procFreeAttestation.Call(uintptr(unsafe.Pointer(out)))
	return out.answer(), nil
}

func (w windowsWebAuthn) getAssertion(rpID string, creds []credentialSalts) (deviceAnswer, error) {
	api, err := w.versionWithPRF()
	if err != nil {
		return deviceAnswer{}, err
	}
	client, err := newClientData("webauthn.get", rpID)
	if err != nil {
		return deviceAnswer{}, err
	}
	var out *assertion
	hr, _, _ := procGetAssertion.Call(
		uintptr(windows.GetForegroundWindow()),
		uintptr(unsafe.Pointer(wide(rpID))),
		uintptr(unsafe.Pointer(client)),
		uintptr(unsafe.Pointer(newGetAssertionOptions(api, creds))),
		uintptr(unsafe.Pointer(&out)))
	if err := webauthnError(hr, out == nil); err != nil {
		return deviceAnswer{}, err
	}
	defer procFreeAssertion.Call(uintptr(unsafe.Pointer(out)))
	return out.answer(), nil
}

func webauthnError(hr uintptr, empty bool) error {
	code := uint32(hr)
	if int32(code) >= 0 {
		if empty {
			return errors.New("webauthn.dll returned nothing")
		}
		return nil
	}
	name := "WebAuthn error"
	if procGetErrorName.Find() == nil {
		p, _, _ := procGetErrorName.Call(uintptr(code))
		if s := windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&p))); s != "" {
			name = s
		}
	}
	return fmt.Errorf("%s: %s (0x%08X)", name, syscall.Errno(code).Error(), code)
}
