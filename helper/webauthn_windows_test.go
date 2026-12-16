//go:build windows

package main

import "testing"

func TestWebAuthnDLLAnswers(t *testing.T) {
	v, err := windowsWebAuthn{}.version()
	if err != nil {
		t.Skip(err)
	}
	if v == 0 {
		t.Fatal("webauthn.dll reports API version 0")
	}
	t.Logf("webauthn.dll API %d", v)
}

func TestWebAuthnErrorsAreNamed(t *testing.T) {
	if _, err := (windowsWebAuthn{}).version(); err != nil {
		t.Skip(err)
	}
	const cancelled = 0x800704C7
	err := webauthnError(cancelled, true)
	if err == nil {
		t.Fatal("a failed HRESULT gave no error")
	}
	t.Log(err)
	if webauthnError(0, false) != nil {
		t.Fatal("S_OK gave an error")
	}
}
