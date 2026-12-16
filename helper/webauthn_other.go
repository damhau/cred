//go:build !windows

package main

import "errors"

// windowsWebAuthn only exists on Windows; this stub lets the protocol tests run anywhere.
type windowsWebAuthn struct{}

var errNoWebAuthn = errors.New("WebAuthn needs Windows")

func (windowsWebAuthn) version() (uint32, error) { return 0, errNoWebAuthn }

func (windowsWebAuthn) makeCredential(string, [][]byte, [][]byte, bool) (deviceAnswer, error) {
	return deviceAnswer{}, errNoWebAuthn
}

func (windowsWebAuthn) show(promptWindow) func() { return func() {} }

func (windowsWebAuthn) getAssertion(string, []credentialSalts) (deviceAnswer, error) {
	return deviceAnswer{}, errNoWebAuthn
}
