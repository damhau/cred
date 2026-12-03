//go:build !windows

package main

import "errors"

// dpapi only exists on Windows; this stub lets the protocol tests run anywhere.
type dpapi struct{}

var errNoDPAPI = errors.New("DPAPI needs Windows")

func (dpapi) protect(data, entropy []byte) ([]byte, error)   { return nil, errNoDPAPI }
func (dpapi) unprotect(blob, entropy []byte) ([]byte, error) { return nil, errNoDPAPI }
