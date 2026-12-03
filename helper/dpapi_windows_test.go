//go:build windows

package main

import (
	"encoding/base64"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func powershell(t *testing.T, script, stdin string) string {
	t.Helper()
	units := utf16.Encode([]rune("$ErrorActionPreference = 'Stop'\n" + script))
	raw := make([]byte, 0, 2*len(units))
	for _, u := range units {
		raw = append(raw, byte(u), byte(u>>8))
	}
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(raw))
	cmd.Stdin = strings.NewReader(stdin)
	// Under a pwsh 7 parent (the CI shell), its PSModulePath stops Windows PowerShell from loading ConvertTo-SecureString.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(strings.ToUpper(kv), "PSMODULEPATH=") })
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("powershell.exe: %v\n%s", err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

func TestDPAPIEntropyMustMatch(t *testing.T) {
	right, wrong := b64("right entropy"), b64("wrong entropy")
	blob := payload(t, talk(t, dpapi{}, "protect "+right+" "+b64(canary))[0])
	replies := talk(t, dpapi{}, "unprotect "+right+" "+blob, "unprotect "+wrong+" "+blob)
	if payload(t, replies[0]) != b64(canary) {
		t.Fatalf("round trip: got %q", replies[0])
	}
	if !strings.HasPrefix(replies[1], "err ") {
		t.Fatalf("a wrong entropy opened the blob: %q", replies[1])
	}
}

func TestTextBlobsMatchConvertFromSecureString(t *testing.T) {
	ours := payload(t, talk(t, dpapi{}, "protect-text "+b64(canary))[0])
	plain := powershell(t, `
$secure = ConvertTo-SecureString ([Console]::In.ReadToEnd().Trim())
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plain))`, ours)
	if plain != b64(canary) {
		t.Fatalf("PowerShell read our blob as %q", plain)
	}

	theirs := powershell(t, `
$text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()))
ConvertFrom-SecureString (ConvertTo-SecureString $text -AsPlainText -Force)`, b64(canary))
	if got := payload(t, talk(t, dpapi{}, "unprotect-text "+theirs)[0]); got != b64(canary) {
		t.Fatalf("we read PowerShell's blob as %q", got)
	}
}

func TestEntropyBlobsMatchProtectedData(t *testing.T) {
	entropy := b64("entropy from cred")
	ours := payload(t, talk(t, dpapi{}, "protect "+entropy+" "+b64(canary))[0])
	plain := powershell(t, `
Add-Type -AssemblyName System.Security
$entropy, $blob = [Console]::In.ReadToEnd().Trim() -split '\s+'
[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($blob), [Convert]::FromBase64String($entropy), 'CurrentUser'))`,
		entropy+" "+ours)
	if plain != b64(canary) {
		t.Fatalf("PowerShell read our blob as %q", plain)
	}

	theirs := powershell(t, `
Add-Type -AssemblyName System.Security
$entropy, $data = [Console]::In.ReadToEnd().Trim() -split '\s+'
[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Convert]::FromBase64String($data), [Convert]::FromBase64String($entropy), 'CurrentUser'))`,
		entropy+" "+b64(canary))
	if got := payload(t, talk(t, dpapi{}, "unprotect "+entropy+" "+theirs)[0]); got != b64(canary) {
		t.Fatalf("we read PowerShell's blob as %q", got)
	}
}
