package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// fakeCipher stores the entropy in front of the data; unprotect only opens a blob with the same entropy.
type fakeCipher struct{ last []byte }

func (f *fakeCipher) protect(data, entropy []byte) ([]byte, error) {
	f.last = append([]byte(nil), data...)
	return append(append([]byte{byte(len(entropy))}, entropy...), data...), nil
}

func (f *fakeCipher) unprotect(blob, entropy []byte) ([]byte, error) {
	if len(blob) == 0 || int(blob[0]) > len(blob)-1 || !bytes.Equal(blob[1:1+blob[0]], entropy) {
		return nil, errors.New("The data is invalid.")
	}
	return append([]byte(nil), blob[1+blob[0]:]...), nil
}

const canary = "Pässwörd-日本語-🔐 \" \\ ' $x `t"

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func talk(t *testing.T, c cipher, lines ...string) []string {
	t.Helper()
	return talkTo(t, c, &fakeAuthenticator{}, lines...)
}

func talkTo(t *testing.T, c cipher, a authenticator, lines ...string) []string {
	t.Helper()
	var out bytes.Buffer
	if err := serve(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out, c, a); err != nil {
		t.Fatalf("serve: %v", err)
	}
	return strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
}

func payload(t *testing.T, reply string) string {
	t.Helper()
	p, ok := strings.CutPrefix(reply, "ok ")
	if !ok {
		t.Fatalf("expected ok, got %q", reply)
	}
	return p
}

func TestOneProcessAnswersManyRequests(t *testing.T) {
	replies := talk(t, &fakeCipher{}, "ping", "ping", "ping")
	if len(replies) != 3 || replies[2] != "ok "+protocol {
		t.Fatalf("got %q", replies)
	}
}

func TestTextRoundTripIsUTF16LE(t *testing.T) {
	c := &fakeCipher{}
	blob := payload(t, talk(t, c, "protect-text "+b64("é🔐"))[0])
	if want := []byte{0xe9, 0x00, 0x3d, 0xd8, 0x10, 0xdd}; !bytes.Equal(c.last, want) {
		t.Fatalf("DPAPI got % x, want UTF-16LE % x", c.last, want)
	}
	if _, err := hex.DecodeString(blob); err != nil || blob != strings.ToLower(blob) {
		t.Fatalf("not lowercase hex like ConvertFrom-SecureString: %q", blob)
	}
	back := payload(t, talk(t, c, "protect-text "+b64(canary))[0])
	text, _ := base64.StdEncoding.DecodeString(payload(t, talk(t, c, "unprotect-text "+back)[0]))
	if string(text) != canary {
		t.Fatalf("got %q", text)
	}
}

func TestEntropyMustMatch(t *testing.T) {
	right, wrong, data := b64("right entropy"), b64("wrong entropy"), b64(canary)
	blob := payload(t, talk(t, &fakeCipher{}, "protect "+right+" "+data)[0])
	replies := talk(t, &fakeCipher{}, "unprotect "+right+" "+blob, "unprotect "+wrong+" "+blob)
	if payload(t, replies[0]) != data {
		t.Fatalf("round trip: got %q", replies[0])
	}
	if replies[1] != "err The data is invalid." {
		t.Fatalf("wrong entropy: got %q", replies[1])
	}
}

func TestBadRequestsGetAnErrorAndTheNextOneStillWorks(t *testing.T) {
	replies := talk(t, &fakeCipher{}, "", "nope", "protect onlyone", "protect !!! "+b64("x"), "unprotect-text xyz", "ping")
	for _, r := range replies[:5] {
		if !strings.HasPrefix(r, "err ") {
			t.Fatalf("expected an error, got %q", r)
		}
	}
	if replies[5] != "ok "+protocol {
		t.Fatalf("got %q", replies[5])
	}
}

func TestLineTooLong(t *testing.T) {
	var out bytes.Buffer
	if err := serve(strings.NewReader("protect "+strings.Repeat("A", maxLine)+"\n"), &out, &fakeCipher{}, &fakeAuthenticator{}); err == nil {
		t.Fatal("expected an error for a line over maxLine")
	}
}

func TestLoneSurrogateBecomesReplacementCharacter(t *testing.T) {
	text, err := fromUTF16LE([]byte{0x41, 0x00, 0x3d, 0xd8, 0x42, 0x00})
	if err != nil || string(text) != "A�B" {
		t.Fatalf("got %q, %v", text, err)
	}
	if _, err := fromUTF16LE([]byte{0x41}); err == nil {
		t.Fatal("odd length accepted")
	}
}
