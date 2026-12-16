// Command cred-helper is cred's way into Windows, DPAPI and WebAuthn for the current user: one request per stdin line, one
// answer per stdout line.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	protocol = "1"
	maxLine  = 1 << 20
)

type cipher interface {
	protect(data, entropy []byte) ([]byte, error)
	unprotect(blob, entropy []byte) ([]byte, error)
}

var (
	errRequest = errors.New("unknown request")
	errBase64  = errors.New("an argument is not base64")
	errHex     = errors.New("the blob is not hex")
	errUTF16   = errors.New("the decrypted text is not UTF-16")
)

func main() {
	if err := serve(os.Stdin, os.Stdout, dpapi{}, windowsWebAuthn{}); err != nil {
		os.Stderr.WriteString("cred-helper: " + err.Error() + "\n")
		os.Exit(1)
	}
}

// serve answers until stdin closes, so the caller decides whether a process lives for one call or for many.
// Request and answer buffers are wiped once used: a kept-alive helper should not hold the last secret it handled.
func serve(r io.Reader, w io.Writer, c cipher, a authenticator) error {
	in := bufio.NewScanner(r)
	in.Buffer(make([]byte, 0, 64<<10), maxLine)
	for in.Scan() {
		line := in.Bytes()
		reply := answer(c, a, line)
		clear(line)
		_, err := w.Write(reply)
		clear(reply)
		if err != nil {
			return err
		}
	}
	return in.Err()
}

func answer(c cipher, a authenticator, line []byte) []byte {
	op, rest, _ := bytes.Cut(line, []byte(" "))
	out, err := run(c, a, string(op), bytes.Fields(rest))
	if err != nil {
		return []byte("err " + strings.Join(strings.Fields(err.Error()), " ") + "\n")
	}
	reply := make([]byte, 0, len(out)+4)
	reply = append(append(append(reply, "ok "...), out...), '\n')
	clear(out)
	return reply
}

func run(c cipher, a authenticator, op string, args [][]byte) ([]byte, error) {
	switch {
	case op == "ping" && len(args) == 0:
		return []byte(protocol), nil
	case op == "protect-text" && len(args) == 1:
		return protectText(c, args[0])
	case op == "unprotect-text" && len(args) == 1:
		return unprotectText(c, args[0])
	case op == "protect" && len(args) == 2:
		return withEntropy(c.protect, args[0], args[1])
	case op == "unprotect" && len(args) == 2:
		return withEntropy(c.unprotect, args[0], args[1])
	case op == "webauthn-version" && len(args) == 0:
		v, err := a.version()
		return strconv.AppendUint(nil, uint64(v), 10), err
	case op == "webauthn" && len(args) == 1:
		return webauthn(a, args[0])
	}
	return nil, errRequest
}

// protectText writes what ConvertFrom-SecureString writes: DPAPI over the UTF-16LE text, no entropy, as hex.
func protectText(c cipher, b64text []byte) ([]byte, error) {
	text, err := decode64(b64text)
	if err != nil {
		return nil, err
	}
	defer clear(text)
	wide := toUTF16LE(text)
	defer clear(wide)
	blob, err := c.protect(wide, nil)
	if err != nil {
		return nil, err
	}
	return hex.AppendEncode(nil, blob), nil
}

func unprotectText(c cipher, hexBlob []byte) ([]byte, error) {
	blob, err := hex.AppendDecode(nil, hexBlob)
	if err != nil {
		return nil, errHex
	}
	wide, err := c.unprotect(blob, nil)
	if err != nil {
		return nil, err
	}
	defer clear(wide)
	text, err := fromUTF16LE(wide)
	if err != nil {
		return nil, err
	}
	defer clear(text)
	return base64.StdEncoding.AppendEncode(nil, text), nil
}

func withEntropy(f func(data, entropy []byte) ([]byte, error), b64entropy, b64data []byte) ([]byte, error) {
	entropy, err := decode64(b64entropy)
	if err != nil {
		return nil, err
	}
	defer clear(entropy)
	data, err := decode64(b64data)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	out, err := f(data, entropy)
	if err != nil {
		return nil, err
	}
	defer clear(out)
	return base64.StdEncoding.AppendEncode(nil, out), nil
}

func decode64(s []byte) ([]byte, error) {
	b, err := base64.StdEncoding.AppendDecode(make([]byte, 0, base64.StdEncoding.DecodedLen(len(s))), s)
	if err != nil {
		clear(b)
		return nil, errBase64
	}
	return b, nil
}

// toUTF16LE and fromUTF16LE allocate their full output up front: a growing slice would leave copies of the text behind.
func toUTF16LE(text []byte) []byte {
	out := make([]byte, 0, 2*len(text))
	var units [2]uint16
	for len(text) > 0 {
		r, n := utf8.DecodeRune(text)
		text = text[n:]
		for _, u := range utf16.AppendRune(units[:0], r) {
			out = binary.LittleEndian.AppendUint16(out, u)
		}
	}
	clear(units[:])
	return out
}

func fromUTF16LE(wide []byte) ([]byte, error) {
	if len(wide)%2 != 0 {
		return nil, errUTF16
	}
	out := make([]byte, 0, len(wide)/2*3)
	for i := 0; i < len(wide); i += 2 {
		r := rune(binary.LittleEndian.Uint16(wide[i:]))
		if utf16.IsSurrogate(r) && i+4 <= len(wide) {
			if pair := utf16.DecodeRune(r, rune(binary.LittleEndian.Uint16(wide[i+2:]))); pair != utf8.RuneError {
				r = pair
				i += 2
			}
		}
		out = utf8.AppendRune(out, r)
	}
	return out, nil
}
