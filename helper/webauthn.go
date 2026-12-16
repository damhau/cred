package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
)

const (
	userVerifiedFlag = 0x04
	flagsOffset      = 32 // authenticator data starts with the 32-byte hash of the RP ID
)

// hmacSecretEnabled is the CBOR for "hmac-secret": true, as authenticator data carries it after an enrolment.
var hmacSecretEnabled = []byte("\x6bhmac-secret\xf5")

var (
	errWebAuthnRequest = errors.New("unreadable WebAuthn request")
	errNotVerified     = errors.New("you were not verified (no fingerprint, face or PIN check)")
	errNoPRF           = errors.New("this authenticator does not support PRF (hmac-secret)")
	errNoOutput        = errors.New("the authenticator returned no PRF output")
)

type authenticator interface {
	version() (uint32, error)
	makeCredential(rpID string, salts, exclude [][]byte, platform bool) (deviceAnswer, error)
	getAssertion(rpID string, creds []credentialSalts) (deviceAnswer, error)
	// show opens a window that says what the prompt is for, and returns how to close it. Failing to is not an error: the
	// prompt matters more, and cred has logged the same text.
	show(promptWindow) (hide func())
}

// promptWindow has nothing to click: the Windows prompt next to it is the one to answer.
type promptWindow struct {
	Title string   `json:"title"`
	Lines []string `json:"lines"`
}

type credentialSalts struct {
	id    []byte
	salts [][]byte
}

type deviceAnswer struct {
	credID, authData []byte
	outputs          [][]byte
}

func (a deviceAnswer) verified() bool {
	return len(a.authData) > flagsOffset && a.authData[flagsOffset]&userVerifiedFlag != 0
}

// webauthnRequest is what the uv.exe helper in fido.py takes too.
type webauthnRequest struct {
	Op       string              `json:"op"`
	RPID     string              `json:"rp_id"`
	Salts    []string            `json:"salts"`
	Exclude  []string            `json:"exclude"`
	Platform bool                `json:"platform"`
	Creds    map[string][]string `json:"creds"`
	Window   *promptWindow       `json:"window"`
}

type webauthnReply struct {
	CredID  string   `json:"cred_id"`
	Outputs []string `json:"outputs"`
}

func webauthn(a authenticator, b64request []byte) ([]byte, error) {
	raw, err := decode64(b64request)
	if err != nil {
		return nil, err
	}
	var req webauthnRequest
	if json.Unmarshal(raw, &req) != nil || req.RPID == "" {
		return nil, errWebAuthnRequest
	}
	if req.Window != nil {
		defer a.show(*req.Window)()
	}
	var answer deviceAnswer
	switch req.Op {
	case "enroll":
		answer, err = enroll(a, req)
	case "prf":
		answer, err = prf(a, req)
	default:
		err = errWebAuthnRequest
	}
	if err != nil {
		return nil, err
	}
	reply := webauthnReply{CredID: base64.RawURLEncoding.EncodeToString(answer.credID), Outputs: []string{}}
	for _, out := range answer.outputs {
		reply.Outputs = append(reply.Outputs, base64.RawURLEncoding.EncodeToString(out))
		clear(out)
	}
	encoded, err := json.Marshal(reply)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	return base64.StdEncoding.AppendEncode(nil, encoded), nil
}

func enroll(a authenticator, req webauthnRequest) (deviceAnswer, error) {
	salts, err := decodeSalts(req.Salts)
	if err != nil {
		return deviceAnswer{}, err
	}
	exclude, err := decodeURL64(req.Exclude)
	if err != nil {
		return deviceAnswer{}, err
	}
	answer, err := a.makeCredential(req.RPID, salts, exclude, req.Platform)
	if err != nil {
		return deviceAnswer{}, err
	}
	if !answer.verified() {
		return deviceAnswer{}, errNotVerified
	}
	// Windows Hello can leave hmac-secret out of the authenticator data although it has PRF: no outputs here makes the
	// caller ask again with an assertion.
	if !bytes.Contains(answer.authData, hmacSecretEnabled) {
		if !req.Platform {
			return deviceAnswer{}, errNoPRF
		}
		answer.outputs = nil
	}
	return answer, nil
}

func prf(a authenticator, req webauthnRequest) (deviceAnswer, error) {
	var creds []credentialSalts
	for id, b64salts := range req.Creds {
		credID, err := base64.RawURLEncoding.DecodeString(id)
		if err != nil || len(credID) == 0 {
			return deviceAnswer{}, errWebAuthnRequest
		}
		salts, err := decodeSalts(b64salts)
		if err != nil {
			return deviceAnswer{}, err
		}
		creds = append(creds, credentialSalts{credID, salts})
	}
	if len(creds) == 0 {
		return deviceAnswer{}, errWebAuthnRequest
	}
	slices.SortFunc(creds, func(x, y credentialSalts) int { return bytes.Compare(x.id, y.id) })
	answer, err := a.getAssertion(req.RPID, creds)
	if err != nil {
		return deviceAnswer{}, err
	}
	if !answer.verified() {
		return deviceAnswer{}, errNotVerified
	}
	if len(answer.outputs) == 0 {
		return deviceAnswer{}, errNoOutput
	}
	return answer, nil
}

func decodeSalts(b64salts []string) ([][]byte, error) {
	salts, err := decodeURL64(b64salts)
	if err != nil || len(salts) < 1 || len(salts) > 2 {
		return nil, errWebAuthnRequest
	}
	return salts, nil
}

func decodeURL64(values []string) ([][]byte, error) {
	out := make([][]byte, 0, len(values))
	for _, v := range values {
		b, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil || len(b) == 0 {
			return nil, errWebAuthnRequest
		}
		out = append(out, b)
	}
	return out, nil
}
