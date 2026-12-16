package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
	"unsafe"
)

// fakeAuthenticator answers with sha256(credential id + salt) as PRF output.
type fakeAuthenticator struct {
	unverified, noHMACSecret bool
	fail                     error
	answerWith               string
	platform                 bool
	exclude                  [][]byte
	creds                    []credentialSalts
	window                   promptWindow
	events                   []string
}

func (f *fakeAuthenticator) show(w promptWindow) func() {
	f.window = w
	f.events = append(f.events, "show")
	return func() { f.events = append(f.events, "hide") }
}

func devicePRF(credID, salt []byte) []byte {
	h := sha256.Sum256(slices.Concat(credID, salt))
	return h[:]
}

func (f *fakeAuthenticator) authData(extra []byte) []byte {
	data := make([]byte, 37)
	if !f.unverified {
		data[flagsOffset] = userVerifiedFlag
	}
	return append(data, extra...)
}

func (f *fakeAuthenticator) version() (uint32, error) { return 9, f.fail }

func (f *fakeAuthenticator) makeCredential(_ string, salts, exclude [][]byte, platform bool) (deviceAnswer, error) {
	f.platform, f.exclude = platform, exclude
	f.events = append(f.events, "prompt")
	a := deviceAnswer{credID: []byte("cred-new"), authData: f.authData([]byte("\xa1\x6bhmac-secret\xf5"))}
	if f.noHMACSecret {
		a.authData = f.authData(nil)
	}
	for _, s := range salts {
		a.outputs = append(a.outputs, devicePRF(a.credID, s))
	}
	return a, f.fail
}

func (f *fakeAuthenticator) getAssertion(_ string, creds []credentialSalts) (deviceAnswer, error) {
	f.creds = creds
	f.events = append(f.events, "prompt")
	a := deviceAnswer{authData: f.authData(nil)}
	for _, c := range creds {
		if string(c.id) == f.answerWith {
			a.credID = c.id
			for _, s := range c.salts {
				a.outputs = append(a.outputs, devicePRF(c.id, s))
			}
		}
	}
	return a, f.fail
}

func url64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func ask(t *testing.T, a authenticator, request map[string]any) (webauthnReply, string) {
	t.Helper()
	j, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	line := talkTo(t, &fakeCipher{}, a, "webauthn "+b64(string(j)))[0]
	encoded, ok := strings.CutPrefix(line, "ok ")
	if !ok {
		return webauthnReply{}, strings.TrimPrefix(line, "err ")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var reply webauthnReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"outputs":[`)) {
		t.Fatalf("outputs is not a list: %s", raw)
	}
	return reply, ""
}

func wantOutputs(t *testing.T, reply webauthnReply, credID string, salts ...string) {
	t.Helper()
	if reply.CredID != url64(credID) {
		t.Fatalf("credential: got %q, want %q", reply.CredID, url64(credID))
	}
	want := []string{}
	for _, s := range salts {
		want = append(want, url64(string(devicePRF([]byte(credID), []byte(s)))))
	}
	if !slices.Equal(reply.Outputs, want) {
		t.Fatalf("outputs: got %q, want %q", reply.Outputs, want)
	}
}

func enrollRequest(platform bool) map[string]any {
	return map[string]any{"op": "enroll", "rp_id": "cred.local", "salts": []string{url64("salt1"), url64("salt2")},
		"exclude": []string{url64("old")}, "platform": platform}
}

func TestEnroll(t *testing.T) {
	for _, platform := range []bool{false, true} {
		f := &fakeAuthenticator{}
		reply, msg := ask(t, f, enrollRequest(platform))
		if msg != "" || f.platform != platform || len(f.exclude) != 1 || string(f.exclude[0]) != "old" {
			t.Fatalf("platform %v: %q, asked %+v", platform, msg, f)
		}
		wantOutputs(t, reply, "cred-new", "salt1", "salt2")
	}
}

func TestNoPRFAtCreationIsLeftToAnAssertionForWindowsHelloOnly(t *testing.T) {
	f := &fakeAuthenticator{noHMACSecret: true}
	reply, msg := ask(t, f, enrollRequest(true))
	if msg != "" {
		t.Fatal(msg)
	}
	wantOutputs(t, reply, "cred-new")
	if _, msg := ask(t, f, enrollRequest(false)); msg != errNoPRF.Error() {
		t.Fatalf("got %q", msg)
	}
}

func TestPRFAnswersWithTheSaltsOfTheKeyThatAnswered(t *testing.T) {
	f := &fakeAuthenticator{answerWith: "k2"}
	reply, msg := ask(t, f, map[string]any{"op": "prf", "rp_id": "cred.local",
		"creds": map[string][]string{url64("k1"): {url64("a"), url64("b")}, url64("k2"): {url64("c"), url64("d")}}})
	if msg != "" {
		t.Fatal(msg)
	}
	wantOutputs(t, reply, "k2", "c", "d")
}

func TestWebAuthnFailures(t *testing.T) {
	one := map[string]any{"op": "prf", "rp_id": "cred.local", "creds": map[string][]string{url64("k1"): {url64("a")}}}
	for _, c := range []struct {
		name    string
		device  fakeAuthenticator
		request map[string]any
		want    string
	}{
		{"unverified enroll", fakeAuthenticator{unverified: true}, enrollRequest(false), errNotVerified.Error()},
		{"unverified prf", fakeAuthenticator{unverified: true, answerWith: "k1"}, one, errNotVerified.Error()},
		{"no output", fakeAuthenticator{answerWith: "other"}, one, errNoOutput.Error()},
		{"device error", fakeAuthenticator{fail: errors.New("NotAllowedError: cancelled")}, one, "NotAllowedError: cancelled"},
		{"unknown op", fakeAuthenticator{}, map[string]any{"op": "nope", "rp_id": "cred.local"}, errWebAuthnRequest.Error()},
		{"no rp id", fakeAuthenticator{}, map[string]any{"op": "prf"}, errWebAuthnRequest.Error()},
		{"no credential", fakeAuthenticator{}, map[string]any{"op": "prf", "rp_id": "cred.local"}, errWebAuthnRequest.Error()},
		{"no salt", fakeAuthenticator{}, map[string]any{"op": "enroll", "rp_id": "cred.local"}, errWebAuthnRequest.Error()},
		{"empty salt", fakeAuthenticator{}, map[string]any{"op": "enroll", "rp_id": "cred.local", "salts": []string{""}}, errWebAuthnRequest.Error()},
	} {
		if _, msg := ask(t, &c.device, c.request); msg != c.want {
			t.Errorf("%s: got %q, want %q", c.name, msg, c.want)
		}
	}
}

func TestTheWindowIsOpenWhileThePromptIs(t *testing.T) {
	request := map[string]any{"op": "prf", "rp_id": "cred.local", "creds": map[string][]string{url64("k1"): {url64("a")}},
		"window": map[string]any{"title": "cred: read \"root\"", "lines": []string{"asked by: é"}}}
	for _, f := range []*fakeAuthenticator{{answerWith: "k1"}, {fail: errors.New("cancelled")}} {
		ask(t, f, request)
		if !slices.Equal(f.events, []string{"show", "prompt", "hide"}) {
			t.Errorf("got %v", f.events)
		}
		if f.window.Title != "cred: read \"root\"" || !slices.Equal(f.window.Lines, []string{"asked by: é"}) {
			t.Errorf("got %+v", f.window)
		}
	}
	delete(request, "window")
	f := &fakeAuthenticator{answerWith: "k1"}
	if ask(t, f, request); !slices.Equal(f.events, []string{"prompt"}) {
		t.Errorf("no window asked for: got %v", f.events)
	}
}

func TestWebAuthnVersion(t *testing.T) {
	if got := talkTo(t, &fakeCipher{}, &fakeAuthenticator{}, "webauthn-version")[0]; got != "ok 9" {
		t.Fatalf("got %q", got)
	}
}

func readWide(p *uint16) string {
	var units []uint16
	for ; *p != 0; p = (*uint16)(unsafe.Add(unsafe.Pointer(p), 2)) {
		units = append(units, *p)
	}
	return string(utf16.Decode(units))
}

func TestMakeCredentialOptions(t *testing.T) {
	salts := [][]byte{[]byte("salt1"), []byte("salt2")}
	o := newMakeCredentialOptions(9, salts, [][]byte{[]byte("old")}, false)
	if o.attachment != attachmentCrossPlatform || o.preferResidentKey != 0 || o.userVerification != verificationRequired || o.enablePRF != 1 {
		t.Fatalf("security key: %+v", o)
	}
	if e := o.extensions.extensions; readWide(e.identifier) != "hmac-secret" || e.valueLen != 4 || *e.value != 1 {
		t.Fatalf("extension: %+v", e)
	}
	if e := *o.excludeList.credentials; string(view(e.id, e.idLen)) != "old" || readWide(e.credentialType) != "public-key" {
		t.Fatalf("exclude list: %+v", e)
	}
	if s := o.prfGlobalEval; string(view(s.first, s.firstLen)) != "salt1" || string(view(s.second, s.secondLen)) != "salt2" {
		t.Fatalf("salts: %+v", s)
	}
	hello := newMakeCredentialOptions(9, salts, nil, true)
	if hello.attachment != attachmentPlatform || hello.preferResidentKey != 1 || hello.excludeList != nil {
		t.Fatalf("Windows Hello: %+v", hello)
	}
}

func TestGetAssertionOptions(t *testing.T) {
	one := newGetAssertionOptions(9, []credentialSalts{{[]byte("k1"), [][]byte{[]byte("a")}}})
	if s := one.hmacSecretSalts; s.count != 0 || string(view(s.global.first, s.global.firstLen)) != "a" || s.global.second != nil {
		t.Fatalf("one key: %+v", s)
	}
	if one.flags != 0 || one.userVerification != verificationRequired || one.allowList.count != 1 {
		t.Fatalf("one key: %+v", one)
	}
	two := newGetAssertionOptions(9, []credentialSalts{{[]byte("k1"), [][]byte{[]byte("a")}}, {[]byte("k2"), [][]byte{[]byte("b")}}})
	if two.hmacSecretSalts.global != nil || two.hmacSecretSalts.count != 2 {
		t.Fatalf("two keys: %+v", two.hmacSecretSalts)
	}
	for i, c := range unsafe.Slice(two.hmacSecretSalts.credentials, 2) {
		allowed := unsafe.Slice(two.allowList.credentials, 2)[i]
		id, salt := string(view(c.id, c.idLen)), string(view(c.salts.first, c.salts.firstLen))
		if want := []string{"k1", "k2"}[i]; id != want || string(view(allowed.id, allowed.idLen)) != want || salt != []string{"a", "b"}[i] {
			t.Fatalf("key %d: %q %q", i, id, salt)
		}
	}
}

func TestOptionVersionsFollowTheAPI(t *testing.T) {
	want := map[uint32][2]uint32{4: {5, 6}, 5: {5, 6}, 6: {6, 6}, 7: {7, 7}, 8: {8, 8}, 9: {9, 9}, 12: {9, 9}}
	for api, v := range want {
		create := newMakeCredentialOptions(api, [][]byte{{1}}, nil, false).version
		get := newGetAssertionOptions(api, []credentialSalts{{[]byte("k"), [][]byte{{1}}}}).version
		if create != v[0] || get != v[1] {
			t.Errorf("API %d: got %d and %d, want %v", api, create, get, v)
		}
	}
}

func TestClientData(t *testing.T) {
	c, err := newClientData("webauthn.get", "cred.local")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(view(c.json, c.jsonLen), &got); err != nil {
		t.Fatal(err)
	}
	challenge, _ := base64.RawURLEncoding.DecodeString(got["challenge"].(string))
	if got["type"] != "webauthn.get" || got["origin"] != "https://cred.local" || len(challenge) != 32 || readWide(c.hashAlg) != "SHA-256" {
		t.Fatalf("got %v", got)
	}
}

func TestOutputsAreCopiedThenWiped(t *testing.T) {
	secret := []byte("output")
	a := assertion{version: assertionWithHMACSecret, hmacSecret: newHMACSecret([][]byte{secret})}
	if got := a.answer().outputs; len(got) != 1 || string(got[0]) != "output" {
		t.Fatalf("got %q", got)
	}
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatalf("not wiped: %q", secret)
	}
	old := assertion{version: assertionWithHMACSecret - 1, hmacSecret: newHMACSecret([][]byte{[]byte("garbage")})}
	if got := old.answer().outputs; got != nil {
		t.Fatalf("read a field this version does not have: %q", got)
	}
}

// The sizes and offsets come from the ctypes structures of python-fido2 2.2.1, on 64-bit Windows types.
func TestStructLayout(t *testing.T) {
	for _, c := range []struct {
		value   any
		size    uintptr
		offsets []uintptr
	}{
		{rpInformation{}, 32, []uintptr{0, 8, 16, 24}},
		{userInformation{}, 40, []uintptr{0, 4, 8, 16, 24, 32}},
		{clientData{}, 24, []uintptr{0, 4, 8, 16}},
		{coseParameter{}, 24, []uintptr{0, 8, 16}},
		{coseParameters{}, 16, []uintptr{0, 8}},
		{credentialEx{}, 32, []uintptr{0, 4, 8, 16, 24}},
		{credentialList{}, 16, []uintptr{0, 8}},
		{extension{}, 24, []uintptr{0, 8, 16}},
		{hmacSecret{}, 32, []uintptr{0, 8, 16, 24}},
		{credentialHMACSecret{}, 24, []uintptr{0, 8, 16}},
		{hmacSecretValues{}, 24, []uintptr{0, 8, 16}},
		{makeCredentialOptions{}, 200, []uintptr{0, 4, 8, 24, 40, 44, 48, 52, 56, 64, 72, 80, 84, 88, 92, 96, 104, 112, 120, 128, 136, 144, 152,
			160, 168, 176, 184, 192}},
		{getAssertionOptions{}, 200, []uintptr{0, 4, 8, 24, 40, 44, 48, 56, 64, 72, 80, 88, 92, 96, 104, 112, 120, 128, 132, 136, 144, 152, 160,
			168, 176, 184, 192}},
		{credentialAttestation{}, 192, []uintptr{0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 112, 116, 120, 124, 128, 132, 136, 144, 152,
			156, 160, 168, 176, 184}},
		{assertion{}, 168, []uintptr{0, 4, 8, 16, 24, 32, 56, 64, 72, 88, 96, 104, 112, 120, 124, 128, 136, 144, 152, 160}},
	} {
		typ := reflect.TypeOf(c.value)
		var offsets []uintptr
		for i := range typ.NumField() {
			offsets = append(offsets, typ.Field(i).Offset)
		}
		if typ.Size() != c.size || !slices.Equal(offsets, c.offsets) {
			t.Errorf("%s: size %d, offsets %v; want %d, %v", typ.Name(), typ.Size(), offsets, c.size, c.offsets)
		}
	}
}
