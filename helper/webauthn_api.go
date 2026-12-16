package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"unicode/utf16"
	"unsafe"
)

// The structures of Microsoft's webauthn.h (https://github.com/microsoft/webauthn), up to API version 9.

const (
	minAPI = 4 // the first webauthn.dll that takes PRF salts

	timeoutMS = 60000

	attachmentPlatform      = 1
	attachmentCrossPlatform = 2
	verificationRequired    = 1
	attestationNone         = 1

	algES256 = -7
	algEdDSA = -8

	// Structure versions from which webauthn.dll fills in hmacSecret.
	attestationWithHMACSecret = 7
	assertionWithHMACSecret   = 3
)

type rpInformation struct {
	version        uint32
	id, name, icon *uint16
}

type userInformation struct {
	version                 uint32
	idLen                   uint32
	id                      *byte
	name, icon, displayName *uint16
}

type clientData struct {
	version uint32
	jsonLen uint32
	json    *byte
	hashAlg *uint16
}

type coseParameter struct {
	version        uint32
	credentialType *uint16
	alg            int32
}

type coseParameters struct {
	count      uint32
	parameters *coseParameter
}

type credential struct {
	version        uint32
	idLen          uint32
	id             *byte
	credentialType *uint16
}

type credentials struct {
	count       uint32
	credentials *credential
}

type credentialEx struct {
	version        uint32
	idLen          uint32
	id             *byte
	credentialType *uint16
	transports     uint32
}

type credentialList struct {
	count       uint32
	credentials **credentialEx
}

type extension struct {
	identifier *uint16
	valueLen   uint32
	value      *int32
}

type extensions struct {
	count      uint32
	extensions *extension
}

type hmacSecret struct {
	firstLen  uint32
	first     *byte
	secondLen uint32
	second    *byte
}

type credentialHMACSecret struct {
	idLen uint32
	id    *byte
	salts *hmacSecret
}

type hmacSecretValues struct {
	global      *hmacSecret
	count       uint32
	credentials *credentialHMACSecret
}

type makeCredentialOptions struct {
	version                uint32
	timeout                uint32
	credentialList         credentials
	extensions             extensions
	attachment             uint32
	requireResidentKey     int32
	userVerification       uint32
	attestation            uint32
	flags                  uint32
	cancellationID         unsafe.Pointer
	excludeList            *credentialList
	enterpriseAttestation  uint32
	largeBlobSupport       uint32
	preferResidentKey      int32
	browserInPrivateMode   int32
	enablePRF              int32
	linkedDevice           unsafe.Pointer
	jsonExtLen             uint32
	jsonExt                *byte
	prfGlobalEval          *hmacSecret
	credentialHintsCount   uint32
	credentialHints        **uint16
	thirdPartyPayment      int32
	remoteWebOrigin        *uint16
	creationOptionsJSONLen uint32
	creationOptionsJSON    *byte
	authenticatorIDLen     uint32
	authenticatorID        *byte
}

type getAssertionOptions struct {
	version               uint32
	timeout               uint32
	credentialList        credentials
	extensions            extensions
	attachment            uint32
	userVerification      uint32
	flags                 uint32
	u2fAppID              *uint16
	u2fAppIDUsed          *int32
	cancellationID        unsafe.Pointer
	allowList             *credentialList
	largeBlobOperation    uint32
	largeBlobLen          uint32
	largeBlob             *byte
	hmacSecretSalts       *hmacSecretValues
	browserInPrivateMode  int32
	linkedDevice          unsafe.Pointer
	autoFill              int32
	jsonExtLen            uint32
	jsonExt               *byte
	credentialHintsCount  uint32
	credentialHints       **uint16
	remoteWebOrigin       *uint16
	requestOptionsJSONLen uint32
	requestOptionsJSON    *byte
	authenticatorIDLen    uint32
	authenticatorID       *byte
}

type credentialAttestation struct {
	version                 uint32
	formatType              *uint16
	authDataLen             uint32
	authData                *byte
	attestationLen          uint32
	attestation             *byte
	attestationDecodeType   uint32
	attestationDecode       unsafe.Pointer
	attestationObjectLen    uint32
	attestationObject       *byte
	credentialIDLen         uint32
	credentialID            *byte
	extensions              extensions
	usedTransport           uint32
	epAtt                   int32
	largeBlobSupported      int32
	residentKey             int32
	prfEnabled              int32
	unsignedExtensionsLen   uint32
	unsignedExtensions      *byte
	hmacSecret              *hmacSecret
	thirdPartyPayment       int32
	transports              uint32
	clientDataJSONLen       uint32
	clientDataJSON          *byte
	registrationResponseLen uint32
	registrationResponse    *byte
}

type assertion struct {
	version                   uint32
	authDataLen               uint32
	authData                  *byte
	signatureLen              uint32
	signature                 *byte
	credential                credential
	userIDLen                 uint32
	userID                    *byte
	extensions                extensions
	largeBlobLen              uint32
	largeBlob                 *byte
	largeBlobStatus           uint32
	hmacSecret                *hmacSecret
	usedTransports            uint32
	unsignedExtensionsLen     uint32
	unsignedExtensions        *byte
	clientDataJSONLen         uint32
	clientDataJSON            *byte
	authenticationResponseLen uint32
	authenticationResponse    *byte
}

func newRP(rpID string) *rpInformation {
	return &rpInformation{version: 1, id: wide(rpID), name: wide("credstore")}
}

func newUser() *userInformation {
	id := random(16)
	return &userInformation{version: 1, idLen: size(id), id: &id[0], name: wide("credstore"), displayName: wide("credstore secret store")}
}

func newCOSEParameters() *coseParameters {
	p := []coseParameter{{1, wide("public-key"), algES256}, {1, wide("public-key"), algEdDSA}}
	return &coseParameters{uint32(len(p)), &p[0]}
}

func newClientData(kind, rpID string) (*clientData, error) {
	j, err := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{kind, base64.RawURLEncoding.EncodeToString(random(32)), "https://" + rpID, false})
	if err != nil {
		return nil, err
	}
	return &clientData{1, size(j), &j[0], wide("SHA-256")}, nil
}

func newMakeCredentialOptions(api uint32, salts, exclude [][]byte, platform bool) *makeCredentialOptions {
	enabled := int32(1)
	o := &makeCredentialOptions{
		version:          min(max(api, 5), 9),
		timeout:          timeoutMS,
		extensions:       extensions{1, &extension{wide("hmac-secret"), uint32(unsafe.Sizeof(enabled)), &enabled}},
		attachment:       attachmentCrossPlatform,
		userVerification: verificationRequired,
		attestation:      attestationNone,
		excludeList:      newCredentialList(exclude),
		enablePRF:        1,
		prfGlobalEval:    newHMACSecret(salts),
	}
	if platform {
		o.attachment = attachmentPlatform
		o.preferResidentKey = 1
	}
	return o
}

// newGetAssertionOptions leaves WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG out of flags: webauthn.dll then hashes the
// salts the way WebAuthn PRF does. With the flag, every output would change and no enrolled key slot would open.
func newGetAssertionOptions(api uint32, creds []credentialSalts) *getAssertionOptions {
	ids := make([][]byte, len(creds))
	perCredential := make([]credentialHMACSecret, len(creds))
	for i, c := range creds {
		ids[i] = c.id
		perCredential[i] = credentialHMACSecret{size(c.id), &c.id[0], newHMACSecret(c.salts)}
	}
	salts := &hmacSecretValues{count: uint32(len(creds)), credentials: &perCredential[0]}
	if len(creds) == 1 {
		salts = &hmacSecretValues{global: perCredential[0].salts}
	}
	return &getAssertionOptions{
		version:          min(max(api, 6), 9),
		timeout:          timeoutMS,
		userVerification: verificationRequired,
		allowList:        newCredentialList(ids),
		hmacSecretSalts:  salts,
	}
}

func newCredentialList(ids [][]byte) *credentialList {
	if len(ids) == 0 {
		return nil
	}
	list := make([]*credentialEx, len(ids))
	for i, id := range ids {
		list[i] = &credentialEx{version: 1, idLen: size(id), id: &id[0], credentialType: wide("public-key")}
	}
	return &credentialList{uint32(len(list)), &list[0]}
}

func newHMACSecret(salts [][]byte) *hmacSecret {
	s := &hmacSecret{firstLen: size(salts[0]), first: &salts[0][0]}
	if len(salts) > 1 {
		s.secondLen, s.second = size(salts[1]), &salts[1][0]
	}
	return s
}

func (a *credentialAttestation) answer() deviceAnswer {
	out := deviceAnswer{credID: copyOut(a.credentialID, a.credentialIDLen), authData: copyOut(a.authData, a.authDataLen)}
	if a.version >= attestationWithHMACSecret {
		out.outputs = a.hmacSecret.take()
	}
	return out
}

func (a *assertion) answer() deviceAnswer {
	out := deviceAnswer{credID: copyOut(a.credential.id, a.credential.idLen), authData: copyOut(a.authData, a.authDataLen)}
	if a.version >= assertionWithHMACSecret {
		out.outputs = a.hmacSecret.take()
	}
	return out
}

// take copies the PRF outputs and wipes webauthn.dll's own copy.
func (s *hmacSecret) take() [][]byte {
	if s == nil {
		return nil
	}
	var outputs [][]byte
	for _, v := range [][]byte{view(s.first, s.firstLen), view(s.second, s.secondLen)} {
		if len(v) > 0 {
			outputs = append(outputs, bytes.Clone(v))
			clear(v)
		}
	}
	return outputs
}

func view(p *byte, n uint32) []byte {
	if p == nil {
		return nil
	}
	return unsafe.Slice(p, n)
}

func copyOut(p *byte, n uint32) []byte { return bytes.Clone(view(p, n)) }

func size(b []byte) uint32 { return uint32(len(b)) }

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func wide(s string) *uint16 {
	return &append(utf16.Encode([]rune(s)), 0)[0]
}
