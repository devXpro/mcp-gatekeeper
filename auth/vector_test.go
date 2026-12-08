package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// The app authenticator's test vector (docs/NATIVE.md, "The app authenticator" and "The test vector"): one
// registration and one assertion that a native app acting as its own WebAuthn authenticator makes, built byte for
// byte from fixed, test-only inputs. The app's tests build the same bytes from the same inputs; ECDSA signatures are
// randomized, so each side verifies the other's signature instead of comparing it.
//
// The test checks auth/testdata/app-authenticator.json and, when GK_APP_AUTH_VECTOR names a file, that file too (the
// app's own output, in the same shape with its own signature): every deterministic field must be what the inputs
// give, and the registration and the assertion must pass the real register/finish and login/finish.
//
// go test ./auth -run TestAppAuthenticatorVector -update-vector rewrites the repository's file (a new signature).

const vectorFile = "testdata/app-authenticator.json"

// vectorEnv is the environment variable that names an external vector to verify.
const vectorEnv = "GK_APP_AUTH_VECTOR"

var updateVector = flag.Bool("update-vector", false, "rewrite "+vectorFile)

// The fixed inputs (docs/NATIVE.md). The key is for this vector only.
const (
	vecRPID       = "hub.example.org"
	vecOrigin     = "https://hub.example.org"
	vecAAGUID     = "ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f"
	vecUserHandle = "per_alice22222222222"
	vecPrivateKey = "601c6a4cb529660475414edb32f2f04e670e2616f2130cf089716e05aa5ba278"
	vecX          = "2816d0c36cd14defc1332f6663b42d7f66cf933ce9a513cefbad28951722f26c"
	vecY          = "ea9fcbfee1289d1dbe824ab4bf63454935c00677bc84337f32d354dc3a935241"
	vecRegChal    = "4k7-hZC46Gwx9KcpAiGMbqaalGnH2Djeo-2vhZag7rE"
	vecGetChal    = "KOpOJaKgPdq5xFZgAOp-AbNwAzqodTp2N-nVXto-0OE"
)

// appVector is the file's shape.
type appVector struct {
	Version      int    `json:"version"`
	RPID         string `json:"rp_id"`
	Origin       string `json:"origin"`
	AAGUID       string `json:"aaguid"`
	UserHandle   string `json:"user_handle"`
	PrivateKey   string `json:"private_key"`
	PublicKey    vecKey `json:"public_key"`
	CredentialID string `json:"credential_id"`
	Registration vecReg `json:"registration"`
	Assertion    vecGet `json:"assertion"`
}

type vecKey struct {
	X string `json:"x"`
	Y string `json:"y"`
}

type vecReg struct {
	Challenge         string          `json:"challenge"`
	ClientDataJSON    string          `json:"client_data_json"`
	AuthenticatorData string          `json:"authenticator_data"`
	AttestationObject string          `json:"attestation_object"`
	Credential        json.RawMessage `json:"credential"`
}

type vecGet struct {
	Challenge         string          `json:"challenge"`
	ClientDataJSON    string          `json:"client_data_json"`
	AuthenticatorData string          `json:"authenticator_data"`
	Signature         string          `json:"signature"`
	Credential        json.RawMessage `json:"credential"`
}

var b64 = base64.RawURLEncoding

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// vecPrivate is the inputs' private key, checked against the inputs' public key.
func vecPrivate(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), mustHex(t, vecPrivateKey))
	require.NoError(t, err)
	point, err := priv.PublicKey.Bytes()
	require.NoError(t, err)
	require.Equal(t, append(append([]byte{4}, mustHex(t, vecX)...), mustHex(t, vecY)...), point,
		"the public key of the inputs belongs to the private key")
	return priv
}

// vecCredentialID is SHA-256(0x04 || X || Y).
func vecCredentialID(t *testing.T) []byte {
	t.Helper()
	sum := sha256.Sum256(append(append([]byte{4}, mustHex(t, vecX)...), mustHex(t, vecY)...))
	return sum[:]
}

func vecClientData(typ, challenge string) []byte {
	return []byte(`{"type":"` + typ + `","challenge":"` + challenge + `","origin":"` + vecOrigin + `","crossOrigin":false}`)
}

// vecCOSEKey is the EC2 P-256 ES256 COSE_Key in CTAP2 canonical order: 77 bytes.
func vecCOSEKey(t *testing.T) []byte {
	t.Helper()
	k := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	k = append(k, mustHex(t, vecX)...)
	k = append(k, 0x22, 0x58, 0x20)
	k = append(k, mustHex(t, vecY)...)
	require.Len(t, k, 77)
	return k
}

// vecRegAuthData is the registration's authenticatorData: 164 bytes.
func vecRegAuthData(t *testing.T) []byte {
	t.Helper()
	rp := sha256.Sum256([]byte(vecRPID))
	d := append([]byte{}, rp[:]...)
	d = append(d, 0x45, 0, 0, 0, 0) // UP, UV, AT; sign count 0
	d = append(d, mustHex(t, strings.ReplaceAll(vecAAGUID, "-", ""))...)
	d = append(d, 0x00, 0x20)
	d = append(d, vecCredentialID(t)...)
	d = append(d, vecCOSEKey(t)...)
	require.Len(t, d, 164)
	return d
}

// vecAttestation is the attestationObject: {"fmt": "none", "attStmt": {}, "authData": …}, 194 bytes.
func vecAttestation(t *testing.T) []byte {
	t.Helper()
	o := []byte{0xa3, 0x63}
	o = append(o, "fmt"...)
	o = append(o, 0x64)
	o = append(o, "none"...)
	o = append(o, 0x67)
	o = append(o, "attStmt"...)
	o = append(o, 0xa0, 0x68)
	o = append(o, "authData"...)
	o = append(o, 0x58, 0xa4)
	o = append(o, vecRegAuthData(t)...)
	require.Len(t, o, 194)
	return o
}

// vecGetAuthData is the assertion's authenticatorData: 37 bytes.
func vecGetAuthData() []byte {
	rp := sha256.Sum256([]byte(vecRPID))
	return append(rp[:], 0x05, 0, 0, 0, 0) // UP, UV; sign count 0
}

// vecRegCredential is the registration credential, as a JSON value to compare semantically.
func vecRegCredential(t *testing.T) map[string]any {
	t.Helper()
	id := b64.EncodeToString(vecCredentialID(t))
	return map[string]any{
		"id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(vecClientData("webauthn.create", vecRegChal)),
			"attestationObject": b64.EncodeToString(vecAttestation(t)),
			"transports":        []any{"internal"},
		},
	}
}

// vecGetCredential is the assertion credential with signature sig.
func vecGetCredential(t *testing.T, sig string) map[string]any {
	t.Helper()
	id := b64.EncodeToString(vecCredentialID(t))
	return map[string]any{
		"id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(vecClientData("webauthn.get", vecGetChal)),
			"authenticatorData": b64.EncodeToString(vecGetAuthData()),
			"signature":         sig,
			"userHandle":        b64.EncodeToString([]byte(vecUserHandle)),
		},
	}
}

// buildVector makes the whole vector from the inputs, with a fresh signature.
func buildVector(t *testing.T) appVector {
	t.Helper()
	cdj := vecClientData("webauthn.get", vecGetChal)
	cdjHash := sha256.Sum256(cdj)
	digest := sha256.Sum256(append(vecGetAuthData(), cdjHash[:]...))
	sig, err := ecdsa.SignASN1(nil, vecPrivate(t), digest[:])
	require.NoError(t, err)
	sigB64 := b64.EncodeToString(sig)
	reg, err := json.Marshal(vecRegCredential(t))
	require.NoError(t, err)
	get, err := json.Marshal(vecGetCredential(t, sigB64))
	require.NoError(t, err)
	return appVector{
		Version: 1, RPID: vecRPID, Origin: vecOrigin, AAGUID: vecAAGUID, UserHandle: vecUserHandle,
		PrivateKey: vecPrivateKey, PublicKey: vecKey{X: vecX, Y: vecY},
		CredentialID: b64.EncodeToString(vecCredentialID(t)),
		Registration: vecReg{Challenge: vecRegChal,
			ClientDataJSON:    b64.EncodeToString(vecClientData("webauthn.create", vecRegChal)),
			AuthenticatorData: b64.EncodeToString(vecRegAuthData(t)),
			AttestationObject: b64.EncodeToString(vecAttestation(t)), Credential: reg},
		Assertion: vecGet{Challenge: vecGetChal, ClientDataJSON: b64.EncodeToString(cdj),
			AuthenticatorData: b64.EncodeToString(vecGetAuthData()), Signature: sigB64, Credential: get},
	}
}

func TestAppAuthenticatorVector(t *testing.T) {
	if *updateVector {
		raw, err := json.MarshalIndent(buildVector(t), "", "  ") //nolint:gosec // G117: a test-only key, published on purpose
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(vectorFile, append(raw, '\n'), 0o600))
	}
	t.Run("repository", func(t *testing.T) { checkVector(t, vectorFile) })
	if path := os.Getenv(vectorEnv); path != "" {
		t.Run("external", func(t *testing.T) { checkVector(t, filepath.Clean(path)) })
	}
}

// checkVector checks the vector in path: its deterministic fields against the inputs, its signature against the
// public key, and the whole of it against the real register/finish and login/finish.
func checkVector(t *testing.T, path string) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the repository's file or the one the tester named
	require.NoError(t, err)
	var v appVector
	require.NoError(t, json.Unmarshal(raw, &v))

	// (a) Every deterministic field is what the inputs give, byte for byte.
	assert.Equal(t, 1, v.Version)
	assert.Equal(t, vecRPID, v.RPID)
	assert.Equal(t, vecOrigin, v.Origin)
	assert.Equal(t, vecAAGUID, v.AAGUID)
	assert.Equal(t, vecUserHandle, v.UserHandle)
	assert.Equal(t, vecPrivateKey, v.PrivateKey)
	assert.Equal(t, vecKey{X: vecX, Y: vecY}, v.PublicKey)
	assert.Equal(t, b64.EncodeToString(vecCredentialID(t)), v.CredentialID)
	assert.Equal(t, vecRegChal, v.Registration.Challenge)
	assert.Equal(t, b64.EncodeToString(vecClientData("webauthn.create", vecRegChal)), v.Registration.ClientDataJSON)
	assert.Equal(t, b64.EncodeToString(vecRegAuthData(t)), v.Registration.AuthenticatorData)
	assert.Equal(t, b64.EncodeToString(vecAttestation(t)), v.Registration.AttestationObject)
	assert.Equal(t, vecGetChal, v.Assertion.Challenge)
	assert.Equal(t, b64.EncodeToString(vecClientData("webauthn.get", vecGetChal)), v.Assertion.ClientDataJSON)
	assert.Equal(t, b64.EncodeToString(vecGetAuthData()), v.Assertion.AuthenticatorData)
	assertJSONValue(t, vecRegCredential(t), v.Registration.Credential, "registration credential")
	assertJSONValue(t, vecGetCredential(t, v.Assertion.Signature), v.Assertion.Credential, "assertion credential")

	// The signature verifies, and is canonical DER (go-webauthn re-encodes it and compares).
	sig, err := b64.DecodeString(v.Assertion.Signature)
	require.NoError(t, err)
	cdjHash := sha256.Sum256(vecClientData("webauthn.get", vecGetChal))
	digest := sha256.Sum256(append(vecGetAuthData(), cdjHash[:]...))
	assert.True(t, ecdsa.VerifyASN1(&vecPrivate(t).PublicKey, digest[:], sig), "the signature verifies")

	// (b) The server takes it: the registration through register/finish and the assertion through login/finish.
	runVector(t, v)
}

// assertJSONValue compares a JSON value with the expected one, member order aside.
func assertJSONValue(t *testing.T, want map[string]any, got json.RawMessage, what string) {
	t.Helper()
	var g any
	require.NoError(t, json.Unmarshal(got, &g), what)
	w, err := json.Marshal(want)
	require.NoError(t, err)
	var wv any
	require.NoError(t, json.Unmarshal(w, &wv))
	assert.Equal(t, wv, g, what)
}

// runVector registers the vector's credential for Alice, the superadmin of hub.example.org (through a setup link,
// whose registration keeps her person id as the user handle), then signs in with the vector's assertion. Each
// ceremony's challenge is replaced with the vector's.
func runVector(t *testing.T, v appVector) {
	t.Helper()
	e := newEnv(t, func(o *Options) {
		o.Site = core.Site{PublicURL: vecOrigin, ClientIP: core.ClientIPCloudflare}
		o.NativeSessions = true
		o.Apps = []App{{Name: "Example App", AAGUID: vecAAGUID, Product: "FamilyHub"}}
	})
	ctx := context.Background()
	now := e.clock.Now()
	require.NoError(t, e.st.Accounts().Create(ctx, core.Account{ID: "acc_family2222222222",
		Name: "The Example Family", CreatedAt: now}))
	require.NoError(t, e.st.People().Create(ctx, core.Person{ID: vecUserHandle, AccountID: "acc_family2222222222",
		Name: "Alice", Role: core.RoleOwner, Superadmin: true, CreatedAt: now}))
	out, err := e.command("setup-link")
	require.NoError(t, err)
	token := tokenOf(t, out, vecOrigin+"/setup#t=")

	app := e.browser()
	app.origin, app.ua = "", "FamilyHub/1.0.0 (iPhone; iOS 26.1)" // a native client sends no Origin
	opts := app.begin("/api/auth/register/begin", map[string]string{"token": token})
	var o struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
		RP struct {
			ID string `json:"id"`
		} `json:"rp"`
	}
	require.NoError(t, json.Unmarshal(opts, &o))
	assert.Equal(t, b64.EncodeToString([]byte(vecUserHandle)), o.User.ID)
	assert.Equal(t, vecRPID, o.RP.ID)
	e.fixChallenge(o.Challenge, v.Registration.Challenge)
	rec := app.do(http.MethodPost, "/api/auth/register/finish", map[string]any{"credential": v.Registration.Credential,
		"session_transport": "header"})
	wantStatus(t, rec, http.StatusOK)
	reg := decodeAs[tokenBody](t, rec)
	assert.Equal(t, "Alice", reg.Person.Name)
	require.NotNil(t, reg.Session, "the app gets its session token")
	app.useToken(reg.Session.Token)
	wantStatus(t, app.do(http.MethodGet, "/api/me", nil), http.StatusOK)
	pks, err := e.st.Passkeys().ListByPerson(ctx, vecUserHandle)
	require.NoError(t, err)
	require.Len(t, pks, 1)
	assert.Equal(t, vecCredentialID(t), pks[0].CredentialID)
	assert.Equal(t, "Example App", pks[0].Name, "named after the app by its AAGUID")
	_, cred, err := decodeCredential(pks[0].Data)
	require.NoError(t, err)
	assert.Equal(t, mustHex(t, strings.ReplaceAll(vecAAGUID, "-", "")), cred.Authenticator.AAGUID,
		"the stored credential keeps the app's AAGUID")
	assert.False(t, cred.Flags.BackupEligible)

	e.clock.Add(time.Minute)
	other := e.browser()
	other.origin, other.ua = "", app.ua
	opts = other.begin("/api/auth/login/begin", map[string]any{})
	require.NoError(t, json.Unmarshal(opts, &o))
	e.fixChallenge(o.Challenge, v.Assertion.Challenge)
	// A signature of other bytes is refused: the check below is a real one.
	forged := bytes.Replace(v.Assertion.Credential, []byte(v.Assertion.Signature),
		[]byte(b64.EncodeToString(forgedSignature(t))), 1)
	rec = other.do(http.MethodPost, "/api/auth/login/finish", map[string]any{"credential": json.RawMessage(forged),
		"session_transport": "header"})
	wantError(t, rec, http.StatusBadRequest, "invalid")

	opts = other.begin("/api/auth/login/begin", map[string]any{})
	require.NoError(t, json.Unmarshal(opts, &o))
	e.fixChallenge(o.Challenge, v.Assertion.Challenge)
	rec = other.do(http.MethodPost, "/api/auth/login/finish", map[string]any{"credential": v.Assertion.Credential,
		"session_transport": "header"})
	wantStatus(t, rec, http.StatusOK)
	got := decodeAs[tokenBody](t, rec)
	assert.Equal(t, vecUserHandle, got.Person.ID)
	require.NotNil(t, got.Session)
	other.useToken(got.Session.Token)
	wantStatus(t, other.do(http.MethodGet, "/api/me", nil), http.StatusOK)
}

// forgedSignature is a valid signature of the key over other bytes.
func forgedSignature(t *testing.T) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte("something else"))
	sig, err := ecdsa.SignASN1(nil, vecPrivate(t), digest[:])
	require.NoError(t, err)
	return sig
}

// fixChallenge moves the pending ceremony of challenge from to challenge to, so a finish built for a fixed
// challenge (a test vector) finds it.
func (e *env) fixChallenge(from, to string) {
	e.t.Helper()
	cs := e.a.ceremonies
	cs.mu.Lock()
	defer cs.mu.Unlock()
	c, ok := cs.m[from]
	require.True(e.t, ok, "no pending ceremony for the challenge")
	delete(cs.m, from)
	c.data.Challenge = to
	cs.m[to] = c
}
