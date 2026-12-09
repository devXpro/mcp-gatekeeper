package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// App Attest at the app connect exchange (docs/NATIVE.md, "App Attest"): the verification against attestations built
// here under a test root, and the exchange end to end.

const (
	testAppID  = "ABCDE12345.org.example.familyapp"
	otherAppID = "ZYXWV98765.org.example.lookalike"
)

// attestCA is a test root and intermediate, standing in for Apple's.
type attestCA struct {
	roots     *x509.CertPool
	interKey  *ecdsa.PrivateKey
	interCert *x509.Certificate
}

func newKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	require.NoError(t, err)
	return k
}

func makeCert(t *testing.T, tmpl, parent *x509.Certificate, pub any, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

// newAttestCA makes a root and an intermediate valid from a year before now to ten years after.
func newAttestCA(t *testing.T, now time.Time) *attestCA {
	t.Helper()
	rootKey, interKey := newKey(t, elliptic.P384()), newKey(t, elliptic.P384())
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "Test App Attestation Root CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(10, 0, 0)}
	root := makeCert(t, ca, ca, &rootKey.PublicKey, rootKey)
	inter := makeCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Test App Attestation CA 1"}, IsCA: true,
		BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(10, 0, 0)}, root, &interKey.PublicKey, rootKey)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &attestCA{roots: pool, interKey: interKey, interCert: inter}
}

// attestSpec is what one attestation holds; attest fills it with a valid production attestation of testAppID, and
// each test spoils one part.
type attestSpec struct {
	clientDataHash []byte
	fmt            string
	appID          string
	flags          byte
	counter        uint32
	aaguid         []byte
	credID         []byte // nil: the key ID
	keyID          []byte // what the body says; nil: the key ID
	ext            map[string]any
	nonceExt       []byte // the extension's value; nil: the right nonce
	noNonceExt     bool
	notBefore      time.Time
	notAfter       time.Time
	leafKey        *ecdsa.PrivateKey
	signer         *attestCA // nil: the CA attest was called on
	x5c            func(leaf, inter []byte) [][]byte
	object         func(m map[string]any) // last change to the CBOR map
	authData       func(b []byte) []byte  // last change to the authenticator data
}

// attest makes an attestation over clientDataHash and answers the body's key_id and attestation.
func (ca *attestCA) attest(t *testing.T, clientDataHash []byte, now time.Time, change ...func(*attestSpec)) (string, string) {
	t.Helper()
	s := &attestSpec{clientDataHash: clientDataHash, fmt: "apple-appattest", appID: testAppID, flags: 0x40,
		aaguid: aaguidProduction, notBefore: now.Add(-time.Hour), notAfter: now.Add(72 * time.Hour),
		leafKey: newKey(t, elliptic.P256()), signer: ca}
	for _, c := range change {
		c(s)
	}
	pub, err := s.leafKey.PublicKey.ECDH()
	require.NoError(t, err)
	point := pub.Bytes()
	sum := sha256.Sum256(point)
	keyID := sum[:]
	if s.credID == nil {
		s.credID = keyID
	}
	if s.keyID == nil {
		s.keyID = keyID
	}
	half := (len(point) - 1) / 2
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1 : 1+half], -3: point[1+half:]})
	require.NoError(t, err)
	rp := sha256.Sum256([]byte(s.appID))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, s.flags)
	ad = binary.BigEndian.AppendUint32(ad, s.counter)
	ad = append(ad, s.aaguid...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(s.credID))) //nolint:gosec // G115: at most 32 bytes here
	ad = append(ad, s.credID...)
	ad = append(ad, cose...)
	if s.ext != nil {
		ext, err := cbor.Marshal(s.ext)
		require.NoError(t, err)
		ad = append(ad, ext...)
	}
	if s.authData != nil {
		ad = s.authData(ad)
	}
	nonce := sha256.Sum256(append(append([]byte{}, ad...), s.clientDataHash...))
	value := s.nonceExt
	if value == nil {
		value, err = asn1.Marshal(struct {
			Nonce []byte `asn1:"tag:1,explicit"`
		}{nonce[:]})
		require.NoError(t, err)
	}
	tmpl := &x509.Certificate{Subject: pkix.Name{CommonName: hex.EncodeToString(keyID)}, NotBefore: s.notBefore,
		NotAfter: s.notAfter, KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	if !s.noNonceExt {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: oidAppAttestNonce, Value: value}}
	}
	leaf := makeCert(t, tmpl, s.signer.interCert, &s.leafKey.PublicKey, s.signer.interKey)
	x5c := [][]byte{leaf.Raw, s.signer.interCert.Raw}
	if s.x5c != nil {
		x5c = s.x5c(leaf.Raw, s.signer.interCert.Raw)
	}
	m := map[string]any{"fmt": s.fmt, "attStmt": map[string]any{"x5c": x5c, "receipt": []byte("a receipt")},
		"authData": ad}
	if s.object != nil {
		s.object(m)
	}
	obj, err := cbor.Marshal(m)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(s.keyID), base64.RawURLEncoding.EncodeToString(obj)
}

// testAttester is an attester of o whose root is the CA's.
func testAttester(t *testing.T, ca *attestCA, o AppAttest) *attester {
	t.Helper()
	v, err := newAttester(&o)
	require.NoError(t, err)
	v.roots = ca.roots
	return v
}

var attestNow = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

// The embedded root is Apple's App Attestation Root CA: the fingerprint recorded in the comment.
func TestAppAttestRoot(t *testing.T) {
	root, err := parseAppAttestRoot()
	require.NoError(t, err)
	sum := sha256.Sum256(root.Raw)
	assert.Equal(t, "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932", hex.EncodeToString(sum[:]))
	assert.Equal(t, "Apple App Attestation Root CA", root.Subject.CommonName)
	assert.Equal(t, []string{"Apple Inc."}, root.Subject.Organization)
	assert.True(t, root.IsCA)
	require.NoError(t, root.CheckSignatureFrom(root), "self-signed")
	assert.Equal(t, time.Date(2045, 3, 15, 0, 0, 0, 0, time.UTC), root.NotAfter)
}

func TestAppAttestValid(t *testing.T) {
	ca := newAttestCA(t, attestNow)
	v := testAttester(t, ca, AppAttest{AppIDs: []string{otherAppID, testAppID}})
	cdh := appConnectClientDataHash(testOrigin, "code", "verifier")
	keyID, att := ca.attest(t, cdh, attestNow)
	got, failed := v.verify(keyID, att, cdh, attestNow)
	assert.Empty(t, failed)
	assert.Equal(t, attested{appID: testAppID}, got, "no extensions: no category and no version")

	// Apple's extensions: a build category of the published apps and a version pass; absent they are not required.
	// The category and the version are reported.
	for _, category := range []uint32{categoryTestFlight, categoryAppStore} {
		le := binary.LittleEndian.AppendUint32(nil, category)
		for _, value := range []any{le, category} {
			keyID, att = ca.attest(t, cdh, attestNow, func(s *attestSpec) {
				s.ext = map[string]any{extValidationCategory: value, extBundleVersion: "1.4.2"}
			})
			got, failed = v.verify(keyID, att, cdh, attestNow)
			assert.Empty(t, failed, "category %d as %T", category, value)
			assert.Equal(t, attested{appID: testAppID, category: category, hasCategory: true, hasVersion: true}, got)
		}
	}
	// The ED flag set or not (Apple's own attestations carry extensions without it).
	keyID, att = ca.attest(t, cdh, attestNow, func(s *attestSpec) {
		s.flags = 0xC0
		s.ext = map[string]any{extBundleVersion: "1"}
	})
	_, failed = v.verify(keyID, att, cdh, attestNow)
	assert.Empty(t, failed)
	// More than one intermediate place in x5c is fine; the chain decides.
	keyID, att = ca.attest(t, cdh, attestNow, func(s *attestSpec) {
		s.x5c = func(leaf, inter []byte) [][]byte { return [][]byte{leaf, inter, inter} }
	})
	_, failed = v.verify(keyID, att, cdh, attestNow)
	assert.Empty(t, failed)
}

// One case per check, each refused by that check, in Apple's order.
func TestAppAttestChecks(t *testing.T) {
	ca := newAttestCA(t, attestNow)
	other := newAttestCA(t, attestNow)
	v := testAttester(t, ca, AppAttest{AppIDs: []string{testAppID}})
	cdh := appConnectClientDataHash(testOrigin, "code", "verifier")
	keyID, att := ca.attest(t, cdh, attestNow)
	rawAtt, err := base64.RawURLEncoding.DecodeString(att)
	require.NoError(t, err)
	b64 := base64.RawURLEncoding.EncodeToString
	cborOf := func(v any) string {
		raw, err := cbor.Marshal(v)
		require.NoError(t, err)
		return b64(raw)
	}
	spoiled := func(change func(*attestSpec)) (string, string) { return ca.attest(t, cdh, attestNow, change) }
	pair := func(k, a string) [2]string { return [2]string{k, a} }

	cases := []struct {
		name  string
		check string
		body  [2]string
	}{
		// 1. The body.
		{"no key ID", checkBody, pair("", att)},
		{"no attestation", checkBody, pair(keyID, "")},
		{"a padded key ID", checkBody, pair(keyID+"=", att)},
		{"a key ID in standard base64", checkBody, pair(strings.NewReplacer("-", "+", "_", "/").Replace(keyID)+"=", att)},
		{"a short key ID", checkBody, pair(keyID[:42], att)},
		{"a key ID of non-zero trailing bits", checkBody, pair(keyID[:42]+"B", att)},
		{"an attestation in standard base64", checkBody, pair(keyID, base64.StdEncoding.EncodeToString(rawAtt))},
		{"an attestation too long", checkBody, pair(keyID, strings.Repeat("A", maxAttestationText+1))},
		// 2. The object.
		{"not CBOR", checkObject, pair(keyID, b64([]byte("not cbor")))},
		{"trailing bytes", checkObject, pair(keyID, b64(append(append([]byte{}, rawAtt...), 0)))},
		{"another format", checkObject, pair(spoiled(func(s *attestSpec) { s.fmt = "packed" }))},
		{"one certificate", checkObject, pair(spoiled(func(s *attestSpec) {
			s.x5c = func(leaf, _ []byte) [][]byte { return [][]byte{leaf} }
		}))},
		{"five certificates", checkObject, pair(spoiled(func(s *attestSpec) {
			s.x5c = func(leaf, inter []byte) [][]byte { return [][]byte{leaf, inter, inter, inter, inter} }
		}))},
		{"a certificate that is not one", checkObject, pair(spoiled(func(s *attestSpec) {
			s.x5c = func(leaf, _ []byte) [][]byte { return [][]byte{leaf, []byte("junk")} }
		}))},
		{"no authData", checkObject, pair(spoiled(func(s *attestSpec) {
			s.object = func(m map[string]any) { delete(m, "authData") }
		}))},
		{"a short authData", checkObject, pair(spoiled(func(s *attestSpec) {
			s.authData = func(b []byte) []byte { return b[:54] }
		}))},
		{"a credential ID longer than the data", checkObject, pair(spoiled(func(s *attestSpec) {
			s.authData = func(b []byte) []byte { binary.BigEndian.PutUint16(b[53:55], 0xFFFF); return b }
		}))},
		{"no COSE key", checkObject, pair(spoiled(func(s *attestSpec) {
			s.authData = func(b []byte) []byte { return b[:55+32] }
		}))},
		{"bytes after the extensions", checkObject, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extBundleVersion: "1"}
			s.authData = func(b []byte) []byte { return append(b, 0) }
		}))},
		{"extensions that are not a map", checkObject, pair(spoiled(func(s *attestSpec) {
			s.authData = func(b []byte) []byte { return append(b, 0x01) }
		}))},
		{"a duplicate key", checkObject, pair(keyID, b64(dupFmt(t, rawAtt)))},
		{"the attStmt not a map", checkObject, pair(keyID, cborOf(map[string]any{"fmt": "apple-appattest",
			"attStmt": 1, "authData": []byte{}}))},
		// 3. The chain.
		{"another root", checkChain, pair(spoiled(func(s *attestSpec) { s.signer = other }))},
		{"the leaf expired", checkChain, pair(spoiled(func(s *attestSpec) {
			s.notBefore, s.notAfter = attestNow.Add(-72*time.Hour), attestNow.Add(-time.Second)
		}))},
		{"the leaf not yet valid", checkChain, pair(spoiled(func(s *attestSpec) {
			s.notBefore = attestNow.Add(time.Minute)
		}))},
		{"the leaf twice, no intermediate", checkChain, pair(spoiled(func(s *attestSpec) {
			s.x5c = func(leaf, _ []byte) [][]byte { return [][]byte{leaf, leaf} }
		}))},
		// 4. The nonce.
		{"another client data hash", checkNonce, pair(ca.attest(t, appConnectClientDataHash(testOrigin, "code",
			"other"), attestNow))},
		{"no nonce extension", checkNonce, pair(spoiled(func(s *attestSpec) { s.noNonceExt = true }))},
		{"a bare octet string", checkNonce, pair(spoiled(func(s *attestSpec) {
			s.nonceExt, _ = asn1.Marshal(make([]byte, 32))
		}))},
		{"an implicit tag", checkNonce, pair(spoiled(func(s *attestSpec) {
			s.nonceExt, _ = asn1.Marshal(struct {
				N []byte `asn1:"tag:1"`
			}{make([]byte, 32)})
		}))},
		{"bytes after the sequence", checkNonce, pair(spoiled(func(s *attestSpec) {
			s.nonceExt, _ = asn1.Marshal(struct {
				N []byte `asn1:"tag:1,explicit"`
			}{make([]byte, 32)})
			s.nonceExt = append(s.nonceExt, 0)
		}))},
		// 5. The key.
		{"another key ID", checkKey, pair(spoiled(func(s *attestSpec) {
			s.keyID = bytes.Repeat([]byte{7}, 32)
			s.credID = s.keyID
		}))},
		{"a P-384 key", checkKey, pair(spoiled(func(s *attestSpec) { s.leafKey = newKey(t, elliptic.P384()) }))},
		// 6. The app.
		{"an app outside the list", checkApp, pair(spoiled(func(s *attestSpec) { s.appID = otherAppID }))},
		{"the bundle ID alone", checkApp, pair(spoiled(func(s *attestSpec) { s.appID = "org.example.familyapp" }))},
		// 7. The counter.
		{"a counter of 1", checkCounter, pair(spoiled(func(s *attestSpec) { s.counter = 1 }))},
		// 8. The environment.
		{"development", checkEnvironment, pair(spoiled(func(s *attestSpec) { s.aaguid = aaguidDevelopment }))},
		{"another aaguid", checkEnvironment, pair(spoiled(func(s *attestSpec) {
			s.aaguid = []byte("appattest\x00\x00\x00\x00\x00\x00\x01")
		}))},
		// 9. The credential.
		{"another credential ID", checkCredential, pair(spoiled(func(s *attestSpec) {
			s.credID = bytes.Repeat([]byte{7}, 32)
		}))},
		{"a shorter credential ID", checkCredential, pair(spoiled(func(s *attestSpec) {
			s.credID = bytes.Repeat([]byte{7}, 16)
		}))},
		// 10. The validation category.
		{"category 0", checkCategory, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: []byte{0, 0, 0, 0}}
		}))},
		{"category 1, the system", checkCategory, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: []byte{1, 0, 0, 0}}
		}))},
		{"category 3, development signing, without AllowDevelopment", checkCategory, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: []byte{3, 0, 0, 0}}
		}))},
		{"category 5, ad hoc or enterprise, without AllowDevelopment", checkCategory, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: uint32(5)}
		}))},
		{"category 6, Developer ID", checkCategory, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: uint32(6)}
		}))},
		{"category 10", checkCategory, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: []byte{10, 0, 0, 0}}
		}))},
		{"category 4 big-endian", checkCategory, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: []byte{0, 0, 0, 4}}
		}))},
		{"a category of 3 bytes", checkCategory, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: []byte{4, 0, 0}}
		}))},
		{"a category as text", checkCategory, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: "4"}
		}))},
		// 11. The bundle version.
		{"a version as a number", checkVersion, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extBundleVersion: 1}
		}))},
		{"an empty version", checkVersion, pair(spoiled(func(s *attestSpec) {
			s.ext = map[string]any{extBundleVersion: ""}
		}))},
	}
	for _, c := range cases {
		app, failed := v.verify(c.body[0], c.body[1], cdh, attestNow)
		assert.Equal(t, c.check, failed, c.name)
		assert.Empty(t, app, c.name)
	}
}

// Production and development keys: development only with AllowDevelopment, production always.
func TestAppAttestEnvironment(t *testing.T) {
	ca := newAttestCA(t, attestNow)
	cdh := appConnectClientDataHash(testOrigin, "code", "verifier")
	prodKey, prod := ca.attest(t, cdh, attestNow)
	devKey, dev := ca.attest(t, cdh, attestNow, func(s *attestSpec) { s.aaguid = aaguidDevelopment })

	strict := testAttester(t, ca, AppAttest{AppIDs: []string{testAppID}})
	_, failed := strict.verify(prodKey, prod, cdh, attestNow)
	assert.Empty(t, failed)
	_, failed = strict.verify(devKey, dev, cdh, attestNow)
	assert.Equal(t, checkEnvironment, failed)

	both := testAttester(t, ca, AppAttest{AppIDs: []string{testAppID}, AllowDevelopment: true})
	_, failed = both.verify(prodKey, prod, cdh, attestNow)
	assert.Empty(t, failed)
	got, failed := both.verify(devKey, dev, cdh, attestNow)
	assert.Empty(t, failed)
	assert.True(t, got.development)
	got, _ = both.verify(prodKey, prod, cdh, attestNow)
	assert.False(t, got.development)
}

// The launch validation categories: production accepts TestFlight (2) and App Store (4) only; development signing (3)
// and ad hoc or enterprise (5) need AllowDevelopment (R3-15); the others are never accepted.
func TestAppAttestCategories(t *testing.T) {
	ca := newAttestCA(t, attestNow)
	cdh := appConnectClientDataHash(testOrigin, "code", "verifier")
	strict := testAttester(t, ca, AppAttest{AppIDs: []string{testAppID}})
	loose := testAttester(t, ca, AppAttest{AppIDs: []string{testAppID}, AllowDevelopment: true})
	for category := uint32(0); category <= 11; category++ {
		keyID, att := ca.attest(t, cdh, attestNow, func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: binary.LittleEndian.AppendUint32(nil, category)}
		})
		published := category == categoryTestFlight || category == categoryAppStore
		development := category == categoryDevelopment || category == categoryAdHoc
		for _, c := range []struct {
			name string
			v    *attester
			want bool
		}{{"production", strict, published}, {"AllowDevelopment", loose, published || development}} {
			got, failed := c.v.verify(keyID, att, cdh, attestNow)
			if c.want {
				assert.Empty(t, failed, "category %d, %s", category, c.name)
				assert.Equal(t, category, got.category)
			} else {
				assert.Equal(t, checkCategory, failed, "category %d, %s", category, c.name)
			}
		}
	}
}

func TestAppAttestOptions(t *testing.T) {
	base := func() Options {
		return Options{Site: testSite, Brand: testBrand, Store: newFakeStore(), NativeSessions: true,
			DeviceLinks: true, AppConnect: true}
	}
	for _, bad := range []*AppAttest{
		{},
		{AppIDs: []string{}},
		{AppIDs: []string{"org.example.familyapp"}},
		{AppIDs: []string{"abcde12345.org.example.familyapp"}},
		{AppIDs: []string{"ABCDE1234.org.example.familyapp"}},
		{AppIDs: []string{"ABCDE12345."}},
		{AppIDs: []string{"ABCDE12345.org..example"}},
		{AppIDs: []string{"ABCDE12345.org.example app"}},
		{AppIDs: []string{testAppID, testAppID}},
	} {
		o := base()
		o.AppAttest = bad
		_, err := New(o)
		assert.ErrorContains(t, err, "AppAttest", "%v", bad.AppIDs)
	}
	o := base()
	o.AppConnect, o.AppAttest = false, &AppAttest{AppIDs: []string{testAppID}}
	_, err := New(o)
	require.ErrorContains(t, err, "needs AppConnect")

	o = base()
	o.AppAttest = &AppAttest{AppIDs: []string{testAppID, "V0123ABCDE.com.example.app-two"}}
	_, err = New(o)
	require.NoError(t, err)
}

// The exchange end to end with the test root: a valid attestation lets the code through and is audited, an invalid
// one is 400 attestation_invalid with one body and leaves the grant live, and discovery says so.
func TestAppConnectAttested(t *testing.T) {
	ca := newAttestCA(t, attestNow)
	e := newEnv(t, native, func(o *Options) { o.AppAttest = &AppAttest{AppIDs: []string{testAppID}} })
	e.a.attest.roots = ca.roots
	web, _ := e.superadmin(newDevice())
	app := e.app()
	app.ip = web.ip

	// Discovery says so, and the client data uses its public_url exactly as it is printed.
	raw, err := json.Marshal(e.a.Discovery())
	require.NoError(t, err)
	var disc struct {
		PublicURL string `json:"public_url"`
		AppAttest *bool  `json:"app_attest"`
	}
	require.NoError(t, json.Unmarshal(raw, &disc))
	require.NotNil(t, disc.AppAttest)
	assert.True(t, *disc.AppAttest)
	assert.Equal(t, testOrigin, disc.PublicURL)
	clientData := func(code, verifier string) []byte {
		sum := sha256.Sum256([]byte("mcp-gatekeeper-app-connect-v1\n" + disc.PublicURL + "\n" + code + "\n" + verifier))
		return sum[:]
	}
	require.Equal(t, clientData("c", "v"), appConnectClientDataHash(e.a.site.PublicURL, "c", "v"))

	exchange := func(code, verifier, keyID, att string) *httptest.ResponseRecorder {
		return app.do(http.MethodPost, "/api/auth/app-connect/token", map[string]string{"code": code,
			"verifier": verifier, "key_id": keyID, "attestation": att})
	}

	verifier, challenge := e.pkce()
	code := web.approved(challenge).Code

	// Refused: no attestation, one for another code, another hub, another app, development; one body every time,
	// and the grant stays live.
	var refusals []errBody
	refuse := func(rec *httptest.ResponseRecorder, what string) {
		t.Helper()
		refusals = append(refusals, wantError(t, rec, http.StatusBadRequest, CodeAttestationInvalid))
		assert.Nil(t, e.grantOf(code).UsedAt, what)
	}
	refuse(app.exchangeApp(code, verifier), "no attestation")
	k, a := ca.attest(t, clientData(newToken(), verifier), e.clock.Now())
	refuse(exchange(code, verifier, k, a), "an attestation for another code")
	k, a = ca.attest(t, appConnectClientDataHash("https://other.example.org", code, verifier), e.clock.Now())
	refuse(exchange(code, verifier, k, a), "an attestation for another hub")
	k, a = ca.attest(t, clientData(code, verifier), e.clock.Now(), func(s *attestSpec) { s.appID = otherAppID })
	refuse(exchange(code, verifier, k, a), "another app")
	k, a = ca.attest(t, clientData(code, verifier), e.clock.Now(), func(s *attestSpec) { s.aaguid = aaguidDevelopment })
	refuse(exchange(code, verifier, k, a), "development")
	// A valid attestation with a wrong verifier: the attestation binds the verifier, so it is refused there too.
	other, _ := e.pkce()
	k, a = ca.attest(t, clientData(code, other), e.clock.Now())
	refuse(exchange(code, verifier, k, a), "the verifier changed after the attestation")
	for _, r := range refusals[1:] {
		assert.Equal(t, refusals[0], r)
	}
	assert.True(t, e.logged("auth: an app connect attestation was refused", "check", checkBody))
	assert.True(t, e.logged("auth: an app connect attestation was refused", "check", checkNonce))
	assert.True(t, e.logged("auth: an app connect attestation was refused", "check", checkApp))
	assert.True(t, e.logged("auth: an app connect attestation was refused", "check", checkEnvironment))

	// A genuine attestation over a wrong verifier passes the attestation and meets the code checks: 404.
	k, a = ca.attest(t, clientData(code, other), e.clock.Now())
	wantError(t, exchange(code, other, k, a), http.StatusNotFound, "not_found")
	assert.Nil(t, e.grantOf(code).UsedAt)

	// Valid: the device link comes out, and the audit names the app.
	k, a = ca.attest(t, clientData(code, verifier), e.clock.Now())
	rec := exchange(code, verifier, k, a)
	wantStatus(t, rec, http.StatusOK)
	link := decodeAs[appLinkBody](t, rec)
	e.secret(link.Token)
	require.True(t, wellFormedToken(link.Token))
	entry := e.lastAudit()
	assert.Equal(t, "auth.app-connect.exchange", entry.Action)
	assert.Equal(t, testAppID, entry.Detail["attested_app"])
	assert.Len(t, entry.Detail, 5)
	assert.True(t, e.logged("auth: an app connect attestation was accepted", "category_present", "false",
		"bundle_version_present", "false", "environment", "production"))

	// The same attestation again (a replay) finds the code used: the attestation still verifies, the code does not.
	wantError(t, exchange(code, verifier, k, a), http.StatusNotFound, "not_found")
	// Presented at another hub, it does not verify there.
	e2 := newEnv(t, native, func(o *Options) {
		o.Site.PublicURL = "https://other.example.org"
		o.Site.RPID = "other.example.org"
		o.AppAttest = &AppAttest{AppIDs: []string{testAppID}}
	})
	e2.a.attest.roots = ca.roots
	wantError(t, e2.app().do(http.MethodPost, "/api/auth/app-connect/token", map[string]string{"code": code,
		"verifier": verifier, "key_id": k, "attestation": a}), http.StatusBadRequest, CodeAttestationInvalid)

	// The rate limit is the exchange's, attestation failures included.
	flood := e.app()
	flood.ip = "198.51.100.98"
	for range tokenPerAddress {
		wantError(t, flood.exchangeApp(newToken(), verifier), http.StatusBadRequest, CodeAttestationInvalid)
	}
	wantError(t, flood.exchangeApp(newToken(), verifier), http.StatusTooManyRequests, "rate_limited")
	assertNoSecrets(t, e)
}

// An accepted attestation is logged with what the first real exchanges confirm (R3-11): the launch validation category,
// whether the bundle version was there, the environment; no key ID, code, verifier or attestation.
func TestAppConnectAttestedLog(t *testing.T) {
	ca := newAttestCA(t, attestNow)
	e := newEnv(t, native, func(o *Options) { o.AppAttest = &AppAttest{AppIDs: []string{testAppID}, AllowDevelopment: true} })
	e.a.attest.roots = ca.roots
	web, _ := e.superadmin(newDevice())
	app := e.app()
	app.ip = web.ip

	for _, c := range []struct {
		name  string
		spec  func(*attestSpec)
		attrs []string
	}{
		{"TestFlight with a version", func(s *attestSpec) {
			s.ext = map[string]any{extValidationCategory: binary.LittleEndian.AppendUint32(nil, 2), extBundleVersion: "1.4.2"}
		}, []string{"category", "2", "category_present", "true", "bundle_version_present", "true", "environment", "production"}},
		{"a development build", func(s *attestSpec) {
			s.aaguid = aaguidDevelopment
			s.ext = map[string]any{extValidationCategory: uint32(3)}
		}, []string{"category", "3", "category_present", "true", "bundle_version_present", "false", "environment", "development"}},
	} {
		verifier, challenge := e.pkce()
		code := web.approved(challenge).Code
		cdh := appConnectClientDataHash(testOrigin, code, verifier)
		k, a := ca.attest(t, cdh, e.clock.Now(), c.spec)
		rec := app.do(http.MethodPost, "/api/auth/app-connect/token", map[string]string{"code": code,
			"verifier": verifier, "key_id": k, "attestation": a})
		wantStatus(t, rec, http.StatusOK)
		e.secret(decodeAs[appLinkBody](t, rec).Token)
		assert.True(t, e.logged("auth: an app connect attestation was accepted", c.attrs...), c.name)
		for _, r := range e.logs.Records() {
			assert.NotContains(t, fmt.Sprint(r.Attrs), k, c.name)
			assert.NotContains(t, fmt.Sprint(r.Attrs), code, c.name)
			assert.NotContains(t, fmt.Sprint(r.Attrs), verifier, c.name)
		}
	}
	assertNoSecrets(t, e)
}

// Unset, the exchange ignores the attestation fields, the audit has no attested_app and discovery no app_attest.
func TestAppConnectNotAttested(t *testing.T) {
	e := newEnv(t, native)
	raw, err := json.Marshal(e.a.Discovery())
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "app_attest")
	web, _ := e.superadmin(newDevice())
	verifier, challenge := e.pkce()
	code := web.approved(challenge).Code
	rec := e.app().do(http.MethodPost, "/api/auth/app-connect/token", map[string]string{"code": code,
		"verifier": verifier, "key_id": "junk", "attestation": "junk"})
	wantStatus(t, rec, http.StatusOK)
	e.secret(decodeAs[appLinkBody](t, rec).Token)
	_, has := e.lastAudit().Detail["attested_app"]
	assert.False(t, has)
}

// dupFmt adds a second "fmt" to the attestation object's map.
func dupFmt(t *testing.T, obj []byte) []byte {
	t.Helper()
	require.Equal(t, byte(0xa3), obj[0], "a map of three")
	k, err := cbor.Marshal("fmt")
	require.NoError(t, err)
	v, err := cbor.Marshal("apple-appattest")
	require.NoError(t, err)
	out := append([]byte{0xa4}, obj[1:]...)
	return append(append(out, k...), v...)
}
