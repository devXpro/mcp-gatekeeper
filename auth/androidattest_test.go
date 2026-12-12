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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Android Key Attestation at the app connect exchange (docs/NATIVE.md, "Android Key Attestation"): the verification
// against chains built here under a test root and against chains of real devices, and the exchange end to end.

const (
	testAndroidPackage  = "org.example.familyapp"
	otherAndroidPackage = "org.example.lookalike"
)

var (
	testAndroidDigest  = sha256.Sum256([]byte("the app's signing certificate"))
	otherAndroidDigest = sha256.Sum256([]byte("another developer's signing certificate"))
)

func testAndroidOptions() AndroidAttest {
	return AndroidAttest{Apps: []AndroidApp{{Package: testAndroidPackage,
		CertDigests: []string{hex.EncodeToString(testAndroidDigest[:])}}}}
}

// androidCA is a test root, a remote provisioning intermediate and a device's attestation key, standing in for
// Google's chain.
type androidCA struct {
	roots    []*x509.Certificate
	root     *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	inter    *x509.Certificate
	attKey   *ecdsa.PrivateKey
	att      *x509.Certificate
	interKey *ecdsa.PrivateKey
}

var androidSerial int64 = 0x5eed

// signCert signs tmpl with signer under parent (the template itself for a root).
func signCert(t *testing.T, tmpl, parent *x509.Certificate, pub any, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	if tmpl.SerialNumber == nil {
		androidSerial++
		tmpl.SerialNumber = big.NewInt(androidSerial)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func newAndroidCA(t *testing.T, now time.Time) *androidCA {
	t.Helper()
	rootKey, interKey, attKey := newKey(t, elliptic.P384()), newKey(t, elliptic.P384()), newKey(t, elliptic.P256())
	caTmpl := func(name pkix.Name, from, to time.Time) *x509.Certificate {
		return &x509.Certificate{Subject: name, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotBefore: from, NotAfter: to}
	}
	rootTmpl := caTmpl(pkix.Name{CommonName: "Test Key Attestation CA1", Organization: []string{"Google LLC"}},
		now.AddDate(-1, 0, 0), now.AddDate(10, 0, 0))
	root := signCert(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	inter := signCert(t, caTmpl(pkix.Name{CommonName: "Droid CA2", Organization: []string{"Google LLC"}},
		now.AddDate(0, -1, 0), now.AddDate(3, 0, 0)), root, &interKey.PublicKey, rootKey)
	ca := &androidCA{roots: []*x509.Certificate{root}, root: root, rootKey: rootKey, inter: inter, interKey: interKey,
		attKey: attKey}
	ca.att = ca.attestationKeyCert(t, now.Add(-24*time.Hour), now.Add(13*24*time.Hour), nil)
	return ca
}

// attestationKeyCert is the device's attestation key certificate, valid from..to, with extra extensions.
func (ca *androidCA) attestationKeyCert(t *testing.T, from, to time.Time, ext []pkix.Extension) *x509.Certificate {
	t.Helper()
	return signCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "f165849ef08b4658dd0a8ab95be53006",
		Organization: []string{"TEE"}}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: from, NotAfter: to, ExtraExtensions: ext}, ca.inter, &ca.attKey.PublicKey, ca.interKey)
}

// androidSpec is what one chain holds; chain fills it with a valid attestation of testAndroidPackage on a locked,
// verified phone, and each test spoils one part.
type androidSpec struct {
	challenge      []byte
	version        int
	attLevel       int
	kmLevel        int
	pkgs           []string
	digests        [][]byte
	locked         bool
	bootState      int
	noRootOfTrust  bool
	rootInSoftware bool   // the root of trust in the software-enforced list instead
	appIn          string // where the app ID is: "sw" (the default), "hw", "both" or "none"
	rot            []byte // the root of trust's value; nil: built from locked and bootState
	sw             func([][]byte) [][]byte
	hw             func([][]byte) [][]byte
	ext            func([]byte) []byte // last change to the extension; nil from it drops the extension
	attExt         bool                // the extension in the attestation key's certificate too
	att            *x509.Certificate   // the attestation key's certificate; nil: the CA's
	leafKey        *ecdsa.PrivateKey   // the attested key; nil: a new one
	ca             *androidCA          // nil: the CA chain was called on
	chain          func(leaf *x509.Certificate, certs [][]byte) [][]byte
}

// tagged is [tag] EXPLICIT inner.
func tagged(t *testing.T, tag int, inner []byte) []byte {
	t.Helper()
	b, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner})
	require.NoError(t, err)
	return b
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	require.NoError(t, err)
	return b
}

// sequence is a SEQUENCE of the encoded items.
func sequence(t *testing.T, items [][]byte) []byte {
	t.Helper()
	return mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: bytes.Join(items, nil)})
}

// keyDescriptionDER is the extension of s.
func (s *androidSpec) keyDescriptionDER(t *testing.T) []byte {
	t.Helper()
	rot := s.rot
	if rot == nil {
		rot = mustMarshal(t, rootOfTrustASN1{VerifiedBootKey: bytes.Repeat([]byte{1}, 32), DeviceLocked: s.locked,
			VerifiedBootState: asn1.Enumerated(s.bootState), VerifiedBootHash: bytes.Repeat([]byte{2}, 32)})
	}
	infos := make([]attestationPackageInfoASN1, len(s.pkgs))
	for i, p := range s.pkgs {
		infos[i] = attestationPackageInfoASN1{PackageName: []byte(p), Version: big.NewInt(int64(10 + i))}
	}
	appID := mustMarshal(t, mustMarshal(t, attestationApplicationIDASN1{PackageInfos: infos,
		SignatureDigests: s.digests}))

	sw := [][]byte{tagged(t, 701, mustMarshal(t, 1765530000000))}
	hw := [][]byte{tagged(t, 1, mustMarshal(t, struct {
		P []int `asn1:"set"`
	}{[]int{2, 3}}.P)), tagged(t, 2, mustMarshal(t, 3)), tagged(t, 10, mustMarshal(t, 1)), tagged(t, 702, mustMarshal(t, 0))}
	if !s.noRootOfTrust {
		if s.rootInSoftware {
			sw = append(sw, tagged(t, tagRootOfTrust, rot))
		} else {
			hw = append(hw, tagged(t, tagRootOfTrust, rot))
		}
	}
	hw = append(hw, tagged(t, 705, mustMarshal(t, 160000)))
	switch s.appIn {
	case "", "sw":
		sw = append(sw, tagged(t, tagAttestationApplicationID, appID))
	case "hw":
		hw = append(hw, tagged(t, tagAttestationApplicationID, appID))
	case "both":
		sw = append(sw, tagged(t, tagAttestationApplicationID, appID))
		hw = append(hw, tagged(t, tagAttestationApplicationID, appID))
	}
	if s.sw != nil {
		sw = s.sw(sw)
	}
	if s.hw != nil {
		hw = s.hw(hw)
	}
	return mustMarshal(t, keyDescriptionASN1{AttestationVersion: int64(s.version),
		AttestationSecurityLevel: asn1.Enumerated(s.attLevel), KeyMintVersion: int64(s.version),
		KeyMintSecurityLevel: asn1.Enumerated(s.kmLevel), AttestationChallenge: s.challenge,
		SoftwareEnforced: asn1.RawValue{FullBytes: sequence(t, sw)}, HardwareEnforced: asn1.RawValue{FullBytes: sequence(t, hw)}})
}

// chain makes a certificate chain over challenge and answers the body's certificate_chain.
func (ca *androidCA) chain(t *testing.T, challenge []byte, change ...func(*androidSpec)) []string {
	t.Helper()
	s := &androidSpec{challenge: challenge, version: 400, attLevel: securityLevelTEE, kmLevel: securityLevelTEE,
		pkgs: []string{testAndroidPackage}, digests: [][]byte{testAndroidDigest[:]}, locked: true,
		bootState: verifiedBootVerified, ca: ca}
	for _, c := range change {
		c(s)
	}
	ext := s.keyDescriptionDER(t)
	if s.ext != nil {
		ext = s.ext(ext)
	}
	att := s.att
	if att == nil {
		att = s.ca.att
		if s.attExt {
			att = s.ca.attestationKeyCert(t, att.NotBefore, att.NotAfter,
				[]pkix.Extension{{Id: oidKeyAttestation, Value: ext}})
		}
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Android Keystore Key"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(2048, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature}
	if ext != nil {
		leafTmpl.ExtraExtensions = []pkix.Extension{{Id: oidKeyAttestation, Value: ext}}
	}
	if s.leafKey == nil {
		s.leafKey = newKey(t, elliptic.P256())
	}
	leaf := signCert(t, leafTmpl, att, &s.leafKey.PublicKey, s.ca.attKey)
	certs := [][]byte{leaf.Raw, att.Raw, s.ca.inter.Raw, s.ca.root.Raw}
	if s.chain != nil {
		certs = s.chain(leaf, certs)
	}
	out := make([]string, len(certs))
	for i, c := range certs {
		out[i] = base64.RawURLEncoding.EncodeToString(c)
	}
	return out
}

// testAndroidAttester is an attester of o whose roots are the CA's.
func testAndroidAttester(t *testing.T, ca *androidCA, o AndroidAttest) *androidAttester {
	t.Helper()
	v, err := newAndroidAttester(&o)
	require.NoError(t, err)
	v.roots = ca.roots
	return v
}

// The embedded roots are Google's two current ones: the fingerprints recorded in the comment.
func TestAndroidAttestRoots(t *testing.T) {
	roots, err := parseGoogleAttestationRoots()
	require.NoError(t, err)
	require.Len(t, roots, 2)
	want := []struct {
		fingerprint string
		subject     string
		notAfter    time.Time
	}{
		{"cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc", "SERIALNUMBER=f92009e853b6b045",
			time.Date(2042, 3, 15, 18, 7, 48, 0, time.UTC)},
		{"6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0",
			"CN=Key Attestation CA1,OU=Android,O=Google LLC,C=US", time.Date(2035, 7, 15, 22, 32, 18, 0, time.UTC)},
	}
	for i, w := range want {
		sum := sha256.Sum256(roots[i].Raw)
		assert.Equal(t, w.fingerprint, hex.EncodeToString(sum[:]))
		assert.Equal(t, w.subject, roots[i].Subject.String())
		assert.Equal(t, w.notAfter, roots[i].NotAfter)
		assert.True(t, roots[i].IsCA)
		require.NoError(t, roots[i].CheckSignatureFrom(roots[i]), "self-signed")
	}
}

func TestAndroidAttestValid(t *testing.T) {
	ca := newAndroidCA(t, attestNow)
	o := testAndroidOptions()
	o.Apps = append([]AndroidApp{{Package: otherAndroidPackage, CertDigests: []string{
		hex.EncodeToString(otherAndroidDigest[:])}}}, o.Apps...)
	v := testAndroidAttester(t, ca, o)
	cdh := appConnectClientDataHash(testOrigin, "code", "verifier")

	got, failed := v.verify(ca.chain(t, cdh), cdh, attestNow)
	assert.Empty(t, failed)
	assert.Equal(t, androidAttested{pkg: testAndroidPackage, securityLevel: securityLevelTEE, version: 400}, got)

	for _, c := range []struct {
		name   string
		change func(*androidSpec)
		level  int
	}{
		{"StrongBox", func(s *androidSpec) { s.attLevel, s.kmLevel = securityLevelStrongBox, securityLevelStrongBox },
			securityLevelStrongBox},
		{"the attestation in StrongBox, KeyMint in the TEE: the lower counts", func(s *androidSpec) {
			s.attLevel = securityLevelStrongBox
		}, securityLevelTEE},
		{"without the device's copy of the root", func(s *androidSpec) {
			s.chain = func(_ *x509.Certificate, c [][]byte) [][]byte { return c[:3] }
		}, securityLevelTEE},
		{"the app ID in the hardware-enforced list", func(s *androidSpec) { s.appIn = "hw" }, securityLevelTEE},
		{"the app ID in both lists, alike", func(s *androidSpec) { s.appIn = "both" }, securityLevelTEE},
		{"a root of trust of attestation version 2, without the boot hash", func(s *androidSpec) {
			s.version = 2
			s.rot = mustMarshal(t, struct {
				Key    []byte
				Locked bool
				State  asn1.Enumerated
			}{bytes.Repeat([]byte{1}, 32), true, 0})
		}, securityLevelTEE},
		{"tags out of ascending order", func(s *androidSpec) {
			s.hw = func(items [][]byte) [][]byte {
				out := append([][]byte{}, items...)
				for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
					out[i], out[j] = out[j], out[i]
				}
				return out
			}
		}, securityLevelTEE},
		{"a tag the verifier does not know", func(s *androidSpec) {
			s.hw = func(items [][]byte) [][]byte { return append(items, tagged(t, 9999, mustMarshal(t, 1))) }
		}, securityLevelTEE},
		{"two digests of the app's own", func(s *androidSpec) {
			second := sha256.Sum256([]byte("a second signer"))
			s.digests = append(s.digests, second[:])
		}, -1},
	} {
		chain := ca.chain(t, cdh, c.change)
		got, failed := v.verify(chain, cdh, attestNow)
		if c.level < 0 {
			assert.Equal(t, checkApp, failed, "%s: a digest outside the list", c.name)
			second := sha256.Sum256([]byte("a second signer"))
			o2 := testAndroidOptions()
			o2.Apps[0].CertDigests = append(o2.Apps[0].CertDigests, strings.ToUpper(hex.EncodeToString(second[:])))
			_, failed = testAndroidAttester(t, ca, o2).verify(chain, cdh, attestNow)
			assert.Empty(t, failed, "%s: both listed", c.name)
			continue
		}
		assert.Empty(t, failed, c.name)
		assert.Equal(t, testAndroidPackage, got.pkg, c.name)
		assert.Equal(t, c.level, got.securityLevel, c.name)
	}

	// The root a chain ends with is the device's copy, never trusted: another one there changes nothing.
	ours := ca.chain(t, cdh)
	ours[3] = base64.RawURLEncoding.EncodeToString(newAndroidCA(t, attestNow).root.Raw)
	_, failed = v.verify(ours, cdh, attestNow)
	assert.Empty(t, failed)

	// The key's own certificate is not checked for time (the device sets it); the others are.
	_, failed = v.verify(ca.chain(t, cdh), cdh, attestNow.Add(12*24*time.Hour))
	assert.Empty(t, failed)
}

// One case per check, each refused by that check, in the order of docs/NATIVE.md.
func TestAndroidAttestChecks(t *testing.T) {
	ca := newAndroidCA(t, attestNow)
	other := newAndroidCA(t, attestNow)
	o := testAndroidOptions()
	revokedSerial := ca.att.SerialNumber.Text(16)
	o.Revoked = func(serial string) bool { return serial == revokedSerial }
	o.Apps = append(o.Apps, AndroidApp{Package: otherAndroidPackage,
		CertDigests: []string{hex.EncodeToString(otherAndroidDigest[:])}})
	v := testAndroidAttester(t, ca, o)
	cdh := appConnectClientDataHash(testOrigin, "code", "verifier")
	good := ca.chain(t, cdh)
	spoiled := func(change ...func(*androidSpec)) []string { return ca.chain(t, cdh, change...) }
	reorder := func(f func(leaf *x509.Certificate, c [][]byte) [][]byte) []string {
		return spoiled(func(s *androidSpec) { s.chain = f })
	}
	b64 := base64.RawURLEncoding.EncodeToString
	replaceExt := func(ext []byte) func(*androidSpec) {
		return func(s *androidSpec) { s.ext = func([]byte) []byte { return ext } }
	}
	hwWith := func(extra ...[]byte) func(*androidSpec) {
		return func(s *androidSpec) { s.hw = func(items [][]byte) [][]byte { return append(items, extra...) } }
	}
	nonDERRootOfTrust := func() []byte { // deviceLocked as 0x01, which DER does not allow
		rot := mustMarshal(t, rootOfTrustASN1{VerifiedBootKey: bytes.Repeat([]byte{1}, 32), DeviceLocked: true,
			VerifiedBootHash: bytes.Repeat([]byte{2}, 32)})
		i := bytes.Index(rot, []byte{0x01, 0x01, 0xff})
		require.Positive(t, i)
		rot[i+2] = 0x01
		return rot
	}()
	// The intermediate again, same name and key, but not a CA: with basic constraints saying so, and without any.
	interNotCA := func(constraints bool) string {
		return b64(signCert(t, &x509.Certificate{Subject: ca.inter.Subject, BasicConstraintsValid: constraints,
			NotBefore: ca.inter.NotBefore, NotAfter: ca.inter.NotAfter}, ca.root, &ca.interKey.PublicKey, ca.rootKey).Raw)
	}
	expiredAtt := ca.attestationKeyCert(t, attestNow.Add(-14*24*time.Hour), attestNow.Add(-time.Second), nil)
	futureAtt := ca.attestationKeyCert(t, attestNow.Add(time.Hour), attestNow.Add(14*24*time.Hour), nil)

	cases := []struct {
		name  string
		check string
		chain []string
	}{
		// 1. The body.
		{"no certificate", checkBody, nil},
		{"one certificate", checkBody, good[:1]},
		{"seven certificates", checkBody, append(append([]string{}, good...), good[1:4]...)},
		{"an empty entry", checkBody, []string{good[0], "", good[2], good[3]}},
		{"a line break inside an entry", checkBody, []string{good[0][:40] + "\n" + good[0][40:], good[1], good[2],
			good[3]}},
		{"padded base64url", checkBody, []string{good[0] + "=", good[1], good[2], good[3]}},
		{"standard base64", checkBody, []string{base64.StdEncoding.EncodeToString(mustDER(t, good[0])), good[1],
			good[2], good[3]}},
		{"a certificate over 8 KiB", checkBody, []string{strings.Repeat("A", 10924), good[1], good[2], good[3]}},
		// 2. The certificates.
		{"not a certificate", checkObject, []string{good[0], b64([]byte("junk")), good[2], good[3]}},
		{"a certificate with bytes after it", checkObject, []string{b64(append(mustDER(t, good[0]), 0)), good[1],
			good[2], good[3]}},
		// 3. The chain.
		{"another root (a chain of its own)", checkChain, spoiled(func(s *androidSpec) { s.ca = other })},
		{"no root at all: the intermediate signed by another root", checkChain, []string{good[0], good[1],
			b64(other.inter.Raw)}},
		{"the attestation key's certificate expired", checkChain, spoiled(func(s *androidSpec) { s.att = expiredAtt })},
		{"the attestation key's certificate not yet valid", checkChain, spoiled(func(s *androidSpec) { s.att = futureAtt })},
		{"the intermediate missing", checkChain, reorder(func(_ *x509.Certificate, c [][]byte) [][]byte {
			return [][]byte{c[0], c[1], c[3]}
		})},
		{"the order swapped", checkChain, reorder(func(_ *x509.Certificate, c [][]byte) [][]byte {
			return [][]byte{c[0], c[2], c[1], c[3]}
		})},
		{"five certificates below the root", checkChain, reorder(func(_ *x509.Certificate, c [][]byte) [][]byte {
			return [][]byte{c[0], c[1], c[2], c[2], c[2], c[3]}
		})},
		{"an intermediate marked CA:FALSE", checkChain, []string{good[0], good[1], interNotCA(true), good[3]}},
		{"an intermediate without basic constraints", checkChain, []string{good[0], good[1], interNotCA(false), good[3]}},
		{"only the key's certificate and the root", checkChain, reorder(func(_ *x509.Certificate, c [][]byte) [][]byte {
			return [][]byte{c[0], c[3]}
		})},
		{"a broken signature", checkChain, reorder(func(_ *x509.Certificate, c [][]byte) [][]byte {
			leaf, err := x509.ParseCertificate(c[0])
			require.NoError(t, err)
			der := append([]byte{}, c[0]...)
			i := bytes.LastIndex(der, leaf.Signature)
			der[i+len(leaf.Signature)/2] ^= 0xff
			return [][]byte{der, c[1], c[2], c[3]}
		})},
		{"a leaf signed by another key under the same name", checkChain, []string{
			b64(other.chainLeaf(t, cdh, ca.att)), good[1], good[2], good[3]}},
		// 4. Revocation.
		{"the attestation key revoked", checkRevoked, good},
		// 5. The extension.
		{"no extension", checkExtension, spoiled(func(s *androidSpec) { s.ext = func([]byte) []byte { return nil } })},
		{"the extension in the attestation key's certificate too", checkExtension, spoiled(func(s *androidSpec) {
			s.attExt = true
		})},
		{"the chain extended by a key the hardware attested", checkExtension, spoiled(func(s *androidSpec) {
			s.leafKey = newKey(t, elliptic.P256())
			s.chain = func(leaf *x509.Certificate, c [][]byte) [][]byte {
				return append([][]byte{extendedBy(t, leaf, s.leafKey, cdh)}, c...)
			}
		})},
		{"not DER", checkExtension, spoiled(replaceExt([]byte("junk")))},
		{"bytes after the key description", checkExtension, spoiled(func(s *androidSpec) {
			s.ext = func(b []byte) []byte { return append(b, 0) }
		})},
		{"an authorization list that is not a sequence", checkExtension, spoiled(replaceExt(mustMarshal(t,
			keyDescriptionASN1{AttestationVersion: 400, AttestationSecurityLevel: 1, KeyMintVersion: 400,
				KeyMintSecurityLevel: 1, AttestationChallenge: cdh, SoftwareEnforced: asn1.RawValue{FullBytes: mustMarshal(t, 1)},
				HardwareEnforced: asn1.RawValue{FullBytes: sequence(t, nil)}})))},
		{"an untagged authorization", checkExtension, spoiled(hwWith(mustMarshal(t, 5)))},
		{"a tag twice", checkExtension, spoiled(hwWith(tagged(t, 2, mustMarshal(t, 3))))},
		{"a root of trust twice", checkExtension, spoiled(func(s *androidSpec) { s.appIn = "none" }, hwWith(
			tagged(t, tagRootOfTrust, mustMarshal(t, rootOfTrustASN1{VerifiedBootKey: []byte{1}, DeviceLocked: true}))))},
		{"deviceLocked not in DER", checkExtension, spoiled(func(s *androidSpec) { s.rot = nonDERRootOfTrust })},
		{"a root of trust of five elements", checkExtension, spoiled(func(s *androidSpec) {
			s.rot = mustMarshal(t, struct {
				K, H  []byte
				L     bool
				S     asn1.Enumerated
				Extra int
			}{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), true, 0, 1})
		})},
		{"a root of trust that is not one", checkExtension, spoiled(func(s *androidSpec) { s.rot = mustMarshal(t, 1) })},
		{"two different app IDs", checkExtension, spoiled(func(s *androidSpec) {
			s.appIn = "sw"
			s.hw = func(items [][]byte) [][]byte {
				return append(items, tagged(t, tagAttestationApplicationID, mustMarshal(t, mustMarshal(t,
					attestationApplicationIDASN1{PackageInfos: []attestationPackageInfoASN1{{[]byte(otherAndroidPackage),
						big.NewInt(1)}}, SignatureDigests: [][]byte{otherAndroidDigest[:]}}))))
			}
		})},
		{"an app ID that is not an octet string", checkExtension, spoiled(func(s *androidSpec) {
			s.appIn = "none"
			s.sw = func(items [][]byte) [][]byte {
				return append(items, tagged(t, tagAttestationApplicationID, mustMarshal(t, 1)))
			}
		})},
		{"an app ID with eleven digests", checkExtension, spoiled(func(s *androidSpec) {
			for range 10 {
				s.digests = append(s.digests, testAndroidDigest[:])
			}
		})},
		{"65 authorizations", checkExtension, spoiled(func(s *androidSpec) {
			s.sw = func(items [][]byte) [][]byte {
				for i := range 64 {
					items = append(items, tagged(t, 1000+i, mustMarshal(t, 1)))
				}
				return items
			}
		})},
		// 6. The challenge.
		{"another client data hash", checkChallenge, ca.chain(t, appConnectClientDataHash(testOrigin, "code", "other"))},
		{"another hub", checkChallenge, ca.chain(t, appConnectClientDataHash("https://other.example.org", "code",
			"verifier"))},
		{"no challenge", checkChallenge, ca.chain(t, nil)},
		// 7. The security level.
		{"a software key", checkSecurityLevel, spoiled(func(s *androidSpec) {
			s.attLevel, s.kmLevel = securityLevelSoftware, securityLevelSoftware
		})},
		{"a software KeyMint behind a TEE attestation", checkSecurityLevel, spoiled(func(s *androidSpec) {
			s.kmLevel = securityLevelSoftware
		})},
		{"a level that does not exist", checkSecurityLevel, spoiled(func(s *androidSpec) { s.attLevel = 3 })},
		// 8. The boot.
		{"the bootloader unlocked", checkBoot, spoiled(func(s *androidSpec) { s.locked = false })},
		{"self-signed (a user's own root of trust)", checkBoot, spoiled(func(s *androidSpec) { s.bootState = 1 })},
		{"unverified", checkBoot, spoiled(func(s *androidSpec) { s.locked, s.bootState = false, 2 })},
		{"failed", checkBoot, spoiled(func(s *androidSpec) { s.bootState = 3 })},
		{"no root of trust", checkBoot, spoiled(func(s *androidSpec) { s.noRootOfTrust = true })},
		{"the root of trust only in the software-enforced list", checkBoot, spoiled(func(s *androidSpec) {
			s.rootInSoftware = true
		})},
		// 9. The app.
		{"another package", checkApp, spoiled(func(s *androidSpec) { s.pkgs = []string{"org.example.other"} })},
		{"another signing certificate", checkApp, spoiled(func(s *androidSpec) {
			s.digests = [][]byte{otherAndroidDigest[:]}
		})},
		{"our package, the other allowed app's certificate", checkApp, spoiled(func(s *androidSpec) {
			s.digests = [][]byte{otherAndroidDigest[:]}
		})},
		{"ours and a foreign certificate", checkApp, spoiled(func(s *androidSpec) {
			s.digests = append(s.digests, bytes.Repeat([]byte{9}, 32))
		})},
		{"a short digest", checkApp, spoiled(func(s *androidSpec) { s.digests = [][]byte{testAndroidDigest[:31]} })},
		{"no digest", checkApp, spoiled(func(s *androidSpec) { s.digests = nil })},
		{"two packages (a shared user ID)", checkApp, spoiled(func(s *androidSpec) {
			s.pkgs = []string{testAndroidPackage, otherAndroidPackage}
		})},
		{"no package", checkApp, spoiled(func(s *androidSpec) { s.pkgs = nil })},
		{"no app ID", checkApp, spoiled(func(s *androidSpec) { s.appIn = "none" })},
		{"the package in another case", checkApp, spoiled(func(s *androidSpec) {
			s.pkgs = []string{strings.ToUpper(testAndroidPackage)}
		})},
	}
	withRevocation := map[string]bool{"the attestation key revoked": true}
	for _, c := range cases {
		verifier := v
		if !withRevocation[c.name] {
			verifier = testAndroidAttester(t, ca, func() AndroidAttest { x := o; x.Revoked = nil; return x }())
		}
		got, failed := verifier.verify(c.chain, cdh, attestNow)
		assert.Equal(t, c.check, failed, c.name)
		assert.Empty(t, got, c.name)
	}
}

func mustDER(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

// chainLeaf is a leaf over challenge signed by this CA's attestation key, under the name of att.
func (ca *androidCA) chainLeaf(t *testing.T, challenge []byte, att *x509.Certificate) []byte {
	t.Helper()
	s := &androidSpec{challenge: challenge, version: 400, attLevel: 1, kmLevel: 1, pkgs: []string{testAndroidPackage},
		digests: [][]byte{testAndroidDigest[:]}, locked: true}
	parent := *att
	parent.PublicKey = &ca.attKey.PublicKey
	return signCert(t, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Android Keystore Key"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(2048, 1, 1, 0, 0, 0, 0, time.UTC),
		ExtraExtensions: []pkix.Extension{{Id: oidKeyAttestation, Value: s.keyDescriptionDER(t)}}}, &parent,
		&newKey(t, elliptic.P256()).PublicKey, ca.attKey).Raw
}

// extendedBy is a certificate with a forged extension (a valid one, over the same challenge), signed by the attested
// key itself: what someone holding a key the hardware attested could make.
func extendedBy(t *testing.T, leaf *x509.Certificate, leafKey *ecdsa.PrivateKey, challenge []byte) []byte {
	t.Helper()
	s := &androidSpec{challenge: challenge, version: 400, attLevel: 1, kmLevel: 1, pkgs: []string{testAndroidPackage},
		digests: [][]byte{testAndroidDigest[:]}, locked: true}
	return signCert(t, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Forged"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(2048, 1, 1, 0, 0, 0, 0, time.UTC),
		ExtraExtensions: []pkix.Extension{{Id: oidKeyAttestation, Value: s.keyDescriptionDER(t)}}}, leaf,
		&newKey(t, elliptic.P256()).PublicKey, leafKey).Raw
}

// Real devices: chains from Google's own test data (testdata/android-key-attestation/README.md), verified against the
// built-in roots at a time inside their validity.
func TestAndroidAttestRealChains(t *testing.T) {
	const googleTestPackage = "com.google.android.attestation"
	googleTestDigest := mustB64Std(t, "EDk47kU35Z6O55L2VFBPuDRvxrNG0LvEQV/DOfz8jsE=")
	at := func(s string) time.Time {
		tm, err := time.Parse(time.DateOnly, s)
		require.NoError(t, err)
		return tm.Add(12 * time.Hour)
	}
	cases := []struct {
		file      string
		challenge string
		pkg       string
		digest    []byte
		now       time.Time
		check     string
		level     int
		version   int64
	}{
		{"caiman-sdk36-tee-ec-rkp.pem", "d688d763-6118-4ca6-94b2-e6cd9ed7e4e4", googleTestPackage, googleTestDigest,
			at("2025-09-30"), "", securityLevelTEE, 400},
		{"caiman-sdk36-sb-ec-rkp.pem", "7ccac1ea-4845-482e-858d-f6fa9aa8c295", googleTestPackage, googleTestDigest,
			at("2025-09-30"), "", securityLevelStrongBox, 300},
		{"tegu-sdk36-tee-ec-2026-root.pem", "6417f92c-daef-4cc1-8828-5bb39338ffd5", googleTestPackage,
			googleTestDigest, at("2026-03-01"), "", securityLevelTEE, 400},
		// A factory key under the 2016 copy of the RSA root: the chain holds under the built-in 2022 root (same name
		// and key); the phone's bootloader is unlocked.
		{"blueline-sdk28-tee-ec-factory.pem", "challenge",
			"com.google.wireless.android.security.attestationverifier.collector", googleTestDigest, at("2026-03-01"),
			checkBoot, 0, 0},
		// A retail phone's factory chain whose attestation key certificate is CA:FALSE: accepted while it was valid,
		// refused once expired (2026-05-24).
		{"xperia10iii-sdk33-tee-ec-factory.pem", string(mustB64Std(t, "Pq/k1d0AkN5aQrQytCSBr1zimWNlayWExZpJLeFtAMk=")),
			"com.android.vending", mustB64Std(t, "8P1sW0EPJcslw7UzRsiXL64w+O50Ed+RBICtay1g24M="), at("2026-03-01"), "",
			securityLevelTEE, 3},
		{"xperia10iii-sdk33-tee-ec-factory.pem", string(mustB64Std(t, "Pq/k1d0AkN5aQrQytCSBr1zimWNlayWExZpJLeFtAMk=")),
			"com.android.vending", mustB64Std(t, "8P1sW0EPJcslw7UzRsiXL64w+O50Ed+RBICtay1g24M="), at("2026-06-01"),
			checkChain, 0, 0},
		// An ML-DSA key (Go does not parse its public key, which the verification never uses); unlocked.
		{"tokay-sdk37-tee-mldsa-rkp.pem", "challenge", "android.keystore.cts",
			mustB64Std(t, "bOzFDjSuMb+1Z4mG1tbTc2xXHe0vJFlSd5Ph8FTrDJs="), at("2026-05-01"), checkBoot, 0, 0},
		{"marlin-sdk29-software.pem", "challenge", googleTestPackage, googleTestDigest, at("2025-06-01"), checkChain, 0, 0},
		{"invalid-malformed-rot-device-locked.pem", "challenge", googleTestPackage, googleTestDigest, at("2026-03-01"),
			checkExtension, 0, 0},
		// Today the attestation key certificates of the caiman chains (two weeks of life) are long expired.
		{"caiman-sdk36-tee-ec-rkp.pem", "d688d763-6118-4ca6-94b2-e6cd9ed7e4e4", googleTestPackage, googleTestDigest,
			at("2026-12-12"), checkChain, 0, 0},
		{"caiman-sdk36-tee-ec-rkp.pem", "d688d763-6118-4ca6-94b2-e6cd9ed7e4e4", googleTestPackage, googleTestDigest,
			at("2025-09-23"), checkChain, 0, 0},
		// The same chain for the wrong challenge, package or signing certificate.
		{"caiman-sdk36-tee-ec-rkp.pem", "another challenge", googleTestPackage, googleTestDigest, at("2025-09-30"),
			checkChallenge, 0, 0},
		{"caiman-sdk36-tee-ec-rkp.pem", "d688d763-6118-4ca6-94b2-e6cd9ed7e4e4", "com.google.android.other",
			googleTestDigest, at("2025-09-30"), checkApp, 0, 0},
		{"caiman-sdk36-tee-ec-rkp.pem", "d688d763-6118-4ca6-94b2-e6cd9ed7e4e4", googleTestPackage,
			otherAndroidDigest[:], at("2025-09-30"), checkApp, 0, 0},
	}
	for _, c := range cases {
		name := fmt.Sprintf("%s at %s", c.file, c.now.Format(time.DateOnly))
		v, err := newAndroidAttester(&AndroidAttest{Apps: []AndroidApp{{Package: c.pkg,
			CertDigests: []string{hex.EncodeToString(c.digest)}}}})
		require.NoError(t, err)
		got, failed := v.verify(realChain(t, c.file), []byte(c.challenge), c.now)
		assert.Equal(t, c.check, failed, name)
		if c.check == "" {
			assert.Equal(t, androidAttested{pkg: c.pkg, securityLevel: c.level, version: c.version}, got, name)
		}
	}

	// The status list revokes a real chain by the serial of its attestation key certificate (Droid CA3's here).
	list, err := ParseAndroidStatusList([]byte(`{"entries": {"ED74866372B0791CF1478B39FAD0F755593AD3":
		{"status": "SUSPENDED", "reason": "SOFTWARE_FLAW"}}}`))
	require.NoError(t, err)
	v, err := newAndroidAttester(&AndroidAttest{Apps: []AndroidApp{{Package: googleTestPackage,
		CertDigests: []string{hex.EncodeToString(googleTestDigest)}}}, Revoked: list.Revoked})
	require.NoError(t, err)
	_, failed := v.verify(realChain(t, "caiman-sdk36-tee-ec-rkp.pem"), []byte("d688d763-6118-4ca6-94b2-e6cd9ed7e4e4"),
		at("2025-09-30"))
	assert.Equal(t, checkRevoked, failed)
}

func mustB64Std(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

// realChain reads a PEM chain of testdata/android-key-attestation as the body's certificate_chain.
func realChain(t testing.TB, file string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "android-key-attestation", file)) //nolint:gosec // G304: the repository's files
	require.NoError(t, err)
	var out []string
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		out = append(out, base64.RawURLEncoding.EncodeToString(block.Bytes))
	}
	require.NotEmpty(t, out)
	return out
}

func TestAndroidAttestOptions(t *testing.T) {
	base := func() Options {
		return Options{Site: testSite, Brand: testBrand, Store: newFakeStore(), NativeSessions: true,
			DeviceLinks: true, AppConnect: true}
	}
	digest := hex.EncodeToString(testAndroidDigest[:])
	for _, bad := range []*AndroidAttest{
		{},
		{Apps: []AndroidApp{}},
		{Apps: []AndroidApp{{Package: testAndroidPackage}}},
		{Apps: []AndroidApp{{Package: "familyapp", CertDigests: []string{digest}}}},
		{Apps: []AndroidApp{{Package: "org.example.", CertDigests: []string{digest}}}},
		{Apps: []AndroidApp{{Package: "org.1example.app", CertDigests: []string{digest}}}},
		{Apps: []AndroidApp{{Package: "org.example.family-app", CertDigests: []string{digest}}}},
		{Apps: []AndroidApp{{Package: "org." + strings.Repeat("a", 252), CertDigests: []string{digest}}}},
		{Apps: []AndroidApp{{Package: testAndroidPackage, CertDigests: []string{digest[:62]}}}},
		{Apps: []AndroidApp{{Package: testAndroidPackage, CertDigests: []string{digest + "00"}}}},
		{Apps: []AndroidApp{{Package: testAndroidPackage, CertDigests: []string{strings.Repeat("zz", 32)}}}},
		{Apps: []AndroidApp{{Package: testAndroidPackage, CertDigests: []string{strings.Repeat("ab-", 31) + "ab"}}}},
		{Apps: []AndroidApp{{Package: testAndroidPackage, CertDigests: []string{digest, strings.ToUpper(digest)}}}},
		{Apps: []AndroidApp{{Package: testAndroidPackage, CertDigests: []string{digest}},
			{Package: testAndroidPackage, CertDigests: []string{digest}}}},
	} {
		o := base()
		o.AndroidAttest = bad
		_, err := New(o)
		assert.ErrorContains(t, err, "AndroidAttest", "%+v", bad.Apps)
	}
	o := base()
	o.AppConnect, o.AndroidAttest = false, &AndroidAttest{Apps: testAndroidOptions().Apps}
	_, err := New(o)
	require.ErrorContains(t, err, "needs AppConnect")

	// Hex in either case, with or without colons, as apksigner and the Play Console print it.
	colons := make([]string, 32)
	for i := range colons {
		colons[i] = fmt.Sprintf("%02X", testAndroidDigest[i])
	}
	o = base()
	o.AndroidAttest = &AndroidAttest{Apps: []AndroidApp{
		{Package: testAndroidPackage, CertDigests: []string{strings.Join(colons, ":")}},
		{Package: "com.example.App_2", CertDigests: []string{strings.ToUpper(digest), hex.EncodeToString(otherAndroidDigest[:])}},
	}}
	a, err := New(o)
	require.NoError(t, err)
	assert.True(t, a.android.apps[testAndroidPackage][testAndroidDigest])
}

func TestAndroidStatusList(t *testing.T) {
	// Google's example list.
	l, err := ParseAndroidStatusList([]byte(`{
  "entries": {
    "2c8cdddfd5e03bfc": {"status": "REVOKED", "expires": "2020-11-13", "reason": "KEY_COMPROMISE",
      "comment": "Key stored on unsecure system"},
    "c8966fcb2fbb0d7a": {"status": "SUSPENDED", "reason": "SOFTWARE_FLAW",
      "comment": "Bug in keystore causes this key malfunction b/555555"},
    "00A1": {"status": "REVOKED"}
  }
}`))
	require.NoError(t, err)
	assert.Equal(t, 3, l.Len())
	assert.True(t, l.Revoked("2c8cdddfd5e03bfc"))
	assert.True(t, l.Revoked("c8966fcb2fbb0d7a"), "suspended refuses too")
	assert.True(t, l.Revoked("a1"), "normalized")
	assert.False(t, l.Revoked("1"))
	var none *AndroidStatusList
	assert.False(t, none.Revoked("2c8cdddfd5e03bfc"))
	assert.Zero(t, none.Len())

	empty, err := ParseAndroidStatusList([]byte(`{"entries": {}}`))
	require.NoError(t, err)
	assert.Zero(t, empty.Len())
	for _, bad := range []string{``, `[]`, `{}`, `{"entries": null}`, `{"entries": {"xyz": {"status": "REVOKED"}}}`,
		`{"entries": {"-1": {}}}`, `{"entries": {"": {}}}`} {
		_, err := ParseAndroidStatusList([]byte(bad))
		assert.Error(t, err, bad)
	}

	// Through the option, with a serial of the chain.
	ca := newAndroidCA(t, attestNow)
	l, err = ParseAndroidStatusList([]byte(`{"entries": {"` + ca.inter.SerialNumber.Text(16) + `": {"status": "REVOKED"}}}`))
	require.NoError(t, err)
	o := testAndroidOptions()
	o.Revoked = l.Revoked
	cdh := appConnectClientDataHash(testOrigin, "c", "v")
	_, failed := testAndroidAttester(t, ca, o).verify(ca.chain(t, cdh), cdh, attestNow)
	assert.Equal(t, checkRevoked, failed)
}

// The extension parser and the chain verification take untrusted bytes: no panic, whatever they get. The seeds are
// the real chains and generated ones.
func FuzzAndroidKeyDescription(f *testing.F) {
	for _, file := range []string{"caiman-sdk36-tee-ec-rkp.pem", "tegu-sdk36-tee-ec-2026-root.pem",
		"blueline-sdk28-tee-ec-factory.pem", "invalid-malformed-rot-device-locked.pem", "tokay-sdk37-tee-mldsa-rkp.pem"} {
		leaf, err := x509.ParseCertificate(mustDERTB(f, realChain(f, file)[0]))
		require.NoError(f, err)
		f.Add(attestationExtension(leaf))
	}
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{0x30, 0x03, 0xbf, 0x85, 0x40})
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = parseKeyDescription(b)
	})
}

func FuzzAndroidChain(f *testing.F) {
	chain := realChain(f, "caiman-sdk36-tee-ec-rkp.pem")
	for i, c := range chain {
		f.Add(uint8(i), mustDERTB(f, c))
	}
	f.Add(uint8(0), []byte{})
	v, err := newAndroidAttester(&AndroidAttest{Apps: []AndroidApp{{Package: "com.google.android.attestation",
		CertDigests: []string{strings.Repeat("ab", 32)}}}, Revoked: func(string) bool { return false }})
	require.NoError(f, err)
	now := time.Date(2025, 9, 30, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(_ *testing.T, at uint8, der []byte) {
		c := append([]string{}, chain...)
		c[int(at)%len(c)] = base64.RawURLEncoding.EncodeToString(der)
		_, _ = v.verify(c, []byte("challenge"), now)
	})
}

func mustDERTB(t testing.TB, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

// androidEnv is an env with app connect and the options given, whose attesters trust the test CAs.
func androidEnv(t *testing.T, apple *attestCA, android *androidCA, change func(*Options)) *env {
	t.Helper()
	e := newEnv(t, native, change)
	if e.a.attest != nil && apple != nil {
		e.a.attest.roots = apple.roots
	}
	if e.a.android != nil && android != nil {
		e.a.android.roots = android.roots
	}
	return e
}

// The exchange end to end with Android: a valid chain lets the code through and is audited, every refusal is the same
// 400 attestation_invalid and leaves the grant live, an Apple attestation and an Android one are never taken for each
// other, and discovery says so.
func TestAppConnectAndroidAttested(t *testing.T) {
	apple, android := newAttestCA(t, attestNow), newAndroidCA(t, attestNow)
	e := androidEnv(t, apple, android, func(o *Options) {
		o.AppAttest = &AppAttest{AppIDs: []string{testAppID}}
		o.AndroidAttest = &AndroidAttest{Apps: testAndroidOptions().Apps}
	})
	web, _ := e.superadmin(newDevice())
	app := e.app()
	app.ip = web.ip
	app.ua = "FamilyHub/1.0.0 (Pixel 9; Android 16)"

	raw, err := json.Marshal(e.a.Discovery())
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"app_attest":true,"android_key_attestation":true}`)

	exchange := func(body map[string]any) *httptest.ResponseRecorder {
		return app.do(http.MethodPost, "/api/auth/app-connect/token", body)
	}
	androidBody := func(code, verifier string, chain []string) map[string]any {
		return map[string]any{"code": code, "verifier": verifier, "attestation_format": "android-key",
			"certificate_chain": chain}
	}
	verifier, challenge := e.pkce()
	code := web.approved(challenge).Code
	cdh := appConnectClientDataHash(testOrigin, code, verifier)
	chain := android.chain(t, cdh)
	appleKey, appleAtt := apple.attest(t, cdh, e.clock.Now())

	var refusals []errBody
	refuse := func(rec *httptest.ResponseRecorder, what string) {
		t.Helper()
		refusals = append(refusals, wantError(t, rec, http.StatusBadRequest, CodeAttestationInvalid))
		assert.Nil(t, e.grantOf(code).UsedAt, what)
	}
	refuse(exchange(androidBody(code, verifier, nil)), "no chain")
	refuse(exchange(androidBody(code, verifier, android.chain(t, appConnectClientDataHash(testOrigin, newToken(),
		verifier)))), "a chain for another code")
	refuse(exchange(androidBody(code, verifier, android.chain(t, cdh, func(s *androidSpec) {
		s.pkgs = []string{otherAndroidPackage}
	}))), "another package")
	refuse(exchange(androidBody(code, verifier, android.chain(t, cdh, func(s *androidSpec) {
		s.digests = [][]byte{otherAndroidDigest[:]}
	}))), "another signing certificate")
	refuse(exchange(androidBody(code, verifier, android.chain(t, cdh, func(s *androidSpec) {
		s.attLevel, s.kmLevel = securityLevelSoftware, securityLevelSoftware
	}))), "a software key")
	refuse(exchange(androidBody(code, verifier, android.chain(t, cdh, func(s *androidSpec) { s.locked = false }))),
		"an unlocked bootloader")
	refuse(exchange(androidBody(code, verifier, newAndroidCA(t, attestNow).chain(t, cdh))), "another root")
	// Mixed up: an Apple attestation said to be Android's, an Android chain without the format or said to be Apple's,
	// both at once, an unknown format.
	refuse(exchange(map[string]any{"code": code, "verifier": verifier, "attestation_format": "android-key",
		"key_id": appleKey, "attestation": appleAtt}), "an Apple attestation as android-key")
	refuse(exchange(map[string]any{"code": code, "verifier": verifier, "certificate_chain": chain}),
		"an Android chain without the format")
	refuse(exchange(map[string]any{"code": code, "verifier": verifier, "attestation_format": "apple-appattest",
		"certificate_chain": chain}), "an Android chain as apple-appattest")
	refuse(exchange(map[string]any{"code": code, "verifier": verifier, "attestation_format": "android-key",
		"certificate_chain": chain, "key_id": appleKey, "attestation": appleAtt}), "both")
	refuse(exchange(map[string]any{"code": code, "verifier": verifier, "attestation_format": "android",
		"certificate_chain": chain}), "an unknown format")
	refuse(exchange(map[string]any{"code": code, "verifier": verifier, "attestation_format": 1,
		"certificate_chain": chain}), "a format that is not a string")
	refuse(exchange(map[string]any{"code": code, "verifier": verifier, "attestation_format": "android-key",
		"certificate_chain": strings.Join(chain, ",")}), "a chain that is not an array")
	refuse(exchange(map[string]any{"code": code, "verifier": verifier, "attestation_format": "android-key",
		"attestation": appleAtt}), "the chain in the attestation field")
	// A valid chain with a changed verifier: the chain binds the verifier.
	other, _ := e.pkce()
	refuse(exchange(androidBody(code, other, chain)), "the verifier changed after the attestation")
	for _, r := range refusals[1:] {
		assert.Equal(t, refusals[0], r)
	}
	for _, check := range []string{checkBody, checkChallenge, checkApp, checkSecurityLevel, checkBoot, checkChain} {
		assert.True(t, e.logged("auth: an app connect attestation was refused", "check", check, "format", "android-key"),
			check)
	}
	assert.True(t, e.logged("auth: an app connect attestation was refused", "check", checkFormat))

	// Valid: the device link comes out, and the audit names the package and the format.
	rec := exchange(androidBody(code, verifier, chain))
	wantStatus(t, rec, http.StatusOK)
	link := decodeAs[appLinkBody](t, rec)
	e.secret(link.Token)
	entry := e.lastAudit()
	assert.Equal(t, "auth.app-connect.exchange", entry.Action)
	assert.Equal(t, testAndroidPackage, entry.Detail["attested_app"])
	assert.Equal(t, "android-key", entry.Detail["attestation_format"])
	assert.Len(t, entry.Detail, 6)
	assert.True(t, e.logged("auth: an app connect attestation was accepted", "format", "android-key",
		"security_level", "tee", "attestation_version", "400", "revocation_checked", "false"))

	// A replay finds the code used; at another hub the chain does not verify.
	wantError(t, exchange(androidBody(code, verifier, chain)), http.StatusNotFound, "not_found")
	e2 := androidEnv(t, nil, android, func(o *Options) {
		o.Site.PublicURL, o.Site.RPID = "https://other.example.org", "other.example.org"
		o.AndroidAttest = &AndroidAttest{Apps: testAndroidOptions().Apps}
	})
	wantError(t, e2.app().do(http.MethodPost, "/api/auth/app-connect/token", androidBody(code, verifier, chain)),
		http.StatusBadRequest, CodeAttestationInvalid)

	// The iPhone app, unchanged, still connects to the same hub.
	verifier, challenge = e.pkce()
	code = web.approved(challenge).Code
	k, a := apple.attest(t, appConnectClientDataHash(testOrigin, code, verifier), e.clock.Now())
	rec = app.do(http.MethodPost, "/api/auth/app-connect/token", map[string]string{"code": code, "verifier": verifier,
		"key_id": k, "attestation": a})
	wantStatus(t, rec, http.StatusOK)
	e.secret(decodeAs[appLinkBody](t, rec).Token)
	assert.Equal(t, testAppID, e.lastAudit().Detail["attested_app"])
	assert.Len(t, e.lastAudit().Detail, 5)

	for _, r := range e.logs.Records() {
		assert.NotContains(t, fmt.Sprint(r.Attrs), chain[0][:40])
	}
	assertNoSecrets(t, e)
}

// Apple only, Android only, both: each accepts its own and refuses the other's, with the one answer.
func TestAppConnectAttestationOptions(t *testing.T) {
	apple, android := newAttestCA(t, attestNow), newAndroidCA(t, attestNow)
	for _, c := range []struct {
		name                 string
		apple, android       bool
		wantApple, wantDroid bool
	}{
		{"Apple only", true, false, true, false},
		{"Android only", false, true, false, true},
		{"both", true, true, true, true},
	} {
		e := androidEnv(t, apple, android, func(o *Options) {
			if c.apple {
				o.AppAttest = &AppAttest{AppIDs: []string{testAppID}}
			}
			if c.android {
				o.AndroidAttest = &AndroidAttest{Apps: testAndroidOptions().Apps}
			}
		})
		d := e.a.Discovery()
		assert.Equal(t, c.apple, d.AppAttest, c.name)
		assert.Equal(t, c.android, d.AndroidKeyAttestation, c.name)
		web, _ := e.superadmin(newDevice())
		app := e.app()
		app.ip = web.ip

		verifier, challenge := e.pkce()
		code := web.approved(challenge).Code
		cdh := appConnectClientDataHash(testOrigin, code, verifier)
		k, a := apple.attest(t, cdh, e.clock.Now())
		rec := app.do(http.MethodPost, "/api/auth/app-connect/token", map[string]string{"code": code,
			"verifier": verifier, "key_id": k, "attestation": a})
		if c.wantApple {
			wantStatus(t, rec, http.StatusOK)
			e.secret(decodeAs[appLinkBody](t, rec).Token)
		} else {
			wantError(t, rec, http.StatusBadRequest, CodeAttestationInvalid)
		}

		verifier, challenge = e.pkce()
		code = web.approved(challenge).Code
		rec = app.do(http.MethodPost, "/api/auth/app-connect/token", map[string]any{"code": code,
			"verifier": verifier, "attestation_format": "android-key",
			"certificate_chain": android.chain(t, appConnectClientDataHash(testOrigin, code, verifier))})
		if c.wantDroid {
			wantStatus(t, rec, http.StatusOK)
			e.secret(decodeAs[appLinkBody](t, rec).Token)
		} else {
			wantError(t, rec, http.StatusBadRequest, CodeAttestationInvalid)
			assert.Nil(t, e.grantOf(code).UsedAt, c.name)
		}
		if c.android && !c.apple {
			assert.True(t, e.logged("auth: an app connect attestation was refused", "check", checkFormat), c.name)
		}
		assertNoSecrets(t, e)
	}
}

// Without AndroidAttest the hub is v0.9.0's: discovery and the exchange's answers are byte for byte the same, and
// the Android fields are never read, even when malformed, so the iPhone app in people's hands works unchanged.
func TestAppConnectAppleUnchangedWithoutAndroid(t *testing.T) {
	apple := newAttestCA(t, attestNow)
	e := androidEnv(t, apple, nil, func(o *Options) { o.AppAttest = &AppAttest{AppIDs: []string{testAppID}} })
	raw, err := json.Marshal(e.a.Discovery())
	require.NoError(t, err)
	assert.Equal(t, `{"native_level":1,"public_url":"https://hub.example.com","rp_id":"hub.example.com",`+
		`"csrf_header":"X-Acme-Hub","session_scheme":"Session","native_sessions":true,"device_links":true,`+
		`"recovery":true,"app_connect":true,"app_attest":true}`, string(raw))

	web, _ := e.superadmin(newDevice())
	app := e.app()
	app.ip = web.ip
	verifier, challenge := e.pkce()
	code := web.approved(challenge).Code

	// The refusal, byte for byte as v0.9.0 answers it.
	rec := app.exchangeApp(code, verifier)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, `{"error":"attestation_invalid","message":"the app could not prove it is a genuine copy of an `+
		`app this server accepts"}`, rec.Body.String())
	// An Android body is refused there as any body without an App Attest attestation, by its first check.
	rec = app.do(http.MethodPost, "/api/auth/app-connect/token", map[string]any{"code": code, "verifier": verifier,
		"attestation_format": "android-key", "certificate_chain": []string{"x"}})
	wantError(t, rec, http.StatusBadRequest, CodeAttestationInvalid)
	assert.True(t, e.logged("auth: an app connect attestation was refused", "check", checkBody))
	assert.False(t, e.logged("auth: an app connect attestation was refused", "check", checkFormat))

	// The iPhone app's body passes, with malformed Android fields beside it, which are not read.
	k, a := apple.attest(t, appConnectClientDataHash(testOrigin, code, verifier), e.clock.Now())
	rec = app.do(http.MethodPost, "/api/auth/app-connect/token", map[string]any{"code": code, "verifier": verifier,
		"key_id": k, "attestation": a, "attestation_format": 7, "certificate_chain": map[string]int{"x": 1}})
	wantStatus(t, rec, http.StatusOK)
	e.secret(decodeAs[appLinkBody](t, rec).Token)
	entry := e.lastAudit()
	assert.Len(t, entry.Detail, 5)
	_, has := entry.Detail["attestation_format"]
	assert.False(t, has)
	assert.True(t, e.logged("auth: an app connect attestation was accepted", "category_present", "false",
		"bundle_version_present", "false", "environment", "production"))
}
