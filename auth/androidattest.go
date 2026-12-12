package auth

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// Android Key Attestation at the app connect exchange (docs/NATIVE.md, "Android Key Attestation"): with
// Options.AndroidAttest set, the exchange also takes a code from a genuine copy of an allowed Android app. The app
// generates a key in the Android Keystore with the client data hash as its attestation challenge and sends the key's
// certificate chain; the server verifies the chain offline against Google's hardware attestation roots, built in, as
// Google's "Verify hardware-backed key pairs with key attestation" describes. The chain says, signed by the device's
// secure hardware, which app asked for the key (its package and signing certificates), at what security level the key
// lives and whether the device booted a locked, verified system. A hostile app on the same phone gets a chain that
// names its own package and signing certificate.

// AndroidAttest is Options.AndroidAttest: the Android apps whose Key Attestation the app connect exchange accepts.
type AndroidAttest struct {
	// Apps are the allowed apps, at least one.
	Apps []AndroidApp
	// Revoked, when set, is asked about the serial number of every certificate of a chain but the root, as Google's
	// attestation status list keys it: lowercase hexadecimal without leading zeros. true refuses the attestation.
	// ParseAndroidStatusList reads that list into a value whose Revoked method fits here. Nil: no revocation check,
	// and nothing is fetched (docs/NATIVE.md, "Android Key Attestation"). It is called on the request's goroutine and
	// must be safe for concurrent use.
	Revoked func(serial string) bool
}

// AndroidApp is an allowed Android app.
type AndroidApp struct {
	// Package is the application ID (the package name), e.g. "org.example.familyapp".
	Package string
	// CertDigests are the SHA-256 digests of the certificates the app is signed with (apksigner's and the Play
	// Console's "SHA-256 certificate fingerprint"): 64 hexadecimal digits, optionally in pairs separated by colons,
	// either case; at least one. Every digest the attestation reports must be among them.
	CertDigests []string
}

// googleAttestationRootsPEM are the trust anchors of Android Key Attestation, as Google lists them under "Root
// certificates" at https://developer.android.com/privacy-and-security/security-key-attestation (page last updated
// 2026-11-19, fetched 2026-12-12) and serves at https://android.googleapis.com/attestation/root (the same two):
//
//   - SERIALNUMBER=f92009e853b6b045, RSA 4096, valid 2022-03-20 to 2042-03-15, SHA-256 fingerprint
//     CE:DB:1C:B6:DC:89:6A:E5:EC:79:73:48:BC:E9:28:67:53:C2:B3:8E:E7:1C:E0:FB:E3:4A:9A:12:48:80:0D:FC.
//     The certificates Google lists as previously issued roots carry the same name and key, so a chain a device
//     received under one of them verifies under this one.
//   - CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US, P-384, valid 2025-07-17 to 2035-07-15, SHA-256
//     fingerprint 6D:9D:B4:CE:6C:5C:0B:29:31:66:D0:89:86:E0:57:74:A8:77:6C:EB:52:5D:9E:43:29:52:0D:E1:2B:A4:BC:C0.
//     It signs attestation chains from 2026-02-01.
//
// TestAndroidAttestRoots checks the fingerprints.
const googleAttestationRootsPEM = `-----BEGIN CERTIFICATE-----
MIIFHDCCAwSgAwIBAgIJAPHBcqaZ6vUdMA0GCSqGSIb3DQEBCwUAMBsxGTAXBgNV
BAUTEGY5MjAwOWU4NTNiNmIwNDUwHhcNMjIwMzIwMTgwNzQ4WhcNNDIwMzE1MTgw
NzQ4WjAbMRkwFwYDVQQFExBmOTIwMDllODUzYjZiMDQ1MIICIjANBgkqhkiG9w0B
AQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdS
Sxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7
tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggj
nar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGq
C4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQ
oVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+O
JtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/Eg
sTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRi
igHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+M
RPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9E
aDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5Um
AGMCAwEAAaNjMGEwHQYDVR0OBBYEFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMB8GA1Ud
IwQYMBaAFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMA8GA1UdEwEB/wQFMAMBAf8wDgYD
VR0PAQH/BAQDAgIEMA0GCSqGSIb3DQEBCwUAA4ICAQB8cMqTllHc8U+qCrOlg3H7
174lmaCsbo/bJ0C17JEgMLb4kvrqsXZs01U3mB/qABg/1t5Pd5AORHARs1hhqGIC
W/nKMav574f9rZN4PC2ZlufGXb7sIdJpGiO9ctRhiLuYuly10JccUZGEHpHSYM2G
tkgYbZba6lsCPYAAP83cyDV+1aOkTf1RCp/lM0PKvmxYN10RYsK631jrleGdcdkx
oSK//mSQbgcWnmAEZrzHoF1/0gso1HZgIn0YLzVhLSA/iXCX4QT2h3J5z3znluKG
1nv8NQdxei2DIIhASWfu804CA96cQKTTlaae2fweqXjdN1/v2nqOhngNyz1361mF
mr4XmaKH/ItTwOe72NI9ZcwS1lVaCvsIkTDCEXdm9rCNPAY10iTunIHFXRh+7KPz
lHGewCq/8TOohBRn0/NNfh7uRslOSZ/xKbN9tMBtw37Z8d2vvnXq/YWdsm1+JLVw
n6yYD/yacNJBlwpddla8eaVMjsF6nBnIgQOf9zKSe06nSTqvgwUHosgOECZJZ1Eu
zbH4yswbt02tKtKEFhx+v+OTge/06V+jGsqTWLsfrOCNLuA8H++z+pUENmpqnnHo
vaI47gC+TNpkgYGkkBT6B/m/U01BuOBBTzhIlMEZq9qkDWuM2cA5kW5V3FJUcfHn
w1IdYIg2Wxg7yHcQZemFQg==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIICIjCCAaigAwIBAgIRAISp0Cl7DrWK5/8OgN52BgUwCgYIKoZIzj0EAwMwUjEc
MBoGA1UEAwwTS2V5IEF0dGVzdGF0aW9uIENBMTEQMA4GA1UECwwHQW5kcm9pZDET
MBEGA1UECgwKR29vZ2xlIExMQzELMAkGA1UEBhMCVVMwHhcNMjUwNzE3MjIzMjE4
WhcNMzUwNzE1MjIzMjE4WjBSMRwwGgYDVQQDDBNLZXkgQXR0ZXN0YXRpb24gQ0Ex
MRAwDgYDVQQLDAdBbmRyb2lkMRMwEQYDVQQKDApHb29nbGUgTExDMQswCQYDVQQG
EwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABCPaI3FO3z5bBQo8cuiEas4HjqCt
G/mLFfRT0MsIssPBEEU5Cfbt6sH5yOAxqEi5QagpU1yX4HwnGb7OtBYpDTB57uH5
Eczm34A5FNijV3s0/f0UPl7zbJcTx6xwqMIRq6NCMEAwDwYDVR0TAQH/BAUwAwEB
/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFIyuyz7RkOb3NaBqQ5lZuA0QepA
MAoGCCqGSM49BAMDA2gAMGUCMETfjPO/HwqReR2CS7p0ZWoD/LHs6hDi422opifH
EUaYLxwGlT9SLdjkVpz0UUOR5wIxAIoGyxGKRHVTpqpGRFiJtQEOOTp/+s1GcxeY
uR2zh/80lQyu9vAFCj6E4AXc+osmRg==
-----END CERTIFICATE-----
`

// oidKeyAttestation is the OID of the key attestation extension.
var oidKeyAttestation = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

// The attestation formats of the exchange's "attestation_format".
const (
	formatAppleAppAttest = "apple-appattest" // the default, what an app sends without the field
	formatAndroidKey     = "android-key"
)

// Limits of the exchange body's certificate_chain, and of what the extension may hold.
const (
	minAndroidChain     = 2       // the key's certificate and the one that signed it, the root not counted
	maxAndroidChain     = 6       // entries in certificate_chain, the device's copy of the root included
	maxAndroidPath      = 4       // certificates below the root: the key's, the attestation key's, two CAs (remote provisioning)
	maxAndroidCertDER   = 8 << 10 // bytes of one certificate; a post-quantum key or signature takes a few KiB
	maxAuthorizations   = 64      // entries of an authorization list; KeyMint defines about 50
	maxAndroidPackages  = 32      // package infos of an attestation application ID, as Google's verifier caps them
	maxAndroidSignature = 10      // signing certificate digests of one, as Google's verifier caps them
)

// The KeyMint tags this file reads from an authorization list.
const (
	tagRootOfTrust              = 704
	tagAttestationApplicationID = 709
)

// The security levels of a key description, and the verified boot state the exchange requires.
const (
	securityLevelSoftware  = 0
	securityLevelTEE       = 1
	securityLevelStrongBox = 2
	verifiedBootVerified   = 0
)

// securityLevelName names a security level for the log.
func securityLevelName(level int) string {
	switch level {
	case securityLevelTEE:
		return "tee"
	case securityLevelStrongBox:
		return "strongbox"
	}
	return "software"
}

// The checks of androidAttester.verify, in order; the log names the one that failed. checkBody, checkObject,
// checkChain and checkApp are App Attest's names too.
const (
	checkFormat        = "format"
	checkRevoked       = "revoked"
	checkExtension     = "extension"
	checkChallenge     = "challenge"
	checkSecurityLevel = "security_level"
	checkBoot          = "boot"
)

// androidSignatureAlgorithms are the signatures a chain may use: no SHA-1, no MD5.
var androidSignatureAlgorithms = map[x509.SignatureAlgorithm]bool{
	x509.SHA256WithRSA: true, x509.SHA384WithRSA: true, x509.SHA512WithRSA: true,
	x509.SHA256WithRSAPSS: true, x509.SHA384WithRSAPSS: true, x509.SHA512WithRSAPSS: true,
	x509.ECDSAWithSHA256: true, x509.ECDSAWithSHA384: true, x509.ECDSAWithSHA512: true,
	x509.PureEd25519: true,
}

var androidPackagePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

// androidAttested is what an accepted chain says, for the log and the audit.
type androidAttested struct {
	pkg           string
	securityLevel int   // the lower of the attestation's and KeyMint's
	version       int64 // attestationVersion
}

// androidAttester verifies Android Key Attestation chains for the allowed apps.
type androidAttester struct {
	apps    map[string]map[[32]byte]bool // package: its allowed signing certificate digests
	roots   []*x509.Certificate          // Google's roots; tests put their own
	revoked func(serial string) bool
}

func newAndroidAttester(o *AndroidAttest) (*androidAttester, error) {
	if len(o.Apps) == 0 {
		return nil, errors.New("auth: AndroidAttest needs at least one app")
	}
	apps := make(map[string]map[[32]byte]bool, len(o.Apps))
	for _, app := range o.Apps {
		if len(app.Package) > 255 || !androidPackagePattern.MatchString(app.Package) {
			return nil, fmt.Errorf("auth: AndroidAttest package %q is not an application ID (two or more dot-separated "+
				"names of letters, digits and _, each starting with a letter)", app.Package)
		}
		if _, dup := apps[app.Package]; dup {
			return nil, fmt.Errorf("auth: AndroidAttest package %q is listed twice", app.Package)
		}
		if len(app.CertDigests) == 0 {
			return nil, fmt.Errorf("auth: AndroidAttest package %q needs at least one signing certificate digest",
				app.Package)
		}
		digests := make(map[[32]byte]bool, len(app.CertDigests))
		for _, d := range app.CertDigests {
			sum, ok := parseCertDigest(d)
			if !ok {
				return nil, fmt.Errorf("auth: AndroidAttest package %q: the digest %q is not a SHA-256 (64 hexadecimal "+
					"digits, optionally in pairs separated by colons)", app.Package, d)
			}
			if digests[sum] {
				return nil, fmt.Errorf("auth: AndroidAttest package %q: the digest %q is listed twice", app.Package, d)
			}
			digests[sum] = true
		}
		apps[app.Package] = digests
	}
	roots, err := parseGoogleAttestationRoots()
	if err != nil {
		return nil, err
	}
	return &androidAttester{apps: apps, roots: roots, revoked: o.Revoked}, nil
}

// parseCertDigest reads a SHA-256 as 64 hexadecimal digits, or as 32 pairs separated by colons.
func parseCertDigest(s string) ([32]byte, bool) {
	var sum [32]byte
	if len(s) == 32*3-1 {
		for i := 2; i < len(s); i += 3 {
			if s[i] != ':' {
				return sum, false
			}
		}
		s = strings.ReplaceAll(s, ":", "")
	}
	if len(s) != 64 {
		return sum, false
	}
	if _, err := hex.Decode(sum[:], []byte(s)); err != nil {
		return sum, false
	}
	return sum, true
}

func parseGoogleAttestationRoots() ([]*x509.Certificate, error) {
	var roots []*x509.Certificate
	rest := []byte(googleAttestationRootsPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("auth: a Google attestation root is not a PEM certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("auth: a Google attestation root: %w", err)
		}
		roots = append(roots, cert)
	}
	if len(roots) == 0 {
		return nil, errors.New("auth: no Google attestation root")
	}
	return roots, nil
}

// verify checks a certificate chain (certificate_chain: base64url DER, the key's certificate first, as
// KeyStore.getCertificateChain answers it) over clientDataHash at now, in the order of docs/NATIVE.md ("Android Key
// Attestation"). It answers what the chain says, or the name of the check that failed.
func (v *androidAttester) verify(chainText []string, clientDataHash []byte, now time.Time) (got androidAttested, failed string) {
	// 1. The body.
	if len(chainText) < minAndroidChain || len(chainText) > maxAndroidChain {
		return androidAttested{}, checkBody
	}
	ders := make([][]byte, len(chainText))
	for i, s := range chainText {
		if s == "" || len(s) > base64.RawURLEncoding.EncodedLen(maxAndroidCertDER) || !isBase64URL(s) {
			return androidAttested{}, checkBody
		}
		der, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil {
			return androidAttested{}, checkBody
		}
		ders[i] = der
	}

	// 2. The certificates.
	certs := make([]*x509.Certificate, len(ders))
	for i, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return androidAttested{}, checkObject
		}
		certs[i] = c
	}

	// 3. The chain: each certificate signed by the next, the last by one of the roots, every one but the key's own
	// valid at the request's time. The device's copy of the root, when the chain ends with it, is not trusted: the
	// built-in roots are.
	if n := len(certs); bytes.Equal(certs[n-1].RawSubject, certs[n-1].RawIssuer) {
		certs = certs[:n-1]
	}
	if len(certs) < minAndroidChain || len(certs) > maxAndroidPath || !v.chains(certs, now) {
		return androidAttested{}, checkChain
	}

	// 4. Revocation.
	if v.revoked != nil {
		for _, c := range certs {
			if c.SerialNumber == nil || v.revoked(c.SerialNumber.Text(16)) {
				return androidAttested{}, checkRevoked
			}
		}
	}

	// 5. The extension: in the key's certificate and in no other (one further down was made by whoever holds a key the
	// hardware attested, not by the hardware), and well-formed.
	for _, c := range certs[1:] {
		if attestationExtension(c) != nil {
			return androidAttested{}, checkExtension
		}
	}
	ext := attestationExtension(certs[0])
	if ext == nil {
		return androidAttested{}, checkExtension
	}
	kd, ok := parseKeyDescription(ext)
	if !ok {
		return androidAttested{}, checkExtension
	}

	// 6. The challenge.
	if !bytes.Equal(kd.challenge, clientDataHash) {
		return androidAttested{}, checkChallenge
	}

	// 7. The security level: the key and the attestation in the TEE or StrongBox.
	level := min(kd.attestationLevel, kd.keyMintLevel)
	if (level != securityLevelTEE && level != securityLevelStrongBox) ||
		kd.attestationLevel > securityLevelStrongBox || kd.keyMintLevel > securityLevelStrongBox {
		return androidAttested{}, checkSecurityLevel
	}

	// 8. The boot: the hardware says the bootloader is locked and the system verified by the manufacturer's key.
	if !kd.hasRootOfTrust || !kd.deviceLocked || kd.bootState != verifiedBootVerified {
		return androidAttested{}, checkBoot
	}

	// 9. The app: one package, allowed, every signing certificate digest one of its own.
	allowed, ok := v.apps[kd.pkg]
	if !kd.hasApp || !ok || len(kd.digests) == 0 {
		return androidAttested{}, checkApp
	}
	for _, d := range kd.digests {
		if len(d) != sha256.Size || !allowed[[32]byte(d)] {
			return androidAttested{}, checkApp
		}
	}
	return androidAttested{pkg: kd.pkg, securityLevel: level, version: kd.version}, ""
}

// chains reports whether certs, the key's certificate first, form a chain to one of the roots that holds at now.
func (v *androidAttester) chains(certs []*x509.Certificate, now time.Time) bool {
	signed := func(child, parent *x509.Certificate) bool {
		return bytes.Equal(child.RawIssuer, parent.RawSubject) && androidSignatureAlgorithms[child.SignatureAlgorithm] &&
			parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil
	}
	valid := func(c *x509.Certificate) bool { return !now.Before(c.NotBefore) && !now.After(c.NotAfter) }
	for i := 0; i+1 < len(certs); i++ {
		// The key's own certificate is not checked for time: the device writes its validity, by its own clock.
		if !signed(certs[i], certs[i+1]) || !valid(certs[i+1]) {
			return false
		}
	}
	// The CAs above the attestation key's certificate (certs[1]) must say they are CAs. certs[1] itself need not:
	// factory-provisioned attestation key certificates of retail phones are marked CA:FALSE, keyUsage
	// digitalSignature (the Xperia 10 III chain in testdata), and Google's verifier checks no basic constraints.
	// What stops a certificate signed by an attested key is the extension rule of verify: only certs[0] may carry
	// the key attestation extension.
	for _, c := range certs[min(2, len(certs)):] {
		if !c.BasicConstraintsValid || !c.IsCA {
			return false
		}
	}
	top := certs[len(certs)-1]
	for _, root := range v.roots {
		if signed(top, root) && valid(root) {
			return true
		}
	}
	return false
}

// attestationExtension is the value of c's key attestation extension, or nil. A certificate never holds two:
// x509.ParseCertificate refuses duplicate extensions.
func attestationExtension(c *x509.Certificate) []byte {
	for _, e := range c.Extensions {
		if e.Id.Equal(oidKeyAttestation) {
			if e.Value == nil {
				return []byte{}
			}
			return e.Value
		}
	}
	return nil
}

// keyDescription is what verify reads of the key attestation extension.
type keyDescription struct {
	version          int64
	attestationLevel int
	keyMintLevel     int
	challenge        []byte
	hasRootOfTrust   bool
	deviceLocked     bool
	bootState        int
	hasApp           bool
	pkg              string
	digests          [][]byte
}

// keyDescriptionASN1 is KeyDescription of the schema, every version alike (keymasterVersion became keyMintVersion).
type keyDescriptionASN1 struct {
	AttestationVersion       int64
	AttestationSecurityLevel asn1.Enumerated
	KeyMintVersion           int64
	KeyMintSecurityLevel     asn1.Enumerated
	AttestationChallenge     []byte
	UniqueID                 []byte
	SoftwareEnforced         asn1.RawValue
	HardwareEnforced         asn1.RawValue
}

// rootOfTrustASN1 is RootOfTrust; verifiedBootHash came with attestation version 3.
type rootOfTrustASN1 struct {
	VerifiedBootKey   []byte
	DeviceLocked      bool
	VerifiedBootState asn1.Enumerated
	VerifiedBootHash  []byte `asn1:"optional"`
}

// attestationApplicationIDASN1 is AttestationApplicationId: what the platform says asked for the key.
type attestationApplicationIDASN1 struct {
	PackageInfos     []attestationPackageInfoASN1 `asn1:"set"`
	SignatureDigests [][]byte                     `asn1:"set"`
}

type attestationPackageInfoASN1 struct {
	PackageName []byte
	Version     *big.Int
}

// parseKeyDescription reads the key attestation extension. It reads the root of trust from the hardware-enforced
// list only, and the attestation application ID from the software-enforced list, where the platform puts it, or else
// from the hardware-enforced one (equal when both have it). Every value is read in DER and nothing may follow one; an
// authorization list may not repeat a tag, and a root of trust has 3 or 4 elements. Like Google's verifier it accepts
// elements a later schema version may append to the key description, and SET OF members in any order.
func parseKeyDescription(ext []byte) (keyDescription, bool) {
	var raw keyDescriptionASN1
	if rest, err := asn1.Unmarshal(ext, &raw); err != nil || len(rest) > 0 {
		return keyDescription{}, false
	}
	al, kl := int(raw.AttestationSecurityLevel), int(raw.KeyMintSecurityLevel)
	if al < 0 || kl < 0 {
		return keyDescription{}, false
	}
	sw, ok := authorizationList(raw.SoftwareEnforced)
	if !ok {
		return keyDescription{}, false
	}
	hw, ok := authorizationList(raw.HardwareEnforced)
	if !ok {
		return keyDescription{}, false
	}
	kd := keyDescription{version: raw.AttestationVersion, attestationLevel: al, keyMintLevel: kl,
		challenge: raw.AttestationChallenge}

	if b, present := hw[tagRootOfTrust]; present {
		// Three elements up to attestation version 2, four from 3 on; encoding/asn1 would let more through.
		var rot rootOfTrustASN1
		if n, ok := sequenceLen(b); !ok || n < 3 || n > 4 {
			return keyDescription{}, false
		}
		if rest, err := asn1.Unmarshal(b, &rot); err != nil || len(rest) > 0 {
			return keyDescription{}, false
		}
		kd.hasRootOfTrust, kd.deviceLocked, kd.bootState = true, rot.DeviceLocked, int(rot.VerifiedBootState)
	}

	appID, present := sw[tagAttestationApplicationID]
	if h, inHW := hw[tagAttestationApplicationID]; inHW {
		if present && !bytes.Equal(appID, h) {
			return keyDescription{}, false
		}
		appID, present = h, true
	}
	if present {
		var octets []byte
		if rest, err := asn1.Unmarshal(appID, &octets); err != nil || len(rest) > 0 {
			return keyDescription{}, false
		}
		var id attestationApplicationIDASN1
		if rest, err := asn1.Unmarshal(octets, &id); err != nil || len(rest) > 0 ||
			len(id.PackageInfos) > maxAndroidPackages || len(id.SignatureDigests) > maxAndroidSignature {
			return keyDescription{}, false
		}
		// Several packages share a key only when they share a user ID, which an allowed app does not.
		if len(id.PackageInfos) == 1 {
			kd.hasApp, kd.pkg, kd.digests = true, string(id.PackageInfos[0].PackageName), id.SignatureDigests
		}
	}
	return kd, true
}

// isBase64URL reports whether s holds only the base64url alphabet (the decoder would skip line breaks).
func isBase64URL(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// sequenceLen counts the elements of the DER SEQUENCE b, which must be all of b.
func sequenceLen(b []byte) (int, bool) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(b, &seq); err != nil || len(rest) > 0 || seq.Class != asn1.ClassUniversal ||
		seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return 0, false
	}
	n := 0
	for rest := seq.Bytes; len(rest) > 0; n++ {
		var item asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &item); err != nil {
			return 0, false
		}
	}
	return n, true
}

// authorizationList reads an AuthorizationList: a SEQUENCE of [tag] EXPLICIT values, at most maxAuthorizations, no tag
// twice. It answers each tag's inner value (the explicit tag's content). Tags out of ascending order are accepted, as
// Google's verifier accepts them.
func authorizationList(seq asn1.RawValue) (map[int][]byte, bool) {
	if seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, false
	}
	out := map[int][]byte{}
	rest := seq.Bytes
	for len(rest) > 0 {
		if len(out) == maxAuthorizations {
			return nil, false
		}
		var item asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &item); err != nil || item.Class != asn1.ClassContextSpecific ||
			!item.IsCompound {
			return nil, false
		}
		if _, dup := out[item.Tag]; dup {
			return nil, false
		}
		out[item.Tag] = item.Bytes
	}
	return out, true
}

// AndroidStatusList is Google's attestation status list, the revocation list of Android Key Attestation, served at
// https://android.googleapis.com/attestation/status: the certificates, by serial number, that are revoked or
// suspended. Its Revoked method fits AndroidAttest.Revoked. Fetching and refreshing the list is the application's
// choice; the gatekeeper never fetches it.
type AndroidStatusList struct {
	serials map[string]bool
}

// maxStatusEntries caps the entries ParseAndroidStatusList takes.
const maxStatusEntries = 1 << 20

var statusSerialPattern = regexp.MustCompile(`^[0-9a-f]+$`)

// ParseAndroidStatusList reads Google's attestation status list: {"entries": {"<serial>": {"status": "REVOKED" |
// "SUSPENDED", …}, …}}. Every listed serial counts, whatever its status (both refuse); an uppercase serial or one with
// leading zeros is normalized. It refuses a document without "entries" or with a key that is not hexadecimal.
func ParseAndroidStatusList(data []byte) (*AndroidStatusList, error) {
	var doc struct {
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("auth: the Android attestation status list: %w", err)
	}
	if doc.Entries == nil {
		return nil, errors.New(`auth: the Android attestation status list has no "entries"`)
	}
	if len(doc.Entries) > maxStatusEntries {
		return nil, errors.New("auth: the Android attestation status list has too many entries")
	}
	l := &AndroidStatusList{serials: make(map[string]bool, len(doc.Entries))}
	for serial := range doc.Entries {
		s := strings.TrimLeft(strings.ToLower(serial), "0")
		if s == "" && serial != "" {
			s = "0"
		}
		if !statusSerialPattern.MatchString(s) {
			return nil, fmt.Errorf("auth: the Android attestation status list has a serial %q that is not hexadecimal",
				serial)
		}
		l.serials[s] = true
	}
	return l, nil
}

// Revoked reports whether the list names the serial number (lowercase hexadecimal without leading zeros). A nil list
// names none.
func (l *AndroidStatusList) Revoked(serial string) bool {
	return l != nil && l.serials[serial]
}

// Len is how many certificates the list names.
func (l *AndroidStatusList) Len() int {
	if l == nil {
		return 0
	}
	return len(l.serials)
}
