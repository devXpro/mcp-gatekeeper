package auth

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// App names an authenticator or a native client the application knows (Options.Apps), e.g.
//
//	auth.App{Name: "Example Hub", AAGUID: "ea9ba5e2-db21-4c93-aa9f-5bff64a5b17f", Product: "ExampleHub"}
//
// A new passkey whose authenticator reports AAGUID is named Name, and GET /api/me/passkeys marks such passkeys with
// "app": Name. A native session whose User-Agent starts with Product ("<Product>/<version> (<model>; <system>)") is
// labelled "<Name> on <model>". An entry needs AAGUID or Product, or both; another authenticator (a password manager)
// may be listed with Name and AAGUID only.
type App struct {
	Name    string // required; the name rule (NormalizeName)
	AAGUID  string // optional; a lowercase canonical UUID, not all zeros, unique
	Product string // optional; the <Product> of a native User-Agent, unique
}

var (
	aaguidPattern  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	productPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`)
)

// zeroAAGUID is what authenticators that do not identify themselves report.
const zeroAAGUID = "00000000-0000-0000-0000-000000000000"

// checkApps checks Options.Apps and returns them with their names normalized.
func checkApps(apps []App) ([]App, error) {
	out := make([]App, 0, len(apps))
	aaguids, products := map[string]bool{}, map[string]bool{}
	for _, app := range apps {
		name, err := NormalizeName(app.Name)
		if err != nil {
			return nil, fmt.Errorf("auth: app %q: the name: %w", app.Name, err)
		}
		app.Name = name
		switch {
		case app.AAGUID == "" && app.Product == "":
			return nil, fmt.Errorf("auth: app %q needs an AAGUID or a product", name)
		case app.AAGUID != "" && (!aaguidPattern.MatchString(app.AAGUID) || app.AAGUID == zeroAAGUID):
			return nil, fmt.Errorf("auth: app %q: the AAGUID %q is not a lowercase UUID other than all zeros", name,
				app.AAGUID)
		case app.Product != "" && !productPattern.MatchString(app.Product):
			return nil, fmt.Errorf("auth: app %q: the product %q is not 1 to 40 of [A-Za-z0-9._-] starting with a "+
				"letter or digit", name, app.Product)
		case app.AAGUID != "" && aaguids[app.AAGUID]:
			return nil, fmt.Errorf("auth: the AAGUID %q is listed twice", app.AAGUID)
		case app.Product != "" && products[app.Product]:
			return nil, fmt.Errorf("auth: the product %q is listed twice", app.Product)
		}
		aaguids[app.AAGUID], products[app.Product] = app.AAGUID != "", app.Product != ""
		out = append(out, app)
	}
	return out, nil
}

// checkExtraOrigins checks Options.ExtraOrigins: each https://host[:port], lowercase, nothing after the authority,
// its host the RP ID or a subdomain of it, and none repeated or equal to the public URL.
func checkExtraOrigins(site core.Site, origins []string) error {
	seen := map[string]bool{site.PublicURL: true}
	for _, o := range origins {
		u, err := url.Parse(o)
		host := ""
		if err == nil {
			host = u.Hostname()
		}
		switch {
		case err != nil || u.Scheme != "https" || host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" ||
			u.ForceQuery || u.Fragment != "" || strings.Contains(o, "#") || o != strings.ToLower(o) ||
			o != "https://"+u.Host || (u.Port() == "" && strings.HasSuffix(u.Host, ":")):
			return fmt.Errorf("auth: the extra origin %q must be https://host[:port] in lowercase and nothing more", o)
		case host != site.RPID && !strings.HasSuffix(host, "."+site.RPID):
			return fmt.Errorf("auth: the extra origin %q is not of the RP ID %q or a subdomain of it", o, site.RPID)
		case seen[o]:
			return fmt.Errorf("auth: the extra origin %q is listed twice or is the public URL", o)
		}
		seen[o] = true
	}
	return nil
}

// aaguidString is the canonical lowercase form of a 16-byte AAGUID; "" for anything else.
func aaguidString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// appByAAGUID is the Name of the Apps entry with this AAGUID, or "".
func (a *Auth) appByAAGUID(aaguid []byte) string {
	s := aaguidString(aaguid)
	if s == "" || s == zeroAAGUID {
		return ""
	}
	for _, app := range a.apps {
		if app.AAGUID == s {
			return app.Name
		}
	}
	return ""
}

// appByProduct is the Name of the Apps entry with this product, or "".
func (a *Auth) appByProduct(product string) string {
	for _, app := range a.apps {
		if app.Product != "" && app.Product == product {
			return app.Name
		}
	}
	return ""
}

// newPasskeyName names a new passkey the client gave no name: the app its authenticator is (Options.Apps, by
// AAGUID), otherwise the platform of the User-Agent.
func (a *Auth) newPasskeyName(aaguid []byte, userAgent string) string {
	if name := a.appByAAGUID(aaguid); name != "" {
		return name
	}
	return defaultPasskeyName(userAgent)
}

// NativeLevel is the level of the native contract Discovery reports: 1 for v0.5.0. It grows only when a change
// would break an existing native client.
const NativeLevel = 1

// SessionScheme is the scheme of a native client's Authorization header: "Authorization: Session <token>".
const SessionScheme = "Session"

// Discovery is the gatekeeper's part of an application's discovery document (docs/NATIVE.md, "Discovery"): what a
// native app checks about a server before it signs in. The application serves it under a name of its own, with its
// own fields around it.
type Discovery struct {
	NativeLevel    int    `json:"native_level"`
	PublicURL      string `json:"public_url"` // the origin an app authenticator writes into clientDataJSON
	RPID           string `json:"rp_id"`
	CSRFHeader     string `json:"csrf_header"` // send it with "1" on every write
	SessionScheme  string `json:"session_scheme"`
	NativeSessions bool   `json:"native_sessions"`
	DeviceLinks    bool   `json:"device_links"`
	Recovery       bool   `json:"recovery"`
	// AppConnect is Options.AppConnect; absent while it is off, so the document is v0.5.0's.
	AppConnect bool `json:"app_connect,omitempty"`
	// AppAttest is whether Options.AppAttest is set: the app connect exchange then needs an App Attest attestation
	// over SHA-256("mcp-gatekeeper-app-connect-v1\n" + PublicURL + "\n" + code + "\n" + verifier), PublicURL exactly
	// as this document states it. Absent while unset.
	AppAttest bool `json:"app_attest,omitempty"`
	// AndroidKeyAttestation is whether Options.AndroidAttest is set: the app connect exchange then needs an
	// attestation and accepts an Android Key Attestation chain ("attestation_format": "android-key") whose challenge
	// is that same hash. Absent while unset.
	AndroidKeyAttestation bool `json:"android_key_attestation,omitempty"`
}

// Discovery returns the gatekeeper's part of the discovery document. It holds nothing secret.
func (a *Auth) Discovery() Discovery {
	return Discovery{NativeLevel: NativeLevel, PublicURL: a.site.PublicURL, RPID: a.site.RPID,
		CSRFHeader: a.brand.CSRFHeader, SessionScheme: SessionScheme, NativeSessions: a.native,
		DeviceLinks: a.deviceLinks, Recovery: a.recovery, AppConnect: a.appConnect, AppAttest: a.attest != nil,
		AndroidKeyAttestation: a.android != nil}
}
