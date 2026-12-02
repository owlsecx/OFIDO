package main

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  CLIENT DATA + RP ID
// ====================================================================

func checkClientData(r *Report, raw []byte, wantType string, o checkOpts) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		r.add(SevCritical, "OFIDO-CD-000", "clientData", "clientDataJSON is not valid JSON", err.Error(), "")
		return nil
	}
	typ, _ := m["type"].(string)
	origin, _ := m["origin"].(string)
	chal, _ := m["challenge"].(string)
	r.fact("clientData.type", typ)
	r.fact("clientData.origin", origin)
	if typ != wantType {
		r.add(SevCritical, "OFIDO-CD-001", "clientData", "clientData.type is not "+wantType, fmt.Sprintf("got %q", typ),
			"A registration must be webauthn.create and a login webauthn.get — reject cross-ceremony replays.")
	}
	switch {
	case o.origin != "" && origin != o.origin:
		r.add(SevCritical, "OFIDO-CD-002", "clientData", "Origin does not match the expected origin",
			fmt.Sprintf("got %q, expected %q", origin, o.origin), "Compare the origin exactly against an allow-list; this is the phishing defence.")
	case o.origin == "":
		r.add(SevInfo, "OFIDO-CD-002", "clientData", "Origin not checked (pass --origin)", origin, "")
	}
	if u, err := url.Parse(origin); err == nil && u.Scheme == "http" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		r.add(SevHigh, "OFIDO-CD-003", "clientData", "Insecure http: origin", origin, "WebAuthn requires a secure context; serve the RP over HTTPS.")
	}
	cb, err := decodeB64(chal)
	switch {
	case chal == "" || err != nil:
		r.add(SevCritical, "OFIDO-CD-004", "clientData", "clientData.challenge missing or not base64url", chal, "")
	default:
		r.fact("challenge", fmt.Sprintf("%d bytes", len(cb)))
		if o.challenge != nil && !bytes.Equal(cb, o.challenge) {
			r.add(SevCritical, "OFIDO-CD-005", "clientData", "Challenge does not match the one the server issued",
				"possible replay or a response for another session", "Bind each challenge to the session and accept it once.")
		} else if o.challenge == nil {
			r.add(SevInfo, "OFIDO-CD-005", "clientData", "Challenge not compared (pass --challenge)", "", "")
		}
		switch {
		case len(cb) < 16:
			r.add(SevHigh, "OFIDO-CHAL-001", "challenge", "Challenge shorter than 16 bytes", fmt.Sprintf("%d bytes", len(cb)), "Use ≥ 16 (ideally 32) bytes from a CSPRNG.")
		case shannonBits(cb) < 3.0 && len(cb) >= 16:
			r.add(SevHigh, "OFIDO-CHAL-002", "challenge", "Challenge has low entropy", fmt.Sprintf("%.2f bits/byte", shannonBits(cb)), "Generate challenges with crypto/rand, never counters or timestamps.")
		}
	}
	if co, ok := m["crossOrigin"].(bool); ok && co {
		r.add(SevMedium, "OFIDO-CD-006", "clientData", "crossOrigin=true (ceremony ran in a cross-origin iframe)", fmt.Sprint(m["topOrigin"]),
			"Only accept cross-origin ceremonies from allow-listed top origins.")
	}
	if tb, ok := m["tokenBinding"].(map[string]any); ok && tb["status"] == "present" {
		r.fact("tokenBinding", "present")
	}
	return m
}

func shannonBits(b []byte) float64 {
	var f [256]float64
	for _, c := range b {
		f[c]++
	}
	e := 0.0
	for _, c := range f {
		if c > 0 {
			p := c / float64(len(b))
			e -= p * math.Log2(p)
		}
	}
	return e
}

// checkRPID compares rpIdHash with the expected RP ID, or with the origin's
// host and each parent domain when no RP ID was given.
func checkRPID(r *Report, ad *AuthData, o checkOpts, origin string) {
	h := func(s string) []byte { x := sha256.Sum256([]byte(s)); return x[:] }
	if o.rpID != "" {
		if !bytes.Equal(ad.RPIDHash, h(o.rpID)) {
			r.add(SevCritical, "OFIDO-RPID-001", "authData", "rpIdHash does not match the RP ID",
				fmt.Sprintf("rpIdHash %s ≠ SHA-256(%q)", hex.EncodeToString(ad.RPIDHash)[:16]+"…", o.rpID),
				"The credential was scoped to another relying party — reject it.")
			return
		}
		r.fact("rpId", o.rpID+" ✔")
		return
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		r.add(SevInfo, "OFIDO-RPID-002", "authData", "rpIdHash not checked (pass --rpid or --origin)", hex.EncodeToString(ad.RPIDHash), "")
		return
	}
	labels := strings.Split(u.Hostname(), ".")
	for i := 0; i < len(labels)-1 || i == 0 && len(labels) == 1; i++ {
		cand := strings.Join(labels[i:], ".")
		if bytes.Equal(ad.RPIDHash, h(cand)) {
			r.fact("rpId", cand+" ✔ (derived from origin)")
			return
		}
	}
	r.add(SevCritical, "OFIDO-RPID-001", "authData", "rpIdHash matches neither the origin host nor any parent domain",
		hex.EncodeToString(ad.RPIDHash)[:16]+"… vs "+u.Hostname(), "The RP ID must be the origin's host or a registrable suffix of it.")
}

// ====================================================================
//  AUTHENTICATOR DATA CHECKS
// ====================================================================

func checkAuthData(r *Report, ad *AuthData, kind string, o checkOpts) {
	f := ad.Flags
	r.fact("flags", f.String())
	r.fact("signCount", strconv.FormatUint(uint64(ad.SignCount), 10))
	if !f.UP {
		r.add(SevHigh, "OFIDO-AD-001", "authData", "User Present (UP) flag not set", f.String(), "Reject unless the ceremony was explicitly a silent (conditional) one.")
	}
	if !f.UV {
		sev := SevMedium
		if o.requireUV {
			sev = SevHigh
		}
		r.add(sev, "OFIDO-AD-002", "authData", "User Verification (UV) flag not set", f.String(), "Request userVerification: 'required' for passwordless or privileged logins.")
	}
	if f.BS && !f.BE {
		r.add(SevHigh, "OFIDO-AD-003", "authData", "Backup State set without Backup Eligible", f.String(), "Invalid flag combination — reject.")
	}
	if f.Raw&0x22 != 0 {
		r.add(SevLow, "OFIDO-AD-004", "authData", "Reserved flag bits set", fmt.Sprintf("0x%02x", f.Raw&0x22), "")
	}
	if f.BE {
		state := "not yet synced"
		if f.BS {
			state = "synced / backed up"
		}
		r.fact("credential", "multi-device passkey ("+state+")")
		if o.deviceBound {
			r.add(SevHigh, "OFIDO-AD-005", "policy", "Synced passkey where policy requires a device-bound credential", f.String(),
				"Require an authenticator whose credentials are not backup-eligible (hardware security key).")
		}
	} else {
		r.fact("credential", "device-bound")
	}
	if kind == "registration" && !f.AT {
		r.add(SevCritical, "OFIDO-AD-006", "authData", "Registration without attested credential data (AT)", f.String(), "")
	}
	if kind == "authentication" && f.AT {
		r.add(SevMedium, "OFIDO-AD-007", "authData", "Attested credential data inside an assertion", f.String(), "Assertions must not carry AT; reject malformed responses.")
	}
	switch {
	case ad.SignCount == 0 && o.prevCount == 0:
		if !f.BE {
			r.fact("signCount note", "0 — authenticator has no counter (clone detection unavailable)")
		}
	case kind == "authentication" && o.prevCount > 0 && ad.SignCount <= o.prevCount: // a stored counter only applies to logins
		r.add(SevCritical, "OFIDO-AD-010", "authData", "signCount did not increase — possible cloned authenticator",
			fmt.Sprintf("stored %d, received %d", o.prevCount, ad.SignCount), "Flag the credential, require re-registration and investigate.")
	}
	if len(ad.Extensions) > 0 {
		v, err := decodeCBOR(ad.Extensions)
		if err != nil || v.Type != cborMap {
			r.add(SevMedium, "OFIDO-EXT-001", "extensions", "Extension output is not a CBOR map", fmt.Sprint(err), "")
		} else {
			for _, p := range v.Pairs {
				name, _ := p.K.asText()
				val := trunc(p.V.pretty(0), 40)
				if name == "credProtect" {
					if n, ok := p.V.asInt(); ok {
						val = map[int64]string{1: "1 userVerificationOptional", 2: "2 userVerificationOptionalWithCredentialIDList", 3: "3 userVerificationRequired"}[n]
					}
				}
				if _, ok := webauthnExtensions[name]; !ok {
					r.add(SevLow, "OFIDO-EXT-010", "extensions", "Unknown extension output: "+name, val, "")
				}
				r.fact("ext."+name, val)
			}
		}
	}
	if ad.Attested != nil {
		a := ad.Attested
		r.fact("aaguid", canonAAGUID(a.AAGUID))
		if info, ok := lookupAAGUID(a.AAGUID); ok {
			r.fact("authenticator", fmt.Sprintf("%s (%s)", info.Name, defaultStr(info.Source, "built-in")))
			if badStatus[info.Status] {
				r.add(SevCritical, "OFIDO-MDS-001", "metadata", "Authenticator model has status "+info.Status+" in the FIDO MDS",
					info.Name, "Do not accept new registrations from this model; review existing ones.")
			} else if info.Status != "" {
				r.fact("mds status", info.Status)
			}
		} else if bytes.Equal(a.AAGUID, make([]byte, 16)) {
			r.fact("authenticator", "AAGUID all zero (anonymised / U2F / attestation none)")
		} else {
			r.add(SevInfo, "OFIDO-AAGUID-001", "metadata", "AAGUID not in the loaded metadata", canonAAGUID(a.AAGUID), "Load the FIDO MDS3 blob with --mds to identify the model.")
		}
		r.fact("credentialId", fmt.Sprintf("%d bytes", len(a.CredID)))
		if len(a.CredID) < 16 {
			r.add(SevMedium, "OFIDO-CRED-001", "credential", "Credential ID shorter than 16 bytes", fmt.Sprintf("%d bytes", len(a.CredID)), "Short IDs may be guessable or collide.")
		}
		k := a.Key
		for _, kv := range k.summarize() {
			r.fact("key."+kv.K, kv.V)
		}
		if k.Err != "" {
			r.add(SevHigh, "OFIDO-COSE-000", "cose", "Credential public key is not usable", k.Err, "Reject registrations whose key cannot be verified.")
		}
		switch coseAlgDB[k.Alg].Status {
		case "legacy-u2f":
			r.add(SevHigh, "OFIDO-COSE-001", "cose", "Legacy SHA-1 algorithm "+algName(k.Alg), "", "Exclude RS1 from pubKeyCredParams.")
		case "not-for-webauthn":
			r.add(SevMedium, "OFIDO-COSE-002", "cose", algName(k.Alg)+" is not a WebAuthn algorithm", "", "")
		case "":
			r.add(SevMedium, "OFIDO-COSE-003", "cose", "Unknown COSE algorithm", strconv.FormatInt(k.Alg, 10), "")
		}
		if k.Kty == 3 && new(big.Int).SetBytes(k.N).BitLen() < 2048 {
			r.add(SevHigh, "OFIDO-COSE-004", "cose", "RSA credential key shorter than 2048 bits", strconv.Itoa(new(big.Int).SetBytes(k.N).BitLen()), "")
		}
		if a.Key.Alg != 0 && coseAlgDB[a.Key.Alg].KeyType != "" && coseAlgDB[a.Key.Alg].KeyType != coseKtyNames[a.Key.Kty] {
			r.add(SevHigh, "OFIDO-COSE-005", "cose", "COSE alg does not fit the key type", algName(a.Key.Alg)+" on "+coseKtyNames[a.Key.Kty], "")
		}
	}
}

// ====================================================================
//  ATTESTATION
// ====================================================================

type AttestationObject struct {
	Fmt      string
	AuthData *AuthData
	AttStmt  cborValue
}

func parseAttestationObject(b []byte) (*AttestationObject, error) {
	v, err := decodeCBOR(b)
	if err != nil {
		return nil, err
	}
	if v.Type != cborMap {
		return nil, errors.New("attestation object must be a CBOR map")
	}
	ao := &AttestationObject{}
	fv, ok := v.mapGetString("fmt")
	if !ok {
		return nil, errors.New("attestation object has no fmt")
	}
	ao.Fmt, _ = fv.asText()
	av, ok := v.mapGetString("authData")
	bs, ok2 := av.asBytes()
	if !ok || !ok2 {
		return nil, errors.New("attestation object has no authData byte string")
	}
	if ao.AuthData, err = parseAuthData(bs); err != nil {
		return nil, err
	}
	if sv, ok := v.mapGetString("attStmt"); ok {
		ao.AttStmt = sv
	}
	return ao, nil
}

func stmtBytes(s cborValue, k string) []byte {
	if v, ok := s.mapGetString(k); ok {
		b, _ := v.asBytes()
		return b
	}
	return nil
}

func stmtInt(s cborValue, k string) (int64, bool) {
	if v, ok := s.mapGetString(k); ok {
		return v.asInt()
	}
	return 0, false
}

func stmtX5C(s cborValue) ([]*x509.Certificate, error) {
	v, ok := s.mapGetString("x5c")
	if !ok {
		return nil, nil
	}
	if v.Type != cborArray || len(v.Items) == 0 {
		return nil, errors.New("x5c is not a non-empty array")
	}
	var out []*x509.Certificate
	for i, it := range v.Items {
		b, ok := it.asBytes()
		if !ok {
			return nil, fmt.Errorf("x5c[%d] is not a byte string", i)
		}
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, fmt.Errorf("x5c[%d]: %v", i, err)
		}
		out = append(out, c)
	}
	return out, nil
}

var (
	oidFIDOAAGUID   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}
	oidAppleNonce   = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
	oidAndroidKey   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}
	oidTCGKpAIKCert = asn1.ObjectIdentifier{2, 23, 133, 8, 3}
)

func certExt(c *x509.Certificate, oid asn1.ObjectIdentifier) []byte {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return e.Value
		}
	}
	return nil
}

// checkChain verifies x5c[i] is signed by x5c[i+1] and, with roots (from
// --roots or the MDS entry), that the chain ends in a trusted root.
func checkChain(r *Report, chain []*x509.Certificate, roots []*x509.Certificate) {
	now := time.Now()
	for i, c := range chain {
		if now.After(c.NotAfter) {
			r.add(SevMedium, "OFIDO-X509-002", "x509", fmt.Sprintf("x5c[%d] has expired", i), c.Subject.CommonName+" · "+c.NotAfter.Format("2006-01-02"),
				"Attestation certificates may outlive the device; check the RP's policy for expired attestation.")
		}
		if i+1 < len(chain) {
			if err := c.CheckSignatureFrom(chain[i+1]); err != nil {
				r.add(SevCritical, "OFIDO-X509-003", "x509", fmt.Sprintf("x5c[%d] is not signed by x5c[%d]", i, i+1), err.Error(), "Broken chain — reject.")
			}
		}
	}
	if len(roots) == 0 {
		r.add(SevLow, "OFIDO-X509-004", "x509", "Attestation chain not anchored (no trust roots)", chain[len(chain)-1].Issuer.CommonName,
			"Pass --roots PEM or --mds BLOB to check the chain against the vendor's attestation roots.")
		return
	}
	pool, inter := x509.NewCertPool(), x509.NewCertPool()
	for _, rt := range roots {
		pool.AddCert(rt)
	}
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	// Validate at an instant every certificate is valid (expiry is reported
	// above): Android Keystore leaves start in 1970, long before their CAs.
	at := chain[0].NotBefore
	for _, c := range chain {
		if c.NotBefore.After(at) {
			at = c.NotBefore
		}
	}
	at = at.Add(time.Second)
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime: at})
	if err != nil {
		r.add(SevCritical, "OFIDO-X509-005", "x509", "Attestation chain does not lead to a trusted root", err.Error(), "The authenticator is not who it claims to be — reject.")
		return
	}
	r.fact("chain", fmt.Sprintf("%d cert(s) → trusted root ✔", len(chain)))
}

// verifyAttestation dispatches on fmt and verifies the statement signature.
func verifyAttestation(r *Report, ao *AttestationObject, cdh []byte, o checkOpts) {
	ad := ao.AuthData
	st := ao.AttStmt
	signed := append(append([]byte(nil), ad.Raw...), cdh...)
	ok := func(how string) {
		r.fact("attestation", how+" ✔")
	}
	bad := func(id, what string, err error) {
		r.add(SevCritical, id, "attestation", what, fmt.Sprint(err), "Reject the registration.")
	}
	var credPub crypto.PublicKey
	credAlg := int64(0)
	if ad.Attested != nil && ad.Attested.Key != nil {
		credPub, credAlg = ad.Attested.Key.Pub, ad.Attested.Key.Alg
	}
	roots := o.roots
	if ad.Attested != nil {
		if info, ok := lookupAAGUID(ad.Attested.AAGUID); ok && len(info.Roots) > 0 {
			roots = append(roots, info.Roots...)
		}
	}
	r.fact("format", ao.Fmt)
	switch ao.Fmt {
	case "none":
		if st.Type == cborMap && len(st.Pairs) > 0 {
			r.add(SevMedium, "OFIDO-ATT-001", "attestation", "fmt none with a non-empty attStmt", "", "")
		}
		r.add(SevInfo, "OFIDO-ATT-000", "attestation", "No attestation (fmt none)", "authenticator model unproven",
			"Fine for consumer sign-in; require direct attestation for hardware-assurance tiers.")
	case "packed":
		alg, hasAlg := stmtInt(st, "alg")
		sig := stmtBytes(st, "sig")
		x5c, err := stmtX5C(st)
		switch {
		case !hasAlg || sig == nil:
			bad("OFIDO-ATT-010", "packed attStmt missing alg or sig", nil)
		case err != nil:
			bad("OFIDO-ATT-011", "packed x5c unreadable", err)
		case x5c == nil: // self attestation
			if alg != credAlg {
				r.add(SevCritical, "OFIDO-ATT-012", "attestation", "Self-attestation alg differs from the credential key alg", algName(alg)+" vs "+algName(credAlg), "")
			}
			if err := verifySig(credPub, alg, signed, sig); err != nil {
				bad("OFIDO-ATT-013", "packed self-attestation signature invalid", err)
			} else {
				ok("packed self-attestation signature valid")
				r.add(SevLow, "OFIDO-ATT-014", "attestation", "Self attestation — proves key possession, not the authenticator model", "", "")
			}
		default:
			leaf := x5c[0]
			if err := verifySig(leaf.PublicKey, alg, signed, sig); err != nil {
				bad("OFIDO-ATT-015", "packed attestation signature invalid", err)
			} else {
				ok("packed full attestation signature valid (" + leaf.Subject.CommonName + ")")
			}
			// §8.2.1 certificate requirements
			var issues []string
			if leaf.Version != 3 {
				issues = append(issues, "not X.509 v3")
			}
			if !slicesContains(leaf.Subject.OrganizationalUnit, "Authenticator Attestation") {
				issues = append(issues, "subject OU ≠ \"Authenticator Attestation\"")
			}
			if leaf.IsCA {
				issues = append(issues, "basicConstraints CA=true")
			}
			if len(issues) > 0 {
				r.add(SevMedium, "OFIDO-ATT-016", "x509", "Attestation certificate does not meet the packed profile", strings.Join(issues, "; "), "")
			}
			if ext := certExt(leaf, oidFIDOAAGUID); ext != nil && ad.Attested != nil {
				var v []byte
				if _, err := asn1.Unmarshal(ext, &v); err != nil || !bytes.Equal(v, ad.Attested.AAGUID) {
					r.add(SevCritical, "OFIDO-ATT-017", "attestation", "AAGUID in the certificate differs from authData", hex.EncodeToString(v), "Reject: the attestation belongs to another model.")
				}
			}
			checkChain(r, x5c, roots)
		}
	case "fido-u2f":
		sig := stmtBytes(st, "sig")
		x5c, err := stmtX5C(st)
		switch {
		case err != nil || len(x5c) != 1 || sig == nil:
			bad("OFIDO-ATT-020", "fido-u2f attStmt must hold sig and exactly one certificate", err)
		case ad.Attested == nil || ad.Attested.Key.Kty != 2 || ad.Attested.Key.Crv != 1:
			bad("OFIDO-ATT-021", "fido-u2f requires a P-256 credential key", nil)
		default:
			k := ad.Attested.Key
			msg := []byte{0}
			msg = append(msg, ad.RPIDHash...)
			msg = append(msg, cdh...)
			msg = append(msg, ad.Attested.CredID...)
			msg = append(append(append(msg, 0x04), k.X...), k.Y...)
			if err := verifySig(x5c[0].PublicKey, -7, msg, sig); err != nil {
				bad("OFIDO-ATT-022", "fido-u2f attestation signature invalid", err)
			} else {
				ok("fido-u2f signature valid (" + x5c[0].Subject.CommonName + ")")
			}
			r.add(SevLow, "OFIDO-ATT-023", "attestation", "Legacy FIDO U2F authenticator", "no user verification, no resident keys", "")
			checkChain(r, x5c, roots)
		}
	case "apple":
		x5c, err := stmtX5C(st)
		if err != nil || len(x5c) == 0 {
			bad("OFIDO-ATT-030", "apple attStmt needs an x5c chain", err)
			break
		}
		want := sha256.Sum256(signed)
		var ne struct {
			Nonce []byte `asn1:"tag:1,explicit"`
		}
		ext := certExt(x5c[0], oidAppleNonce)
		if _, err := asn1.Unmarshal(ext, &ne); ext == nil || err != nil || !bytes.Equal(ne.Nonce, want[:]) {
			bad("OFIDO-ATT-031", "apple nonce extension does not match SHA-256(authData‖clientDataHash)", err)
		} else if !sameKey(x5c[0].PublicKey, credPub) {
			bad("OFIDO-ATT-032", "apple certificate key differs from the credential key", nil)
		} else {
			ok("apple anonymous attestation nonce + key match")
		}
		checkChain(r, x5c, roots)
	case "android-key":
		alg, _ := stmtInt(st, "alg")
		sig := stmtBytes(st, "sig")
		x5c, err := stmtX5C(st)
		if err != nil || len(x5c) == 0 || sig == nil {
			bad("OFIDO-ATT-040", "android-key attStmt needs alg, sig and x5c", err)
			break
		}
		if err := verifySig(x5c[0].PublicKey, alg, signed, sig); err != nil {
			bad("OFIDO-ATT-041", "android-key signature invalid", err)
			break
		}
		if !sameKey(x5c[0].PublicKey, credPub) {
			bad("OFIDO-ATT-042", "android-key certificate key differs from the credential key", nil)
			break
		}
		var kd struct {
			AttVersion  int
			AttSecLevel asn1.Enumerated
			KMVersion   int
			KMSecLevel  asn1.Enumerated
			Challenge   []byte
			UniqueID    []byte
			SoftwareEnf asn1.RawValue
			TeeEnforced asn1.RawValue
		}
		ext := certExt(x5c[0], oidAndroidKey)
		if _, err := asn1.Unmarshal(ext, &kd); ext == nil || err != nil {
			bad("OFIDO-ATT-043", "android-key KeyDescription extension unreadable", err)
			break
		}
		if !bytes.Equal(kd.Challenge, cdh) {
			bad("OFIDO-ATT-044", "android-key attestationChallenge ≠ clientDataHash", nil)
			break
		}
		ok("android-key signature, key and challenge valid")
		level := map[asn1.Enumerated]string{0: "Software", 1: "TrustedEnvironment", 2: "StrongBox"}[kd.AttSecLevel]
		r.fact("android security level", level)
		if kd.AttSecLevel == 0 {
			r.add(SevMedium, "OFIDO-ATT-045", "attestation", "Android key is software-backed", "attestationSecurityLevel=Software", "Require TrustedEnvironment or StrongBox for high assurance.")
		}
		checkChain(r, x5c, roots)
	case "tpm":
		verifyTPM(r, ad, st, signed, credPub, roots)
	case "android-safetynet":
		r.add(SevMedium, "OFIDO-ATT-050", "attestation", "android-safetynet attestation is deprecated", "SafetyNet was shut down in 2025", "Treat as unverified; Android now uses android-key.")
	default:
		r.add(SevHigh, "OFIDO-ATT-090", "attestation", "Unknown attestation format", ao.Fmt, "Only accept the formats your RP verifies.")
	}
}

func slicesContains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
