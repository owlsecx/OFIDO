package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ====================================================================
//  RP TEST GENERATOR — signed good and malicious ceremonies
// ====================================================================

type genCase struct {
	Name     string `json:"name"`
	File     string `json:"file"`
	Ceremony string `json:"ceremony"` // registration | authentication
	Expect   string `json:"expect"`   // accept | reject | reject-if-uv-required
	Why      string `json:"why"`
	OFIDO    string `json:"ofido_verdict"`
}

type genManifest struct {
	Tool          string    `json:"tool"`
	Version       string    `json:"version"`
	Origin        string    `json:"origin"`
	RPID          string    `json:"rp_id"`
	Challenge     string    `json:"challenge"`
	CredentialID  string    `json:"credential_id"`
	UserHandle    string    `json:"user_handle"`
	PublicKeyCOSE string    `json:"credential_public_key_cose"`
	PublicKeyPEM  string    `json:"credential_public_key_pem"`
	StoredCount   uint32    `json:"stored_sign_count"`
	Cases         []genCase `json:"cases"`
}

// genTests writes a valid registration + login and signed variants that a
// correct relying party must reject. Every variant is signed with the real
// key, so only the targeted check can catch it.
func genTests(dir, origin, rpID string, chal []byte) (genManifest, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return genManifest{}, err
	}
	if rpID == "" {
		u, err := url.Parse(origin)
		if err != nil || u.Hostname() == "" {
			return genManifest{}, errors.New("--gen-tests needs --origin https://host")
		}
		rpID = u.Hostname()
	}
	if chal == nil {
		chal = make([]byte, 32)
		rand.Read(chal)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := make([]byte, 32)
	rand.Read(credID)
	userHandle := make([]byte, 32)
	rand.Read(userHandle)
	cose := coseOf(&key.PublicKey, -7)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	const stored = 10
	e := base64.RawURLEncoding.EncodeToString
	m := genManifest{Tool: APPNAME, Version: VERSION, Origin: origin, RPID: rpID, Challenge: e(chal), CredentialID: e(credID),
		UserHandle: e(userHandle), PublicKeyCOSE: e(cose), StoredCount: stored,
		PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))}
	write := func(name, ceremonyKind, expect, why string, body []byte) error {
		f := filepath.Join(dir, name+".json")
		if err := os.WriteFile(f, body, 0o644); err != nil {
			return err
		}
		m.Cases = append(m.Cases, genCase{Name: name, File: filepath.Base(f), Ceremony: ceremonyKind, Expect: expect, Why: why})
		return nil
	}
	resp := func(id, cd, att, ad, sig, uh []byte) []byte {
		r := map[string]any{"clientDataJSON": e(cd)}
		if att != nil {
			r["attestationObject"] = e(att)
		} else {
			r["authenticatorData"], r["signature"] = e(ad), e(sig)
			if uh != nil {
				r["userHandle"] = e(uh)
			}
		}
		b, _ := json.MarshalIndent(map[string]any{"id": e(id), "rawId": e(id), "type": "public-key", "response": r,
			"clientExtensionResults": map[string]any{}}, "", "  ")
		return b
	}
	aaguid := make([]byte, 16)
	// ---- registration ----
	reg := func(name, expect, why string, typ, org string, ch []byte, rp string, flags byte, keyBytes []byte, mutate func(ad []byte) []byte, attMut func(ad []byte, sig []byte) []byte) error {
		cd := clientDataOf(typ, org, ch)
		ad := authDataOf(rp, flags, 0, aaguid, credID, keyBytes)
		if mutate != nil {
			ad = mutate(ad)
		}
		h := sha256.Sum256(cd)
		sig := sign(key, -7, append(append([]byte(nil), ad...), h[:]...))
		att := attObjOf("packed", ad, cMap(cText("alg"), cInt(-7), cText("sig"), cBytes(sig)))
		if attMut != nil {
			att = attMut(ad, sig)
		}
		return write(name, "registration", expect, why, resp(credID, cd, att, nil, nil, nil))
	}
	const ok = 0x45 // UP UV AT
	steps := []func() error{
		func() error {
			return reg("reg-01-valid", "accept", "well-formed packed self-attestation", "webauthn.create", origin, chal, rpID, ok, cose, nil, nil)
		},
		func() error {
			return reg("reg-02-lookalike-origin", "reject", "origin is a look-alike phishing domain", "webauthn.create", strings.Replace(origin, "://", "://login-", 1)+".evil.example", chal, rpID, ok, cose, nil, nil)
		},
		func() error {
			return reg("reg-03-wrong-type", "reject", "clientData.type is webauthn.get", "webauthn.get", origin, chal, rpID, ok, cose, nil, nil)
		},
		func() error {
			other := append([]byte(nil), chal...)
			other[0] ^= 0xFF
			return reg("reg-04-wrong-challenge", "reject", "challenge was never issued (replay)", "webauthn.create", origin, other, rpID, ok, cose, nil, nil)
		},
		func() error {
			return reg("reg-05-other-rpid", "reject", "rpIdHash is for evil.example", "webauthn.create", origin, chal, "evil.example", ok, cose, nil, nil)
		},
		func() error {
			return reg("reg-06-no-user-presence", "reject", "UP flag cleared", "webauthn.create", origin, chal, rpID, 0x44, cose, nil, nil)
		},
		func() error {
			return reg("reg-07-no-user-verification", "reject-if-uv-required", "UV flag cleared", "webauthn.create", origin, chal, rpID, 0x41, cose, nil, nil)
		},
		func() error {
			return reg("reg-08-bs-without-be", "reject", "Backup State set without Backup Eligible", "webauthn.create", origin, chal, rpID, ok|0x10, cose, nil, nil)
		},
		func() error {
			return reg("reg-09-bad-attestation-sig", "reject", "attestation signature does not verify", "webauthn.create", origin, chal, rpID, ok, cose, nil,
				func(ad, sig []byte) []byte {
					s := append([]byte(nil), sig...)
					s[len(s)-1] ^= 1
					return attObjOf("packed", ad, cMap(cText("alg"), cInt(-7), cText("sig"), cBytes(s)))
				})
		},
		func() error {
			return reg("reg-10-alg-mismatch", "reject", "self-attestation alg (-257) differs from the key alg (-7)", "webauthn.create", origin, chal, rpID, ok, cose, nil,
				func(ad, sig []byte) []byte {
					return attObjOf("packed", ad, cMap(cText("alg"), cInt(-257), cText("sig"), cBytes(sig)))
				})
		},
		func() error {
			return reg("reg-11-unknown-fmt", "reject", "attestation format 'owl-custom' is not defined", "webauthn.create", origin, chal, rpID, ok, cose, nil,
				func(ad, sig []byte) []byte {
					return attObjOf("owl-custom", ad, cMap(cText("sig"), cBytes(sig)))
				})
		},
		func() error {
			return reg("reg-12-trailing-bytes", "reject", "authenticatorData has bytes after the COSE key without ED", "webauthn.create", origin, chal, rpID, ok, cose,
				func(ad []byte) []byte { return append(ad, 0xDE, 0xAD) }, nil)
		},
		func() error {
			bad := append([]byte(nil), cose...)
			bad[len(bad)-1] ^= 0x55 // y coordinate no longer on the curve
			return reg("reg-13-invalid-curve-point", "reject", "credential public key is not a point on P-256", "webauthn.create", origin, chal, rpID, ok, bad, nil, nil)
		},
		func() error {
			cd := []byte("not json at all")
			ad := authDataOf(rpID, ok, 0, aaguid, credID, cose)
			att := attObjOf("none", ad, cMap())
			return write("reg-14-clientdata-not-json", "registration", "reject", "clientDataJSON does not parse", resp(credID, cd, att, nil, nil, nil))
		},
	}
	// ---- authentication ----
	login := func(name, expect, why, typ, org string, ch []byte, rp string, flags byte, count uint32, sigMut func([]byte) []byte, id, uh []byte) error {
		cd := clientDataOf(typ, org, ch)
		ad := authDataOf(rp, flags, count, nil, nil, nil)
		h := sha256.Sum256(cd)
		sig := sign(key, -7, append(append([]byte(nil), ad...), h[:]...))
		if sigMut != nil {
			sig = sigMut(sig)
		}
		return write(name, "authentication", expect, why, resp(id, cd, nil, ad, sig, uh))
	}
	steps = append(steps,
		func() error {
			return login("auth-01-valid", "accept", "signCount 11 > stored 10", "webauthn.get", origin, chal, rpID, 0x05, stored+1, nil, credID, userHandle)
		},
		func() error {
			return login("auth-02-bad-signature", "reject", "signature does not verify", "webauthn.get", origin, chal, rpID, 0x05, stored+1,
				func(s []byte) []byte { s = append([]byte(nil), s...); s[8] ^= 1; return s }, credID, userHandle)
		},
		func() error {
			return login("auth-03-counter-regression", "reject", "signCount 5 ≤ stored 10 (cloned authenticator)", "webauthn.get", origin, chal, rpID, 0x05, 5, nil, credID, userHandle)
		},
		func() error {
			return login("auth-04-lookalike-origin", "reject", "look-alike phishing origin", "webauthn.get", strings.Replace(origin, "://", "://login-", 1)+".evil.example", chal, rpID, 0x05, stored+1, nil, credID, userHandle)
		},
		func() error {
			other := append([]byte(nil), chal...)
			other[len(other)-1] ^= 0xFF
			return login("auth-05-wrong-challenge", "reject", "challenge was not issued for this session", "webauthn.get", origin, other, rpID, 0x05, stored+1, nil, credID, userHandle)
		},
		func() error {
			return login("auth-06-create-type", "reject", "clientData.type is webauthn.create", "webauthn.create", origin, chal, rpID, 0x05, stored+1, nil, credID, userHandle)
		},
		func() error {
			return login("auth-07-no-user-presence", "reject", "UP flag cleared", "webauthn.get", origin, chal, rpID, 0x04, stored+1, nil, credID, userHandle)
		},
		func() error {
			return login("auth-08-other-rpid", "reject", "rpIdHash is for evil.example", "webauthn.get", origin, chal, "evil.example", 0x05, stored+1, nil, credID, userHandle)
		},
		func() error {
			return login("auth-09-truncated-signature", "reject", "DER signature cut short", "webauthn.get", origin, chal, rpID, 0x05, stored+1,
				func(s []byte) []byte { return s[:len(s)-10] }, credID, userHandle)
		},
		func() error {
			other := make([]byte, 32)
			rand.Read(other)
			return login("auth-10-unknown-credential", "reject", "rawId is not a registered credential (look it up before verifying)", "webauthn.get", origin, chal, rpID, 0x05, stored+1, nil, other, userHandle)
		},
		func() error {
			other := make([]byte, 32)
			rand.Read(other)
			return login("auth-11-wrong-user-handle", "reject", "userHandle belongs to another account", "webauthn.get", origin, chal, rpID, 0x05, stored+1, nil, credID, other)
		},
		func() error {
			return login("auth-12-no-user-verification", "reject-if-uv-required", "UV flag cleared", "webauthn.get", origin, chal, rpID, 0x01, stored+1, nil, credID, userHandle)
		},
	)
	for _, st := range steps {
		if err := st(); err != nil {
			return m, err
		}
	}
	// cross-check every case with OFIDO itself
	ck, _ := parseCOSEKey(cose)
	o := checkOpts{origin: origin, rpID: rpID, challenge: chal, prevCount: stored, requireUV: true, credKey: ck}
	for i, c := range m.Cases {
		data, _ := os.ReadFile(filepath.Join(dir, c.File))
		cr, err := parseResponseJSON(data)
		if err != nil {
			m.Cases[i].OFIDO = "reject (" + err.Error() + ")"
			continue
		}
		r := auditCeremony(c.File, cr, o)
		v := "accept"
		if strings.HasPrefix(r.Verdict, "REJECT") {
			v = "reject"
		}
		// identity checks are the RP's job, not visible in the ceremony itself
		if c.Name == "auth-10-unknown-credential" && !bytes.Equal(cr.credID, credID) || c.Name == "auth-11-wrong-user-handle" && !bytes.Equal(cr.userHandle, userHandle) {
			v = "reject (credential / user lookup)"
		}
		m.Cases[i].OFIDO = v
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), append(b, '\n'), 0o644); err != nil {
		return m, err
	}
	readme := fmt.Sprintf(`OFIDO relying-party test vectors
================================
Origin %s · RP ID %s · challenge (base64url) %s
Registered credential: id %s, user handle %s, stored signCount %d
Public key: manifest.json → credential_public_key_cose / _pem

Feed each JSON to your server's verify endpoint with the values above.
Every file is signed with the real credential key, so only the targeted
check can reject it. "reject-if-uv-required" depends on your UV policy.
manifest.json lists the expected outcome and OFIDO's own verdict.
`, origin, rpID, m.Challenge, m.CredentialID, m.UserHandle, stored)
	return m, os.WriteFile(filepath.Join(dir, "README.txt"), []byte(readme), 0o644)
}

func printGen(dir string, m genManifest) {
	kv("Directory", dir)
	kv("Origin / RP ID", m.Origin+" · "+m.RPID)
	kv("Credential ID", m.CredentialID)
	kv("Stored count", strconv.Itoa(int(m.StoredCount)))
	fmt.Println()
	var rows [][]string
	agree := 0
	for _, c := range m.Cases {
		exp := col(c.Expect, GRN)
		if strings.HasPrefix(c.Expect, "reject") {
			exp = col(c.Expect, R)
		}
		match := strings.HasPrefix(c.OFIDO, strings.TrimSuffix(c.Expect, "-if-uv-required"))
		if match {
			agree++
		}
		mark := col("✔", GRN+B)
		if !match {
			mark = col("✘", R+B)
		}
		rows = append(rows, []string{c.File, exp, mark + " " + trunc(c.OFIDO, 30), trunc(c.Why, 46)})
	}
	table([]string{"FILE", "EXPECT", "OFIDO", "WHY"}, rows)
	fmt.Println()
	okMsg(fmt.Sprintf("%d vectors written; OFIDO agrees on %d/%d", len(m.Cases), agree, len(m.Cases)))
	info("point your server's verify endpoint at each file — anything it accepts that is expected 'reject' is a bug")
}
