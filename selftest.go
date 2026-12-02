package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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
	mrand "math/rand"
	"os"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  TEST VECTORS (real keys, real signatures) — demo + self-test
// ====================================================================

func coseOf(pub crypto.PublicKey, alg int64) []byte {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		crv := map[int]int64{256: 1, 384: 2, 521: 3}[k.Curve.Params().BitSize]
		return encodeCBOR(cMap(cInt(1), cInt(2), cInt(3), cInt(alg), cInt(-1), cInt(crv),
			cInt(-2), cBytes(k.X.FillBytes(make([]byte, size))), cInt(-3), cBytes(k.Y.FillBytes(make([]byte, size)))))
	case ed25519.PublicKey:
		return encodeCBOR(cMap(cInt(1), cInt(1), cInt(3), cInt(-8), cInt(-1), cInt(6), cInt(-2), cBytes(k)))
	case *rsa.PublicKey:
		return encodeCBOR(cMap(cInt(1), cInt(3), cInt(3), cInt(alg), cInt(-1), cBytes(k.N.Bytes()), cInt(-2), cBytes(big.NewInt(int64(k.E)).Bytes())))
	}
	return nil
}

func sign(priv crypto.Signer, alg int64, msg []byte) []byte {
	a := coseAlgDB[alg]
	if _, ok := priv.(ed25519.PrivateKey); ok {
		s, _ := priv.Sign(rand.Reader, msg, crypto.Hash(0))
		return s
	}
	h := a.Hash.New()
	h.Write(msg)
	d := h.Sum(nil)
	if strings.HasPrefix(a.Name, "PS") {
		s, _ := priv.Sign(rand.Reader, d, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: a.Hash})
		return s
	}
	s, _ := priv.Sign(rand.Reader, d, a.Hash)
	return s
}

func authDataOf(rpID string, flags byte, count uint32, aaguid, credID, cose []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte(nil), h[:]...)
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, count)
	if cose != nil {
		b = append(b, aaguid...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(credID)))
		b = append(b, credID...)
		b = append(b, cose...)
	}
	return b
}

func clientDataOf(typ, origin string, challenge []byte) []byte {
	return []byte(fmt.Sprintf(`{"type":%q,"challenge":%q,"origin":%q,"crossOrigin":false}`,
		typ, base64.RawURLEncoding.EncodeToString(challenge), origin))
}

func attObjOf(fmtName string, ad []byte, stmt cborValue) []byte {
	return encodeCBOR(cMap(cText("fmt"), cText(fmtName), cText("attStmt"), stmt, cText("authData"), cBytes(ad)))
}

type certSpec struct {
	cn, ou string
	isCA   bool
	exts   []pkix.Extension
	ekus   []asn1.ObjectIdentifier
}

func makeCert(s certSpec, pub crypto.PublicKey, parent *x509.Certificate, parentKey crypto.Signer) *x509.Certificate {
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: s.cn, Organization: []string{"OWL Test"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), BasicConstraintsValid: true,
		IsCA: s.isCA, ExtraExtensions: s.exts, UnknownExtKeyUsage: s.ekus}
	if s.ou != "" {
		t.Subject.OrganizationalUnit = []string{s.ou}
	}
	if s.isCA {
		t.KeyUsage = x509.KeyUsageCertSign
	}
	if parent == nil {
		parent = t
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, pub, parentKey)
	if err != nil {
		panic(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func x5cOf(cs ...*x509.Certificate) cborValue {
	v := cborValue{Type: cborArray}
	for _, c := range cs {
		v.Items = append(v.Items, cBytes(c.Raw))
	}
	return v
}

func responseJSON(credID, clientData, attObj, authData, sig []byte) []byte {
	e := base64.RawURLEncoding.EncodeToString
	resp := map[string]any{"clientDataJSON": e(clientData)}
	if attObj != nil {
		resp["attestationObject"] = e(attObj)
	} else {
		resp["authenticatorData"], resp["signature"] = e(authData), e(sig)
	}
	b, _ := json.Marshal(map[string]any{"id": e(credID), "rawId": e(credID), "type": "public-key", "response": resp})
	return b
}

func runDemo() []*Report {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := make([]byte, 32)
	rand.Read(credID)
	aaguid, _ := hex.DecodeString("fbfc3007154e4ecc8c0b6e020557d7bd")
	chal := make([]byte, 32)
	rand.Read(chal)
	origin := "https://login.owlsec.org"
	// registration: packed self-attestation, synced passkey (BE|BS), UV
	cd := clientDataOf("webauthn.create", origin, chal)
	cdh := sha256.Sum256(cd)
	ad := authDataOf("owlsec.org", 0x01|0x04|0x08|0x10|0x40, 0, aaguid, credID, coseOf(&key.PublicKey, -7))
	att := attObjOf("packed", ad, cMap(cText("alg"), cInt(-7), cText("sig"), cBytes(sign(key, -7, append(append([]byte(nil), ad...), cdh[:]...)))))
	o := checkOpts{origin: origin, challenge: chal}
	reg := auditRegistration("demo registration (packed self-attestation)", att, cd, o)
	o.credKey, _ = parseCOSEKey(coseOf(&key.PublicKey, -7))
	// good login
	chal2 := make([]byte, 32)
	rand.Read(chal2)
	cd2 := clientDataOf("webauthn.get", origin, chal2)
	h2 := sha256.Sum256(cd2)
	ad2 := authDataOf("owlsec.org", 0x01|0x04|0x08|0x10, 0, nil, nil, nil)
	o.challenge = chal2
	good := auditAuthentication("demo login (valid)", ad2, cd2, sign(key, -7, append(append([]byte(nil), ad2...), h2[:]...)), o)
	// phished login: look-alike origin, replayed challenge, counter went back
	cd3 := clientDataOf("webauthn.get", "https://login-owlsec.org.evil.example", chal)
	h3 := sha256.Sum256(cd3)
	ad3 := authDataOf("owlsec.org", 0x01, 5, nil, nil, nil)
	o.prevCount = 9
	bad := auditAuthentication("demo login (phishing proxy + replay + clone)", ad3, cd3, sign(key, -7, append(append([]byte(nil), ad3...), h3[:]...)), o)
	return []*Report{reg, good, bad}
}

func runSelfTest() int {
	var rows [][]string
	fail, total := 0, 0
	check := func(name, expect, got string, ok bool) {
		total++
		res := col("PASS", GRN+B)
		if !ok {
			res = col("FAIL", R+B)
			fail++
		}
		rows = append(rows, []string{trunc(name, 38), trunc(expect, 24), trunc(got, 30), res})
	}
	has := func(r *Report, id string) bool {
		for _, f := range r.Findings {
			if f.ID == id {
				return true
			}
		}
		return false
	}
	worst := func(r *Report) string {
		w := "none"
		for _, f := range r.Findings {
			if sevRank[f.Severity] > sevRank[w] {
				w = f.Severity
			}
		}
		return w
	}
	ids := func(r *Report) string {
		var s []string
		for _, f := range r.Findings {
			if sevRank[f.Severity] >= sevRank[SevMedium] {
				s = append(s, f.ID)
			}
		}
		return strings.Join(s, ",")
	}
	clean := func(r *Report) bool { return sevRank[worst(r)] < sevRank[SevMedium] }

	origin, rp := "https://app.owlsec.org", "owlsec.org"
	chal := bytes.Repeat([]byte{0x5a, 0x13, 0xc7, 0x99}, 8)
	for i := range chal {
		chal[i] ^= byte(i * 37)
	}
	o := checkOpts{origin: origin, rpID: rp, challenge: chal}
	credID := bytes.Repeat([]byte{0xC1}, 32)
	aaguid, _ := hex.DecodeString("2fc0579f811347eab116bb5a8db9202a")
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cdC := clientDataOf("webauthn.create", origin, chal)
	cdh := sha256.Sum256(cdC)
	signedBy := func(ad []byte) []byte { return append(append([]byte(nil), ad...), cdh[:]...) }

	// packed self attestation
	ad := authDataOf(rp, 0x45, 0, aaguid, credID, coseOf(&ecKey.PublicKey, -7))
	att := attObjOf("packed", ad, cMap(cText("alg"), cInt(-7), cText("sig"), cBytes(sign(ecKey, -7, signedBy(ad)))))
	r := auditRegistration("t", att, cdC, o)
	check("packed self-attestation ES256 valid", "no MEDIUM+", ids(r), clean(r))
	bad := append([]byte(nil), ad...)
	bad[36] ^= 1 // signCount byte
	r = auditRegistration("t", attObjOf("packed", bad, cMap(cText("alg"), cInt(-7), cText("sig"), cBytes(sign(ecKey, -7, signedBy(ad))))), cdC, o)
	check("tampered authData → signature invalid", "OFIDO-ATT-013", ids(r), has(r, "OFIDO-ATT-013"))

	// packed full attestation with CA, AAGUID extension, --roots
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := makeCert(certSpec{cn: "OWL Attestation Root", isCA: true}, &caKey.PublicKey, nil, caKey)
	attKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	aext, _ := asn1.Marshal(aaguid)
	leaf := makeCert(certSpec{cn: "OWL Key Batch 7", ou: "Authenticator Attestation", exts: []pkix.Extension{{Id: oidFIDOAAGUID, Value: aext}}},
		&attKey.PublicKey, ca, caKey)
	stmt := cMap(cText("alg"), cInt(-7), cText("sig"), cBytes(sign(attKey, -7, signedBy(ad))), cText("x5c"), x5cOf(leaf))
	o.roots = []*x509.Certificate{ca}
	r = auditRegistration("t", attObjOf("packed", ad, stmt), cdC, o)
	check("packed x5c → trusted root", "no MEDIUM+", ids(r), clean(r) && strings.Contains(fmt.Sprint(r.Stats), "trusted root"))
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	o.roots = []*x509.Certificate{makeCert(certSpec{cn: "Other Root", isCA: true}, &other.PublicKey, nil, other)}
	r = auditRegistration("t", attObjOf("packed", ad, stmt), cdC, o)
	check("packed x5c → untrusted root", "OFIDO-X509-005", ids(r), has(r, "OFIDO-X509-005"))
	o.roots = nil
	ad2 := authDataOf(rp, 0x45, 0, make([]byte, 16), credID, coseOf(&ecKey.PublicKey, -7))
	stmt2 := cMap(cText("alg"), cInt(-7), cText("sig"), cBytes(sign(attKey, -7, signedBy(ad2))), cText("x5c"), x5cOf(leaf))
	r = auditRegistration("t", attObjOf("packed", ad2, stmt2), cdC, o)
	check("cert AAGUID ≠ authData AAGUID", "OFIDO-ATT-017", ids(r), has(r, "OFIDO-ATT-017"))

	// fido-u2f
	zero := make([]byte, 16)
	adU := authDataOf(rp, 0x41, 0, zero, credID, coseOf(&ecKey.PublicKey, -7))
	msg := append([]byte{0}, adU[:32]...)
	msg = append(append(append(msg, cdh[:]...), credID...), 0x04)
	msg = append(append(msg, ecKey.X.FillBytes(make([]byte, 32))...), ecKey.Y.FillBytes(make([]byte, 32))...)
	r = auditRegistration("t", attObjOf("fido-u2f", adU, cMap(cText("sig"), cBytes(sign(attKey, -7, msg)), cText("x5c"), x5cOf(leaf))), cdC, o)
	check("fido-u2f signature valid", "fact ✔", ids(r), strings.Contains(fmt.Sprint(r.Stats), "fido-u2f signature valid"))

	// apple: nonce extension = SHA-256(authData‖cdh), cert key = credential key
	nonce := sha256.Sum256(signedBy(ad))
	nv, _ := asn1.Marshal(struct {
		Nonce []byte `asn1:"tag:1,explicit"`
	}{nonce[:]})
	apple := makeCert(certSpec{cn: "apple-leaf", exts: []pkix.Extension{{Id: oidAppleNonce, Value: nv}}}, &ecKey.PublicKey, ca, caKey)
	r = auditRegistration("t", attObjOf("apple", ad, cMap(cText("x5c"), x5cOf(apple, ca))), cdC, o)
	check("apple nonce + key match", "fact ✔", ids(r), strings.Contains(fmt.Sprint(r.Stats), "apple anonymous attestation"))
	r = auditRegistration("t", attObjOf("apple", ad2, cMap(cText("x5c"), x5cOf(apple, ca))), cdC, o)
	check("apple nonce for other authData", "OFIDO-ATT-031", ids(r), has(r, "OFIDO-ATT-031"))

	// android-key (TEE)
	kd, _ := asn1.Marshal(struct {
		AttVersion  int
		AttSecLevel asn1.Enumerated
		KMVersion   int
		KMSecLevel  asn1.Enumerated
		Challenge   []byte
		UniqueID    []byte
		SoftwareEnf asn1.RawValue
		TeeEnforced asn1.RawValue
	}{3, 1, 4, 1, cdh[:], []byte{}, asn1.RawValue{FullBytes: []byte{0x30, 0}}, asn1.RawValue{FullBytes: []byte{0x30, 0}}})
	andCert := makeCert(certSpec{cn: "android-leaf", exts: []pkix.Extension{{Id: oidAndroidKey, Value: kd}}}, &ecKey.PublicKey, ca, caKey)
	r = auditRegistration("t", attObjOf("android-key", ad, cMap(cText("alg"), cInt(-7), cText("sig"), cBytes(sign(ecKey, -7, signedBy(ad))), cText("x5c"), x5cOf(andCert, ca))), cdC, o)
	check("android-key TEE: sig, key, challenge", "fact ✔", ids(r), strings.Contains(fmt.Sprint(r.Stats), "android-key signature, key and challenge valid") && clean(r))

	// tpm (ECC P-256 credential, AIK P-256)
	pubArea := binary.BigEndian.AppendUint16(nil, 0x0023)
	pubArea = binary.BigEndian.AppendUint16(pubArea, 0x000B)
	pubArea = binary.BigEndian.AppendUint32(pubArea, 0x00060472)
	pubArea = binary.BigEndian.AppendUint16(pubArea, 0)
	pubArea = append(pubArea, 0x00, 0x10, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10)
	pubArea = append(binary.BigEndian.AppendUint16(pubArea, 32), ecKey.X.FillBytes(make([]byte, 32))...)
	pubArea = append(binary.BigEndian.AppendUint16(pubArea, 32), ecKey.Y.FillBytes(make([]byte, 32))...)
	extra := sha256.Sum256(signedBy(ad))
	pubHash := sha256.Sum256(pubArea)
	certInfo := binary.BigEndian.AppendUint32(nil, 0xff544347)
	certInfo = binary.BigEndian.AppendUint16(certInfo, 0x8017)
	certInfo = binary.BigEndian.AppendUint16(certInfo, 0)
	certInfo = append(binary.BigEndian.AppendUint16(certInfo, 32), extra[:]...)
	certInfo = append(certInfo, make([]byte, 17+8)...)
	certInfo = append(binary.BigEndian.AppendUint16(certInfo, 34), append([]byte{0x00, 0x0B}, pubHash[:]...)...)
	certInfo = binary.BigEndian.AppendUint16(certInfo, 0)
	aik := makeCert(certSpec{cn: "", ekus: []asn1.ObjectIdentifier{oidTCGKpAIKCert}}, &attKey.PublicKey, ca, caKey)
	tpmStmt := func(ci []byte) cborValue {
		return cMap(cText("ver"), cText("2.0"), cText("alg"), cInt(-7), cText("x5c"), x5cOf(aik, ca), cText("sig"), cBytes(sign(attKey, -7, ci)),
			cText("certInfo"), cBytes(ci), cText("pubArea"), cBytes(pubArea))
	}
	r = auditRegistration("t", attObjOf("tpm", ad, tpmStmt(certInfo)), cdC, o)
	check("tpm certInfo + pubArea + AIK sig", "fact ✔", ids(r), strings.Contains(fmt.Sprint(r.Stats), "tpm certInfo") && clean(r))
	ci2 := append([]byte(nil), certInfo...)
	ci2[12] ^= 0xFF // inside extraData
	r = auditRegistration("t", attObjOf("tpm", ad, tpmStmt(ci2)), cdC, o)
	check("tpm extraData for other ceremony", "OFIDO-TPM-007", ids(r), has(r, "OFIDO-TPM-007"))

	// assertions with every algorithm family
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	cdG := clientDataOf("webauthn.get", origin, chal)
	hG := sha256.Sum256(cdG)
	adG := authDataOf(rp, 0x05, 10, nil, nil, nil)
	msgG := append(append([]byte(nil), adG...), hG[:]...)
	okAll, badAll := true, true
	for _, x := range []struct {
		priv crypto.Signer
		pub  crypto.PublicKey
		alg  int64
	}{{ecKey, &ecKey.PublicKey, -7}, {edPriv, edPub, -8}, {rsaKey, &rsaKey.PublicKey, -257}, {rsaKey, &rsaKey.PublicKey, -37}} {
		o.credKey, _ = parseCOSEKey(coseOf(x.pub, x.alg))
		s := sign(x.priv, x.alg, msgG)
		if r := auditAuthentication("t", adG, cdG, s, o); !clean(r) || !strings.Contains(fmt.Sprint(r.Stats), "signature valid") {
			okAll = false
		}
		s[len(s)/2] ^= 1
		if r := auditAuthentication("t", adG, cdG, s, o); !has(r, "OFIDO-SIG-001") {
			badAll = false
		}
	}
	check("assertion ES256 / EdDSA / RS256 / PS256", "valid · tamper caught", fmt.Sprint(okAll, badAll), okAll && badAll)

	// relying-party checks
	o.credKey, _ = parseCOSEKey(coseOf(&ecKey.PublicKey, -7))
	phish := clientDataOf("webauthn.get", "https://app.owlsec.org.evil.example", chal)
	r = auditAuthentication("t", adG, phish, nil, o)
	check("phishing origin", "OFIDO-CD-002", ids(r), has(r, "OFIDO-CD-002") && worst(r) == SevCritical)
	o2 := o
	o2.challenge = []byte("a-different-challenge-0123456789")
	r = auditAuthentication("t", adG, cdG, nil, o2)
	check("replayed challenge", "OFIDO-CD-005", ids(r), has(r, "OFIDO-CD-005") && worst(r) == SevCritical)
	r = auditAuthentication("t", adG, cdC, nil, o)
	check("create clientData used for login", "OFIDO-CD-001", ids(r), has(r, "OFIDO-CD-001"))
	o3 := o
	o3.rpID = ""
	r = auditAuthentication("t", adG, cdG, nil, o3)
	check("rpId derived: parent of app.owlsec.org", "owlsec.org ✔", fmt.Sprint(r.Stats), clean(r) && strings.Contains(fmt.Sprint(r.Stats), "owlsec.org ✔ (derived"))
	r = auditAuthentication("t", authDataOf("evil.example", 0x05, 10, nil, nil, nil), cdG, nil, o3)
	check("rpIdHash for another site", "OFIDO-RPID-001", ids(r), has(r, "OFIDO-RPID-001"))
	o4 := o
	o4.prevCount = 10
	r = auditAuthentication("t", adG, cdG, nil, o4)
	check("signCount did not increase (clone)", "OFIDO-AD-010", ids(r), has(r, "OFIDO-AD-010"))
	r = auditAuthentication("t", authDataOf(rp, 0x15, 0, nil, nil, nil), cdG, nil, o)
	check("BS without BE flag", "OFIDO-AD-003", ids(r), has(r, "OFIDO-AD-003"))
	o5 := o
	o5.deviceBound = true
	r = auditAuthentication("t", authDataOf(rp, 0x1D, 0, nil, nil, nil), cdG, nil, o5)
	check("synced passkey vs device-bound policy", "OFIDO-AD-005", ids(r), has(r, "OFIDO-AD-005"))

	// JSON response round trip (registration + authentication)
	regJSON := responseJSON(credID, cdC, att, nil, nil)
	c, err := parseResponseJSON(regJSON)
	check("PublicKeyCredential JSON (registration)", "registration", fmt.Sprint(c != nil && c.kind == "registration", err),
		err == nil && c.kind == "registration" && bytes.Equal(c.attObj, att))
	c, err = parseResponseJSON(responseJSON(credID, cdG, nil, adG, []byte{1, 2, 3}))
	check("PublicKeyCredential JSON (login)", "authentication", fmt.Sprint(err), err == nil && c.kind == "authentication")

	// MDS: status report makes the model untrusted
	mds := fmt.Sprintf(`{"no":42,"nextUpdate":"2026-12-01","entries":[{"aaguid":"%s","metadataStatement":{"description":"Test Key","attestationRootCertificates":[]},"statusReports":[{"status":"FIDO_CERTIFIED_L1","effectiveDate":"2024-01-01"},{"status":"ATTESTATION_KEY_COMPROMISE","effectiveDate":"2026-05-01"}]}]}`, canonAAGUID(aaguid))
	tmp, _ := os.CreateTemp("", "ofido-mds-*.json")
	tmp.WriteString(mds)
	tmp.Close()
	defer os.Remove(tmp.Name())
	n, err := loadMDS(tmp.Name())
	o.roots = nil
	r = auditRegistration("t", att, cdC, o)
	check("MDS status ATTESTATION_KEY_COMPROMISE", "OFIDO-MDS-001", fmt.Sprint(n, err, ids(r)), n == 1 && has(r, "OFIDO-MDS-001"))
	delete(mdsDB, hex.EncodeToString(aaguid))

	// hostile CBOR: lying lengths, deep nesting, indefinite items, fuzz
	hostile := map[string][]byte{
		"array claims 2^32 items": {0x9a, 0xff, 0xff, 0xff, 0xff, 0x00},
		"map claims 2^63 pairs":   {0xbb, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"1000-deep nesting":       append(bytes.Repeat([]byte{0x81}, 1000), 0x00),
		"indefinite array":        {0x9f, 0x01, 0xff},
		"bytes past the end":      {0x5a, 0x00, 0x10, 0x00, 0x00, 0x01},
	}
	rejected := 0
	for _, h := range hostile {
		if _, err := decodeCBOR(h); err != nil {
			rejected++
		}
	}
	check("hostile CBOR rejected safely", "5/5", fmt.Sprintf("%d/5", rejected), rejected == 5)
	rng := mrand.New(mrand.NewSource(11))
	panics := 0
	for i := 0; i < 1500; i++ {
		src := [][]byte{att, attObjOf("tpm", ad, tpmStmt(certInfo)), attObjOf("packed", ad, stmt)}[i%3]
		m := append([]byte(nil), src...)
		for k := 0; k < 1+rng.Intn(6); k++ {
			m[rng.Intn(len(m))] = byte(rng.Intn(256))
		}
		if rng.Intn(5) == 0 {
			m = m[:rng.Intn(len(m))+1]
		}
		func() {
			defer func() {
				if recover() != nil {
					panics++
				}
			}()
			auditRegistration("fuzz", m, cdC, o)
		}()
	}
	check("1500 mutated attestations: no panic", "0", strconv.Itoa(panics), panics == 0)
	selfTestExtras(check)

	table([]string{"CASE", "EXPECT", "GOT", "RESULT"}, rows)
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("self-test: %d/%d passed", total, total))
	} else {
		errMsg(fmt.Sprintf("self-test: %d/%d FAILED", fail, total))
	}
	return fail
}

// selfTestExtras covers options, credential store, getInfo and the
// test-vector generator (each generated case must get its expected verdict).
func selfTestExtras(check func(name, expect, got string, ok bool)) {
	ids := func(r *Report) map[string]bool {
		m := map[string]bool{}
		for _, f := range r.Findings {
			m[f.ID] = true
		}
		return m
	}
	b64 := base64.RawURLEncoding.EncodeToString
	good := fmt.Sprintf(`{"publicKey":{"challenge":%q,"rp":{"id":"example.com","name":"Example"},"user":{"id":%q,"name":"jane","displayName":"Jane"},
"pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-8},{"type":"public-key","alg":-257}],
"authenticatorSelection":{"residentKey":"required","userVerification":"required"},"excludeCredentials":[{"type":"public-key","id":"AAAA"}],
"timeout":300000,"attestation":"none","extensions":{"credProps":true}}}`, b64([]byte("\x9a\x13\xf0\x44\x8c\x21\x7e\xb2\x55\xd9\x03\x6a\xe1\x47\xbc\x18\x92\x3f\xa7\x0e\x5b\xc4\x71\x2d\x88\xf6\x19\xae\x30\x64\xdb\x05")), b64([]byte("\x01\x7f\x33\xc2\x9e\x45\xab\x10\x6d\xe8\x22\x91\x5c\xf7\x08\xb4")))
	r := auditOptions("t", []byte(good), checkOpts{origin: "https://login.example.com"})
	worstSev := func(r *Report) string {
		w := "none"
		for _, f := range r.Findings {
			if sevRank[f.Severity] > sevRank[w] {
				w = f.Severity
			}
		}
		return w
	}
	check("RP options: good creation options", "nothing above LOW", worstSev(r), sevRank[worstSev(r)] <= sevRank[SevLow])
	bad := `{"challenge":"MTIzNA","rp":{"id":"evil.example"},"user":{"id":"` + b64([]byte("jane@example.com")) + `","name":"jane@example.com"},
"pubKeyCredParams":[{"type":"public-key","alg":-65535}],"authenticatorSelection":{"residentKey":"required","userVerification":"discouraged"},"timeout":3600000}`
	r = auditOptions("t", []byte(bad), checkOpts{origin: "https://example.com"})
	m := ids(r)
	check("RP options: PII handle, RS1, short challenge, rpId", "5 findings", fmt.Sprint(len(r.Findings)),
		m["OFIDO-OPT-002"] && m["OFIDO-OPT-012"] && m["OFIDO-OPT-022"] && m["OFIDO-OPT-032"] && m["OFIDO-OPT-033"] && m["OFIDO-OPT-042"] && m["OFIDO-OPT-061"])

	// credential store: shared key, duplicate id, single-key user, weak RS1
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	c1, c2, c3 := b64(coseOf(&k1.PublicKey, -7)), b64(coseOf(&k2.PublicKey, -7)), b64(coseOf(&rk.PublicKey, -65535))
	csv := "user,credential_id,public_key,sign_count,backup_eligible,last_used\n" +
		"alice," + b64(bytes.Repeat([]byte{1}, 32)) + "," + c1 + ",4,false,2026-10-01\n" +
		"bob," + b64(bytes.Repeat([]byte{2}, 32)) + "," + c1 + ",9,true,2026-10-01\n" +
		"bob," + b64(bytes.Repeat([]byte{2}, 32)) + "," + c2 + ",1,true,2026-10-01\n" +
		"carol," + b64(bytes.Repeat([]byte{3}, 32)) + "," + c3 + ",0,false,2023-01-01\n"
	tmp, _ := os.CreateTemp("", "ofido-store-*.csv")
	tmp.WriteString(csv)
	tmp.Close()
	defer os.Remove(tmp.Name())
	cs, err := loadCredStore(tmp.Name())
	r = auditCredStore("t", cs)
	m = ids(r)
	var got []string
	for _, f := range r.Findings {
		got = append(got, strings.TrimPrefix(f.ID, "OFIDO-STORE-"))
	}
	check("cred store: dup id, shared key, RS1, lone, stale", "001 002 004 007 008", fmt.Sprint(len(cs), err, got),
		err == nil && m["OFIDO-STORE-001"] && m["OFIDO-STORE-002"] && m["OFIDO-STORE-004"] && m["OFIDO-STORE-007"] && m["OFIDO-STORE-008"])

	// binary keys ending in whitespace-like bytes must survive loading
	trailing := 0
	for i := 0; i < 400 && trailing < 20; i++ {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		c := coseOf(&k.PublicKey, -7)
		if last := c[len(c)-1]; last == 0x20 || last == 0x0a || last == 0x0d || last == 0x09 {
			trailing++
			if ck, err := loadCredentialKey(b64(c)); err != nil || ck.Pub == nil || !sameKey(ck.Pub, &k.PublicKey) {
				trailing = -1000
			}
		}
	}
	check("keys ending in 0x20/0x0a load intact", "all", strconv.Itoa(trailing), trailing > 0)

	// getInfo
	r = auditGetInfo("t", demoGetInfo())
	m = ids(r)
	check("getInfo: PIN unset, UV not required, PIN length 4", "3 rules", fmt.Sprint(len(r.Findings)),
		m["OFIDO-INFO-011"] && m["OFIDO-INFO-012"] && m["OFIDO-INFO-020"] && strings.Contains(fmt.Sprint(r.Stats), "YubiKey"))

	// generator: every vector must get its expected verdict
	dir, _ := os.MkdirTemp("", "ofido-gen-")
	defer os.RemoveAll(dir)
	gm, err := genTests(dir, "https://shop.example.com", "example.com", nil)
	agree := 0
	var miss []string
	for _, c := range gm.Cases {
		if strings.HasPrefix(c.OFIDO, strings.TrimSuffix(c.Expect, "-if-uv-required")) {
			agree++
		} else {
			miss = append(miss, c.Name+"="+c.OFIDO)
		}
	}
	check("generated RP vectors judged as expected", fmt.Sprintf("%d/%d", len(gm.Cases), len(gm.Cases)), fmt.Sprintf("%d/%d %v %v", agree, len(gm.Cases), err, miss),
		err == nil && len(gm.Cases) >= 26 && agree == len(gm.Cases))
}
