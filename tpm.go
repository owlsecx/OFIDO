package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// ---- TPM (WebAuthn §8.3) ----

type tpmReader struct {
	b   []byte
	i   int
	err error
}

func (t *tpmReader) u16() int {
	if t.err != nil || t.i+2 > len(t.b) {
		t.err = errors.New("TPM structure truncated")
		return 0
	}
	v := int(binary.BigEndian.Uint16(t.b[t.i:]))
	t.i += 2
	return v
}

func (t *tpmReader) u32() uint32 {
	if t.err != nil || t.i+4 > len(t.b) {
		t.err = errors.New("TPM structure truncated")
		return 0
	}
	v := binary.BigEndian.Uint32(t.b[t.i:])
	t.i += 4
	return v
}

func (t *tpmReader) bytes(n int) []byte {
	if t.err != nil || n < 0 || t.i+n > len(t.b) {
		t.err = errors.New("TPM structure truncated")
		return nil
	}
	v := t.b[t.i : t.i+n]
	t.i += n
	return v
}

func (t *tpmReader) sized() []byte { return t.bytes(t.u16()) }

var tpmHash = map[int]crypto.Hash{0x0004: crypto.SHA1, 0x000B: crypto.SHA256, 0x000C: crypto.SHA384, 0x000D: crypto.SHA512}

// tpmPublicKey reads TPMT_PUBLIC (RSA / ECC) into a crypto key.
func tpmPublicKey(pub []byte) (crypto.PublicKey, int, error) {
	t := &tpmReader{b: pub}
	typ := t.u16()
	nameAlg := t.u16()
	t.u32()   // objectAttributes
	t.sized() // authPolicy
	switch typ {
	case 0x0001: // RSA
		t.u16() // symmetric
		t.u16() // scheme
		bits := t.u16()
		exp := t.u32()
		n := t.sized()
		if t.err != nil {
			return nil, 0, t.err
		}
		if exp == 0 {
			exp = 65537
		}
		_ = bits
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp)}, nameAlg, nil
	case 0x0023: // ECC
		t.u16() // symmetric
		t.u16() // scheme
		curveID := t.u16()
		t.u16() // kdf
		x, y := t.sized(), t.sized()
		if t.err != nil {
			return nil, 0, t.err
		}
		curve := map[int]elliptic.Curve{3: elliptic.P256(), 4: elliptic.P384(), 5: elliptic.P521()}[curveID]
		if curve == nil {
			return nil, 0, fmt.Errorf("unsupported TPM curve 0x%04x", curveID)
		}
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nameAlg, nil
	}
	return nil, 0, fmt.Errorf("unsupported TPM key type 0x%04x", typ)
}

func verifyTPM(r *Report, ad *AuthData, st cborValue, signed []byte, credPub crypto.PublicKey, roots []*x509.Certificate) {
	bad := func(id, what string, err error) {
		r.add(SevCritical, id, "attestation", what, fmt.Sprint(err), "Reject the registration.")
	}
	ver, _ := st.mapGetString("ver")
	if s, _ := ver.asText(); s != "2.0" {
		bad("OFIDO-TPM-001", "tpm attStmt ver must be \"2.0\"", nil)
		return
	}
	alg, _ := stmtInt(st, "alg")
	sig, certInfo, pubArea := stmtBytes(st, "sig"), stmtBytes(st, "certInfo"), stmtBytes(st, "pubArea")
	x5c, err := stmtX5C(st)
	if sig == nil || certInfo == nil || pubArea == nil || err != nil || len(x5c) == 0 {
		bad("OFIDO-TPM-002", "tpm attStmt needs alg, sig, certInfo, pubArea and x5c (ECDAA is not supported)", err)
		return
	}
	pk, nameAlg, err := tpmPublicKey(pubArea)
	if err != nil {
		bad("OFIDO-TPM-003", "pubArea unreadable", err)
		return
	}
	if !sameKey(pk, credPub) {
		bad("OFIDO-TPM-004", "pubArea key differs from the credential key", nil)
		return
	}
	t := &tpmReader{b: certInfo}
	magic, typ := t.u32(), t.u16()
	t.sized() // qualifiedSigner
	extra := t.sized()
	t.bytes(17) // clockInfo
	t.bytes(8)  // firmwareVersion
	name := t.sized()
	if t.err != nil {
		bad("OFIDO-TPM-005", "certInfo unreadable", t.err)
		return
	}
	if magic != 0xff544347 || typ != 0x8017 {
		bad("OFIDO-TPM-006", "certInfo is not a TPM_ST_ATTEST_CERTIFY structure", fmt.Errorf("magic 0x%08x type 0x%04x", magic, typ))
		return
	}
	h := coseAlgDB[alg].Hash
	if h == 0 {
		h = crypto.SHA256
	}
	hh := h.New()
	hh.Write(signed)
	if !bytes.Equal(extra, hh.Sum(nil)) {
		bad("OFIDO-TPM-007", "certInfo.extraData ≠ hash(authData‖clientDataHash)", nil)
		return
	}
	nh, ok := tpmHash[nameAlg]
	if !ok || len(name) < 2 {
		bad("OFIDO-TPM-008", "unsupported pubArea nameAlg", nil)
		return
	}
	d := nh.New()
	d.Write(pubArea)
	if int(binary.BigEndian.Uint16(name)) != nameAlg || !bytes.Equal(name[2:], d.Sum(nil)) {
		bad("OFIDO-TPM-009", "certInfo.attested.name does not hash pubArea", nil)
		return
	}
	if err := verifySig(x5c[0].PublicKey, alg, certInfo, sig); err != nil {
		bad("OFIDO-TPM-010", "tpm signature over certInfo invalid", err)
		return
	}
	r.fact("attestation", "tpm certInfo, pubArea and AIK signature valid ✔")
	if !hasEKU(x5c[0], oidTCGKpAIKCert) {
		r.add(SevMedium, "OFIDO-TPM-011", "x509", "AIK certificate lacks the tcg-kp-AIKCertificate EKU", "", "")
	}
	checkChain(r, x5c, roots)
}

func hasEKU(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, u := range c.UnknownExtKeyUsage {
		if u.Equal(oid) {
			return true
		}
	}
	return false
}
