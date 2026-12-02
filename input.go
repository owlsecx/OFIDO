package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ====================================================================
//  VERIFICATION POLICY / INPUTS
// ====================================================================

type checkOpts struct {
	origin      string // expected origin (exact)
	rpID        string // expected RP ID ("" = derive from origin)
	challenge   []byte // expected challenge (nil = not checked)
	prevCount   uint32
	requireUV   bool
	deviceBound bool // reject synced (backup-eligible) credentials
	credKey     *COSEKey
	roots       []*x509.Certificate
}

// decodeB64 accepts base64url / std, padded or not.
func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64 / base64url")
}

// loadBytes reads a file, or decodes hex / base64 given inline.
func loadBytes(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty input")
	}
	if data, err := os.ReadFile(s); err == nil {
		t := bytes.TrimSpace(data)
		if isText(t) { // a file holding hex / base64 text
			if b, err := decodeText(string(t)); err == nil {
				return b, nil
			}
		}
		return data, nil
	}
	return decodeText(s)
}

func isText(b []byte) bool {
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c > 0x7e {
			return false
		}
	}
	return len(b) > 0
}

func decodeText(s string) ([]byte, error) {
	c := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ':' {
			return -1
		}
		return r
	}, s)
	if b, err := hex.DecodeString(c); err == nil && len(c)%2 == 0 {
		return b, nil
	}
	if b, err := decodeB64(c); err == nil {
		return b, nil
	}
	return nil, errors.New("not a file, hex, or base64 value")
}

// credResponse is the JSON a browser returns (PublicKeyCredential.toJSON()).
type credResponse struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string   `json:"clientDataJSON"`
		AttestationObject string   `json:"attestationObject"`
		AuthenticatorData string   `json:"authenticatorData"`
		Signature         string   `json:"signature"`
		UserHandle        string   `json:"userHandle"`
		Transports        []string `json:"transports"`
	} `json:"response"`
	AuthenticatorAttachment string `json:"authenticatorAttachment"`
}

type ceremony struct {
	kind       string // registration | authentication
	attObj     []byte
	authData   []byte
	clientData []byte
	signature  []byte
	credID     []byte
	userHandle []byte
	transports []string
}

func parseResponseJSON(data []byte) (*ceremony, error) {
	var cr credResponse
	if err := json.Unmarshal(data, &cr); err != nil {
		return nil, fmt.Errorf("response JSON: %v", err)
	}
	c := &ceremony{transports: cr.Response.Transports}
	var err error
	dec := func(s, what string) []byte {
		if s == "" || err != nil {
			return nil
		}
		var b []byte
		if b, err = decodeB64(s); err != nil {
			err = fmt.Errorf("%s: %v", what, err)
		}
		return b
	}
	c.clientData = dec(cr.Response.ClientDataJSON, "clientDataJSON")
	c.attObj = dec(cr.Response.AttestationObject, "attestationObject")
	c.authData = dec(cr.Response.AuthenticatorData, "authenticatorData")
	c.signature = dec(cr.Response.Signature, "signature")
	c.userHandle = dec(cr.Response.UserHandle, "userHandle")
	c.credID = dec(defaultStr(cr.RawID, cr.ID), "rawId")
	if err != nil {
		return nil, err
	}
	switch {
	case c.attObj != nil:
		c.kind = "registration"
	case c.authData != nil && c.signature != nil:
		c.kind = "authentication"
	default:
		return nil, errors.New("JSON has neither response.attestationObject nor authenticatorData + signature")
	}
	if c.clientData == nil {
		return nil, errors.New("response.clientDataJSON missing")
	}
	return c, nil
}

// loadCredentialKey accepts a COSE key, a PEM / DER SPKI public key, a
// registration response JSON or an attestation object.
func loadCredentialKey(s string) (*COSEKey, error) {
	data, err := os.ReadFile(s)
	t := data
	if err != nil {
		if t, err = decodeText(s); err != nil {
			return nil, err
		}
	} else if tt := bytes.TrimSpace(data); isText(tt) {
		t = tt // trim only text files — decoded binary keys may end in 0x20 / 0x0a
	}
	if blk, _ := pem.Decode(t); blk != nil {
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			if c, err2 := x509.ParseCertificate(blk.Bytes); err2 == nil {
				pub = c.PublicKey
			} else {
				return nil, err
			}
		}
		return coseFromCrypto(pub, 0), nil
	}
	if len(t) > 0 && t[0] == '{' {
		c, err := parseResponseJSON(t)
		if err != nil {
			return nil, err
		}
		if c.kind != "registration" {
			return nil, errors.New("--credential JSON must be a registration response")
		}
		t = c.attObj
	} else if isText(t) {
		if b, err := decodeText(string(t)); err == nil {
			t = b
		}
	}
	if v, err := decodeCBOR(t); err == nil && v.Type == cborMap {
		if _, ok := v.mapGetString("authData"); ok {
			ao, err := parseAttestationObject(t)
			if err != nil {
				return nil, err
			}
			if ao.AuthData.Attested == nil {
				return nil, errors.New("attestation object carries no credential key")
			}
			return ao.AuthData.Attested.Key, nil
		}
		return parseCOSEKey(t)
	}
	if pub, err := x509.ParsePKIXPublicKey(t); err == nil {
		return coseFromCrypto(pub, 0), nil
	}
	return nil, errors.New("not a COSE key, PEM/DER public key, attestation object or registration JSON")
}

func loadRoots(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			break
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		if c, err := x509.ParseCertificate(data); err == nil {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no certificates in " + path)
	}
	return out, nil
}
