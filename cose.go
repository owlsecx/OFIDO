package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// ====================================================================
//  COSE KEYS → crypto public keys
// ====================================================================

type COSEKey struct {
	Kty, Alg, Crv int64
	X, Y, N, E    []byte
	Pub           crypto.PublicKey
	Err           string // why Pub could not be built
}

type COSEAlg struct {
	Name, Description, KeyType, Status string
	Hash                               crypto.Hash
}

var coseAlgDB = map[int64]COSEAlg{
	-7:     {"ES256", "ECDSA w/ SHA-256", "EC2", "recommended", crypto.SHA256},
	-8:     {"EdDSA", "Ed25519", "OKP", "recommended", 0},
	-35:    {"ES384", "ECDSA w/ SHA-384", "EC2", "optional", crypto.SHA384},
	-36:    {"ES512", "ECDSA w/ SHA-512", "EC2", "optional", crypto.SHA512},
	-257:   {"RS256", "RSASSA-PKCS1-v1_5 SHA-256", "RSA", "optional", crypto.SHA256},
	-258:   {"RS384", "RSASSA-PKCS1-v1_5 SHA-384", "RSA", "optional", crypto.SHA384},
	-259:   {"RS512", "RSASSA-PKCS1-v1_5 SHA-512", "RSA", "optional", crypto.SHA512},
	-37:    {"PS256", "RSASSA-PSS SHA-256", "RSA", "optional", crypto.SHA256},
	-38:    {"PS384", "RSASSA-PSS SHA-384", "RSA", "optional", crypto.SHA384},
	-39:    {"PS512", "RSASSA-PSS SHA-512", "RSA", "optional", crypto.SHA512},
	-47:    {"ES256K", "ECDSA secp256k1 SHA-256", "EC2", "not-for-webauthn", crypto.SHA256},
	-65535: {"RS1", "RSASSA-PKCS1-v1_5 SHA-1", "RSA", "legacy-u2f", crypto.SHA1},
}

var coseKtyNames = map[int64]string{1: "OKP", 2: "EC2", 3: "RSA", 4: "Symmetric"}

var coseCrvNames = map[int64]string{1: "P-256", 2: "P-384", 3: "P-521", 4: "X25519", 5: "X448", 6: "Ed25519", 7: "Ed448", 8: "secp256k1"}

func algName(a int64) string {
	if x, ok := coseAlgDB[a]; ok {
		return x.Name
	}
	return fmt.Sprintf("alg(%d)", a)
}

func parseCOSEKey(b []byte) (*COSEKey, error) {
	v, err := decodeCBOR(b)
	if err != nil {
		return nil, err
	}
	if v.Type != cborMap {
		return nil, errors.New("COSE key must be a CBOR map")
	}
	ck := &COSEKey{}
	gi := func(k int64) (int64, bool) {
		if x, ok := v.mapGetInt(k); ok {
			return x.asInt()
		}
		return 0, false
	}
	gb := func(k int64) []byte {
		if x, ok := v.mapGetInt(k); ok {
			if bs, ok := x.asBytes(); ok {
				return bs
			}
		}
		return nil
	}
	var ok bool
	if ck.Kty, ok = gi(1); !ok {
		return nil, errors.New("COSE key has no kty (1)")
	}
	ck.Alg, _ = gi(3)
	switch ck.Kty {
	case 2: // EC2
		ck.Crv, _ = gi(-1)
		ck.X, ck.Y = gb(-2), gb(-3)
		var curve elliptic.Curve
		switch ck.Crv {
		case 1:
			curve = elliptic.P256()
		case 2:
			curve = elliptic.P384()
		case 3:
			curve = elliptic.P521()
		}
		size := 0
		if curve != nil {
			size = (curve.Params().BitSize + 7) / 8
		}
		switch {
		case curve == nil:
			ck.Err = "curve " + coseCrvNames[ck.Crv] + " is not supported by the Go standard library"
		case len(ck.X) != size || len(ck.Y) != size:
			ck.Err = fmt.Sprintf("EC coordinates must be %d bytes (x=%d, y=%d)", size, len(ck.X), len(ck.Y))
		default:
			x, y := new(big.Int).SetBytes(ck.X), new(big.Int).SetBytes(ck.Y)
			if !curve.IsOnCurve(x, y) {
				ck.Err = "EC point is not on the curve (invalid-curve attack / corrupted key)"
			} else {
				ck.Pub = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
			}
		}
	case 1: // OKP
		ck.Crv, _ = gi(-1)
		ck.X = gb(-2)
		switch {
		case ck.Crv != 6:
			ck.Err = "OKP curve " + coseCrvNames[ck.Crv] + " is not supported"
		case len(ck.X) != ed25519.PublicKeySize:
			ck.Err = fmt.Sprintf("Ed25519 key must be 32 bytes, got %d", len(ck.X))
		default:
			ck.Pub = ed25519.PublicKey(ck.X)
		}
	case 3: // RSA
		ck.N, ck.E = gb(-1), gb(-2)
		e := new(big.Int).SetBytes(ck.E)
		if len(ck.N) == 0 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31 {
			ck.Err = "RSA key needs n and a sane exponent"
		} else {
			ck.Pub = &rsa.PublicKey{N: new(big.Int).SetBytes(ck.N), E: int(e.Int64())}
		}
	default:
		ck.Err = fmt.Sprintf("unsupported kty %d", ck.Kty)
	}
	return ck, nil
}

func (ck *COSEKey) summarize() []KV {
	out := []KV{{"kty", coseKtyNames[ck.Kty]}, {"alg", fmt.Sprintf("%s (%d)", algName(ck.Alg), ck.Alg)}}
	switch ck.Kty {
	case 1, 2:
		out = append(out, KV{"crv", coseCrvNames[ck.Crv]})
		if len(ck.X) > 0 {
			out = append(out, KV{"x", hex.EncodeToString(ck.X)})
		}
		if len(ck.Y) > 0 {
			out = append(out, KV{"y", hex.EncodeToString(ck.Y)})
		}
	case 3:
		out = append(out, KV{"n_bits", strconv.Itoa(new(big.Int).SetBytes(ck.N).BitLen())}, KV{"e", new(big.Int).SetBytes(ck.E).String()})
	}
	if ck.Err != "" {
		out = append(out, KV{"usable", "no — " + ck.Err})
	} else if spki, err := x509.MarshalPKIXPublicKey(ck.Pub); err == nil {
		h := sha256.Sum256(spki)
		out = append(out, KV{"spki_sha256", hex.EncodeToString(h[:])})
	}
	return out
}

// pubKeyFromCrypto wraps a certificate / PEM key so verify() can use it.
func coseFromCrypto(pub crypto.PublicKey, alg int64) *COSEKey {
	ck := &COSEKey{Pub: pub, Alg: alg}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		ck.Kty = 2
		switch k.Curve {
		case elliptic.P256():
			ck.Crv = 1
		case elliptic.P384():
			ck.Crv = 2
		case elliptic.P521():
			ck.Crv = 3
		}
	case ed25519.PublicKey:
		ck.Kty, ck.Crv = 1, 6
	case *rsa.PublicKey:
		ck.Kty = 3
		ck.N = k.N.Bytes()
		ck.E = big.NewInt(int64(k.E)).Bytes()
	}
	return ck
}

// sameKey compares two public keys (credential key vs certificate key).
func sameKey(a, b crypto.PublicKey) bool {
	type eq interface{ Equal(crypto.PublicKey) bool }
	if x, ok := a.(eq); ok {
		return x.Equal(b)
	}
	return false
}

// verifySig checks sig over msg with pub using COSE algorithm alg.
func verifySig(pub crypto.PublicKey, alg int64, msg, sig []byte) error {
	a, ok := coseAlgDB[alg]
	if !ok {
		return fmt.Errorf("unknown COSE algorithm %d", alg)
	}
	if alg == -47 {
		return errors.New("secp256k1 (ES256K) is not supported by the Go standard library")
	}
	digest := func() []byte {
		h := a.Hash.New()
		h.Write(msg)
		return h.Sum(nil)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if a.KeyType != "EC2" {
			return fmt.Errorf("algorithm %s does not match an EC key", a.Name)
		}
		if !ecdsa.VerifyASN1(k, digest(), sig) {
			return errors.New("ECDSA signature does not verify")
		}
	case ed25519.PublicKey:
		if alg != -8 {
			return fmt.Errorf("algorithm %s does not match an Ed25519 key", a.Name)
		}
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("Ed25519 signature does not verify")
		}
	case *rsa.PublicKey:
		if a.KeyType != "RSA" {
			return fmt.Errorf("algorithm %s does not match an RSA key", a.Name)
		}
		var err error
		if strings.HasPrefix(a.Name, "PS") {
			err = rsa.VerifyPSS(k, a.Hash, digest(), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		} else {
			err = rsa.VerifyPKCS1v15(k, a.Hash, digest(), sig)
		}
		if err != nil {
			return fmt.Errorf("RSA signature does not verify: %v", err)
		}
	default:
		return errors.New("no usable public key")
	}
	return nil
}

// certAlg maps a certificate key to the COSE alg a statement should use.
func certAlg(c *x509.Certificate, stated int64) int64 {
	if stated != 0 {
		return stated
	}
	switch c.PublicKeyAlgorithm {
	case x509.ECDSA:
		return -7
	case x509.Ed25519:
		return -8
	}
	return -257
}
