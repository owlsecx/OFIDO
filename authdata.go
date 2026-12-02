package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// ====================================================================
//  AUTHENTICATOR DATA
// ====================================================================

type AuthDataFlags struct {
	UP, UV, BE, BS, AT, ED bool
	Raw                    byte
}

func parseFlags(b byte) AuthDataFlags {
	return AuthDataFlags{UP: b&0x01 != 0, UV: b&0x04 != 0, BE: b&0x08 != 0, BS: b&0x10 != 0, AT: b&0x40 != 0, ED: b&0x80 != 0, Raw: b}
}

func (f AuthDataFlags) String() string {
	var p []string
	for _, x := range []struct {
		on bool
		n  string
	}{{f.UP, "UP"}, {f.UV, "UV"}, {f.BE, "BE"}, {f.BS, "BS"}, {f.AT, "AT"}, {f.ED, "ED"}} {
		if x.on {
			p = append(p, x.n)
		}
	}
	if len(p) == 0 {
		return fmt.Sprintf("0x%02x (none)", f.Raw)
	}
	return fmt.Sprintf("0x%02x %s", f.Raw, strings.Join(p, "|"))
}

type AttestedCredData struct {
	AAGUID  []byte
	CredID  []byte
	COSEKey []byte
	Key     *COSEKey
}

type AuthData struct {
	RPIDHash   []byte
	Flags      AuthDataFlags
	SignCount  uint32
	Attested   *AttestedCredData
	Extensions []byte
	Raw        []byte
}

func parseAuthData(b []byte) (*AuthData, error) {
	if len(b) < 37 {
		return nil, fmt.Errorf("authenticatorData too short (%d bytes, need ≥ 37)", len(b))
	}
	ad := &AuthData{Raw: b, RPIDHash: b[0:32], Flags: parseFlags(b[32]), SignCount: binary.BigEndian.Uint32(b[33:37])}
	off := 37
	if ad.Flags.AT {
		if len(b) < off+18 {
			return nil, errors.New("attested credential data truncated")
		}
		acd := &AttestedCredData{AAGUID: b[off : off+16]}
		off += 16
		idLen := int(binary.BigEndian.Uint16(b[off:]))
		off += 2
		if idLen > 1023 {
			return nil, fmt.Errorf("credentialId length %d exceeds the WebAuthn maximum of 1023", idLen)
		}
		if len(b) < off+idLen {
			return nil, errors.New("credential id truncated")
		}
		acd.CredID = b[off : off+idLen]
		off += idLen
		r := newCBOR(b[off:])
		if _, err := r.decode(); err != nil {
			return nil, fmt.Errorf("credential public key: %v", err)
		}
		acd.COSEKey = b[off : off+r.i]
		off += r.i
		ck, err := parseCOSEKey(acd.COSEKey)
		if err != nil {
			return nil, fmt.Errorf("credential public key: %v", err)
		}
		acd.Key = ck
		ad.Attested = acd
	}
	if ad.Flags.ED {
		ad.Extensions = b[off:]
	} else if off < len(b) {
		return nil, fmt.Errorf("%d trailing byte(s) after authenticatorData (ED flag not set)", len(b)-off)
	}
	return ad, nil
}
