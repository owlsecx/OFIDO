package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ====================================================================
//  AAGUIDS + FIDO METADATA SERVICE (offline)
// ====================================================================

type AAGUIDInfo struct {
	Name   string
	Kind   string // hardware key | platform | password manager
	Source string // built-in | MDS
	Status string // latest MDS status report
	Roots  []*x509.Certificate
}

// builtinAAGUIDs: a small, well-known subset (community passkey AAGUID list
// and vendor documentation). Load the FIDO MDS3 blob with --mds for the
// authoritative list, root certificates and status reports.
var builtinAAGUIDs = map[string]AAGUIDInfo{
	"ea9b8d664d011d213ce4b6b48cb575d4": {Name: "Google Password Manager", Kind: "password manager"},
	"adce000235bcc60a648b0b25f1f05503": {Name: "Chrome on Mac", Kind: "platform"},
	"fbfc3007154e4ecc8c0b6e020557d7bd": {Name: "Apple iCloud Keychain / Passwords", Kind: "password manager"},
	"dd4ec289e01d41c9bb8970fa845d4bf2": {Name: "iCloud Keychain (Managed)", Kind: "password manager"},
	"08987058cadc4b81b6e130de50dcbe96": {Name: "Windows Hello", Kind: "platform"},
	"9ddd1817af5a4672a2b93e3dd95000a9": {Name: "Windows Hello", Kind: "platform"},
	"6028b017b1d44c02b4b3afcdafc96bb2": {Name: "Windows Hello", Kind: "platform"},
	"bada5566a7aa401fbd9645619a55120d": {Name: "1Password", Kind: "password manager"},
	"d548826e79b4db40a3d811116f7e8349": {Name: "Bitwarden", Kind: "password manager"},
	"531126d6e717415c93203d9aa6981239": {Name: "Dashlane", Kind: "password manager"},
	"fdb141b25d84443e8a354698c205a502": {Name: "KeePassXC", Kind: "password manager"},
	"53414d53554e47000000000000000000": {Name: "Samsung Pass", Kind: "password manager"},
	"50726f746f6e5061737350726f746f6e": {Name: "Proton Pass", Kind: "password manager"},
	"cb69481e8ff7403993ec0a2729a154a8": {Name: "YubiKey 5 Series", Kind: "hardware key"},
	"fa2b99dc9e3942578f924a30d23c4118": {Name: "YubiKey 5 Series with NFC", Kind: "hardware key"},
	"2fc0579f811347eab116bb5a8db9202a": {Name: "YubiKey 5 Series with NFC", Kind: "hardware key"},
	"c5ef55ffad9a4b9fb580adebafe026d0": {Name: "YubiKey 5Ci", Kind: "hardware key"},
	"ee882879721c491397753dfcce97072a": {Name: "YubiKey 5 Series", Kind: "hardware key"},
	"a4e9fc6d4cbe4758b8ba37598bb5bbaa": {Name: "Security Key NFC by Yubico", Kind: "hardware key"},
	"f8a011f38c0a4d15800617111f9edc7d": {Name: "Security Key by Yubico", Kind: "hardware key"},
	"b92c3f9ac0144056887f140a2501163b": {Name: "Security Key by Yubico", Kind: "hardware key"},
	"42b4fb4a286643b29bf76c6669c2e5d3": {Name: "Google Titan Security Key v2", Kind: "hardware key"},
}

var mdsDB = map[string]AAGUIDInfo{}

var mdsLoaded string

func lookupAAGUID(b []byte) (AAGUIDInfo, bool) {
	h := hex.EncodeToString(b)
	if x, ok := mdsDB[h]; ok {
		return x, true
	}
	if x, ok := builtinAAGUIDs[h]; ok {
		x.Source = "built-in"
		return x, true
	}
	return AAGUIDInfo{}, false
}

func canonAAGUID(b []byte) string {
	h := hex.EncodeToString(b)
	if len(h) != 32 {
		return h
	}
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// loadMDS reads the FIDO MDS3 BLOB (the JWT from mds3.fidoalliance.org) or
// its decoded JSON payload. The JWT signature is NOT verified offline.
func loadMDS(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] != '{' {
		parts := bytes.Split(data, []byte("."))
		if len(parts) != 3 {
			return 0, errors.New("MDS: neither JSON nor a JWT")
		}
		if data, err = base64.RawURLEncoding.DecodeString(string(parts[1])); err != nil {
			return 0, fmt.Errorf("MDS payload: %v", err)
		}
	}
	var doc struct {
		No      int    `json:"no"`
		Next    string `json:"nextUpdate"`
		Entries []struct {
			AAGUID   string `json:"aaguid"`
			Metadata struct {
				Description string   `json:"description"`
				Roots       []string `json:"attestationRootCertificates"`
			} `json:"metadataStatement"`
			Status []struct {
				Status string `json:"status"`
				Date   string `json:"effectiveDate"`
			} `json:"statusReports"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0, fmt.Errorf("MDS JSON: %v", err)
	}
	n := 0
	for _, e := range doc.Entries {
		if e.AAGUID == "" {
			continue
		}
		info := AAGUIDInfo{Name: e.Metadata.Description, Source: fmt.Sprintf("MDS #%d", doc.No)}
		if len(e.Status) > 0 {
			last := e.Status[0]
			for _, s := range e.Status {
				if s.Date >= last.Date {
					last = s
				}
			}
			info.Status = last.Status
		}
		for _, r := range e.Metadata.Roots {
			if der, err := base64.StdEncoding.DecodeString(r); err == nil {
				if c, err := x509.ParseCertificate(der); err == nil {
					info.Roots = append(info.Roots, c)
				}
			}
		}
		mdsDB[strings.ReplaceAll(strings.ToLower(e.AAGUID), "-", "")] = info
		n++
	}
	mdsLoaded = fmt.Sprintf("%s (BLOB #%d, next update %s, signature not verified offline)", filepath.Base(path), doc.No, doc.Next)
	return n, nil
}

// statuses that mean the authenticator must not be trusted
var badStatus = map[string]bool{"REVOKED": true, "ATTESTATION_KEY_COMPROMISE": true, "USER_VERIFICATION_BYPASS": true,
	"USER_KEY_REMOTE_COMPROMISE": true, "USER_KEY_PHYSICAL_COMPROMISE": true}
