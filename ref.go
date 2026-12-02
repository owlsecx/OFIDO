package main

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ====================================================================
//  REFERENCE
// ====================================================================

var refTopics = []string{"flags", "formats", "algs", "ctap", "extensions", "getinfo", "aaguids", "flow"}

func printRef(topic string) error {
	switch topic {
	case "flags":
		table([]string{"BIT", "FLAG", "MEANING"}, [][]string{
			{"0x01", "UP", "User Present (touch / presence test)"}, {"0x02", "RFU1", "reserved"},
			{"0x04", "UV", "User Verified (PIN / biometric)"}, {"0x08", "BE", "Backup Eligible (multi-device passkey)"},
			{"0x10", "BS", "Backup State (currently synced)"}, {"0x20", "RFU2", "reserved"},
			{"0x40", "AT", "Attested credential data present (registration)"}, {"0x80", "ED", "Extension data present"}})
	case "formats":
		table([]string{"FMT", "OFIDO VERIFIES", "TYPICAL"}, [][]string{
			{"none", "nothing to verify", "most passkeys"}, {"packed", "sig (self or x5c), cert profile, AAGUID ext, chain", "security keys"},
			{"fido-u2f", "U2F sig over 0x00‖rpIdHash‖cdh‖credId‖key, chain", "legacy U2F keys"},
			{"apple", "nonce extension = SHA-256(authData‖cdh), key match", "Apple devices"},
			{"android-key", "sig, key match, attestationChallenge, security level", "Android"},
			{"tpm", "certInfo magic/type/extraData/name, pubArea key, AIK sig", "Windows Hello"},
			{"android-safetynet", "reported as deprecated", "old Android"}})
	case "algs":
		ids := []int64{-7, -8, -35, -36, -257, -258, -259, -37, -38, -39, -47, -65535}
		var rows [][]string
		for _, id := range ids {
			a := coseAlgDB[id]
			rows = append(rows, []string{strconv.FormatInt(id, 10), a.Name, a.KeyType, a.Status, a.Description})
		}
		table([]string{"ALG", "NAME", "KTY", "STATUS", "DESCRIPTION"}, rows)
	case "ctap":
		var rows [][]string
		var ks []int
		for k := range ctapCommands {
			ks = append(ks, int(k))
		}
		sort.Ints(ks)
		for _, k := range ks {
			rows = append(rows, []string{fmt.Sprintf("0x%02x", k), ctapCommands[byte(k)]})
		}
		table([]string{"CMD", "CTAP2 COMMAND"}, rows)
		fmt.Println()
		rows, ks = nil, nil
		for k := range ctapErrorCodes {
			ks = append(ks, int(k))
		}
		sort.Ints(ks)
		for _, k := range ks {
			rows = append(rows, []string{fmt.Sprintf("0x%02x", k), ctapErrorCodes[byte(k)]})
		}
		table([]string{"CODE", "CTAP STATUS"}, rows)
	case "extensions", "getinfo":
		m := webauthnExtensions
		h := "EXTENSION"
		if topic == "getinfo" {
			m, h = getInfoOptions, "GETINFO OPTION"
		}
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		var rows [][]string
		for _, k := range ks {
			rows = append(rows, []string{k, m[k]})
		}
		table([]string{h, "MEANING"}, rows)
	case "aaguids":
		var ks []string
		for k := range builtinAAGUIDs {
			ks = append(ks, k)
		}
		sort.Slice(ks, func(i, j int) bool { return builtinAAGUIDs[ks[i]].Name < builtinAAGUIDs[ks[j]].Name })
		var rows [][]string
		for _, k := range ks {
			b, _ := hex.DecodeString(k)
			rows = append(rows, []string{canonAAGUID(b), builtinAAGUIDs[k].Name, builtinAAGUIDs[k].Kind})
		}
		table([]string{"AAGUID", "AUTHENTICATOR", "KIND"}, rows)
		info(fmt.Sprintf("built-in subset; %d more from the MDS blob loaded with --mds", len(mdsDB)))
	case "flow":
		for _, s := range []string{
			"Registration: server sends a random challenge → authenticator creates a key pair →",
			"  browser returns attestationObject + clientDataJSON. The RP checks type, challenge, origin,",
			"  rpIdHash, UP/UV, the attestation statement, then stores credentialId, COSE key and signCount.",
			"Login: server sends a fresh challenge → authenticator signs authenticatorData ‖ SHA-256(clientDataJSON).",
			"  The RP checks type, challenge, origin, rpIdHash, UP/UV, the signature with the stored key,",
			"  and that signCount grew (or is 0) — a counter that goes backwards indicates a cloned key.",
		} {
			info(s)
		}
	default:
		return fmt.Errorf("unknown topic %q (%s)", topic, strings.Join(refTopics, "|"))
	}
	return nil
}

// ====================================================================
//  CTAP / EXTENSION REFERENCE TABLES
// ====================================================================

var ctapCommands = map[byte]string{
	0x01: "authenticatorMakeCredential",
	0x02: "authenticatorGetAssertion",
	0x03: "authenticatorGetNextAssertion",
	0x04: "authenticatorGetInfo",
	0x06: "authenticatorClientPIN",
	0x07: "authenticatorReset",
	0x08: "authenticatorGetNextAssertion(legacy)",
	0x09: "authenticatorBioEnrollment",
	0x0A: "authenticatorCredentialManagement",
	0x0B: "authenticatorSelection",
	0x0C: "authenticatorLargeBlobs",
	0x0D: "authenticatorConfig",
}

var ctapErrorCodes = map[byte]string{
	0x00: "CTAP1_ERR_SUCCESS",
	0x01: "CTAP1_ERR_INVALID_COMMAND",
	0x02: "CTAP1_ERR_INVALID_PARAMETER",
	0x03: "CTAP1_ERR_INVALID_LENGTH",
	0x04: "CTAP1_ERR_INVALID_SEQ",
	0x05: "CTAP1_ERR_TIMEOUT",
	0x06: "CTAP1_ERR_CHANNEL_BUSY",
	0x0A: "CTAP1_ERR_LOCK_REQUIRED",
	0x0B: "CTAP1_ERR_INVALID_CHANNEL",
	0x11: "CTAP2_ERR_CBOR_UNEXPECTED_TYPE",
	0x12: "CTAP2_ERR_INVALID_CBOR",
	0x14: "CTAP2_ERR_MISSING_PARAMETER",
	0x15: "CTAP2_ERR_LIMIT_EXCEEDED",
	0x17: "CTAP2_ERR_UNSUPPORTED_EXTENSION",
	0x19: "CTAP2_ERR_CREDENTIAL_EXCLUDED",
	0x21: "CTAP2_ERR_PROCESSING",
	0x22: "CTAP2_ERR_INVALID_CREDENTIAL",
	0x23: "CTAP2_ERR_USER_ACTION_PENDING",
	0x24: "CTAP2_ERR_OPERATION_PENDING",
	0x25: "CTAP2_ERR_NO_OPERATIONS",
	0x26: "CTAP2_ERR_UNSUPPORTED_ALGORITHM",
	0x27: "CTAP2_ERR_OPERATION_DENIED",
	0x28: "CTAP2_ERR_KEY_STORE_FULL",
	0x29: "CTAP2_ERR_NOT_BUSY",
	0x2A: "CTAP2_ERR_NO_OPERATION_PENDING",
	0x2B: "CTAP2_ERR_UNSUPPORTED_OPTION",
	0x2C: "CTAP2_ERR_INVALID_OPTION",
	0x2D: "CTAP2_ERR_KEEPALIVE_CANCEL",
	0x2E: "CTAP2_ERR_NO_CREDENTIALS",
	0x2F: "CTAP2_ERR_USER_ACTION_TIMEOUT",
	0x30: "CTAP2_ERR_NOT_ALLOWED",
	0x31: "CTAP2_ERR_PIN_INVALID",
	0x32: "CTAP2_ERR_PIN_BLOCKED",
	0x33: "CTAP2_ERR_PIN_AUTH_INVALID",
	0x34: "CTAP2_ERR_PIN_AUTH_BLOCKED",
	0x35: "CTAP2_ERR_PIN_NOT_SET",
	0x36: "CTAP2_ERR_PIN_REQUIRED",
	0x37: "CTAP2_ERR_PIN_POLICY_VIOLATION",
	0x38: "CTAP2_ERR_PIN_TOKEN_EXPIRED",
	0x39: "CTAP2_ERR_REQUEST_TOO_LARGE",
	0x3A: "CTAP2_ERR_ACTION_TIMEOUT",
	0x3B: "CTAP2_ERR_UP_REQUIRED",
	0x3C: "CTAP2_ERR_UV_BLOCKED",
	0x3D: "CTAP2_ERR_INTEGRITY_FAILURE",
	0x3E: "CTAP2_ERR_INVALID_SUBCOMMAND",
	0x3F: "CTAP2_ERR_UV_INVALID",
	0x40: "CTAP2_ERR_UNAUTHORIZED_PERMISSION",
	0x7F: "CTAP1_ERR_OTHER",
}

var webauthnExtensions = map[string]string{
	"appid":                             "FIDO AppID (U2F compatibility) extension",
	"appidExclude":                      "Exclude credentials matching AppID",
	"txAuthSimple":                      "Transaction authorization (simple prompt)",
	"txAuthGeneric":                     "Transaction authorization (generic content)",
	"authnSel":                          "Authenticator selection extension",
	"exts":                              "Supported extensions enumeration",
	"uvi":                               "User verification index",
	"loc":                               "Location extension",
	"uvm":                               "User verification method",
	"credProtect":                       "Credential protection policy",
	"credBlob":                          "Opaque credential blob storage",
	"largeBlobKey":                      "Large blob key",
	"minPinLength":                      "Minimum PIN length",
	"hmac-secret":                       "HMAC secret extension (prf predecessor)",
	"prf":                               "Pseudo-random function extension",
	"payment":                           "Secure Payment Confirmation hints",
	"credentialProtectionPolicy":        "CredProtect policy (CTAP2)",
	"enforceCredentialProtectionPolicy": "Enforce credProtect",
	"credProps":                         "Credential properties (rk residancy)",
	"largeBlob":                         "Large blob read/write",
	"devicePubKey":                      "Device public key (backing keys)",
}

var getInfoOptions = map[string]string{
	"plat":                           "platform authenticator",
	"rk":                             "supports resident/discoverable keys",
	"clientPin":                      "supports client PIN",
	"up":                             "supports user presence",
	"uv":                             "supports built-in user verification",
	"pinUvAuthToken":                 "supports pinUvAuthToken",
	"noMcGaPermissionsWithClientPin": "PIN token limited permissions",
	"largeBlobs":                     "supports large blobs",
	"ep":                             "enterprise attestation",
	"bioEnroll":                      "biometric enrollment",
	"userVerificationMgmtPreview":    "UV management preview",
	"uvBioEnroll":                    "UV required for bio enroll",
	"uvAcfg":                         "UV required for authnr config",
	"credMgmt":                       "credential management",
	"credentialMgmtPreview":          "cred mgmt preview",
	"setMinPINLength":                "set minimum PIN length",
	"makeCredUvNotRqd":               "makeCred without UV",
	"alwaysUv":                       "always require UV",
}
