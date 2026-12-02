package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OFIDO verifies and audits WebAuthn / FIDO2 (passkey and security-key) ceremonies, the way a relying party (your website's server) should. It decodes the attestationObject, clientDataJSON and authenticatorData and checks origin, RP ID hash, challenge, user-presence / user-verification flags and sign counter. It verifies the signature with real cryptography (ES256, RS256, EdDSA ...) and checks attestation formats (packed, tpm, android-key, apple, fido-u2f, none) against trust roots and the FIDO Metadata Service.",
	"It can also audit your server's registration / login options, a database export of stored credentials and a key's getInfo. It can generate signed test ceremonies (good and malicious) to test your own server.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Set your expected origin and RP ID once with [4] Policy. The menu header shows the current origin, and every later verification is checked against it. Most inputs accept a file path, hex or base64. [H] opens this help, [0] or a blank line quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Verify a response JSON: give a file with the PublicKeyCredential JSON the browser sent (registration or login). For a login, also give the stored credential key or the earlier registration JSON so the signature can be checked (blank = skip the signature)."},
	{"2", "Verify a registration: give the attestationObject and, optionally, the clientDataJSON. Shows the new credential, its attestation format and trust result, the device model (AAGUID) and findings."},
	{"3", "Verify a login: give authenticatorData, clientDataJSON, the signature, the stored public key (or registration JSON) and the stored signCount (blank = 0). A counter that does not increase hints at a cloned key."},
	{"4", "Policy: set the expected origin, RP ID, expected challenge, whether user verification is required, whether synced passkeys are rejected, and attestation trust roots (PEM). Blank keeps a value, - clears it."},
	{"5", "Audit RP options: give your server's creation / request options JSON and, optionally, the site origin. Flags weak settings (short challenge, wrong rpId, no UV ...)."},
	{"6", "Audit credential store: give a CSV / JSON export of stored credentials. Flags weak algorithms, counter problems, duplicates and revoked models."},
	{"7", "Analyse getInfo: give a CTAP2 getInfo response (blank = demo key) to see what that security key supports and can enforce."},
	{"8", "Generate RP test vectors: choose an output folder (blank = ofido-vectors) and your site origin. Writes signed good ceremonies and malicious ones (wrong origin, replayed challenge ...) that your server must reject."},
	{"9", "Decode CBOR: give CBOR as a file, hex or base64. Prints it in readable diagnostic notation."},
	{"10", "Parse a COSE key: give a COSE / PEM key, attestation object or registration JSON. Shows key type, algorithm, curve and whether it is usable."},
	{"11", "Look up an AAGUID: enter an AAGUID to see the authenticator model (built-in list, or the MDS from [12])."},
	{"12", "Load FIDO MDS blob: load a downloaded FIDO Metadata Service blob for models, attestation roots and status reports such as revoked or compromised devices."},
	{"13", "Reference: choose a topic: flags, formats, algs, ctap, extensions, getinfo, aaguids or flow."},
	{"14", "Export last report: choose txt, md, json, csv or sarif and an output file (blank = print to screen)."},
	{"15", "Run demo: a registration, a good login and a phished login (wrong origin) are verified."},
	{"16", "Self-test: real keys, every attestation format, and fuzzing."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Origin must match exactly: https://example.com is not https://www.example.com and not http://example.com."},
	{"*", "Copy the response JSON from your browser's dev tools (Network tab) or log it on your server, then use [1]."},
	{"*", "The MDS blob is free to download from fidoalliance.org (mds3.fidoalliance.org)."},
}

func owlHelpCLI() { usage() }
