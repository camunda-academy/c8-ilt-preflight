package redact

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestScrub_MasksKnownSecrets guards streamed stdout: it must be scrubbed of
// secret material, since the file-writer refuse-to-emit guard doesn't cover
// the terminal. A server-reflected client secret (e.g. echoed in an OAuth
// error_description) must not survive into printed output.
func TestScrub_MasksKnownSecrets(t *testing.T) {
	s := Secrets{ClientSecret: "SUPER-SECRET-VALUE", AccessToken: "TOKEN-ABC-123"}

	in := "OAuth returned no valid access_token. Server said: bad secret SUPER-SECRET-VALUE for TOKEN-ABC-123"
	out := s.Scrub(in)

	if strings.Contains(out, "SUPER-SECRET-VALUE") {
		t.Error("Scrub left the client secret in the output")
	}
	if strings.Contains(out, "TOKEN-ABC-123") {
		t.Error("Scrub left the access token in the output")
	}
	if !strings.Contains(out, "****") {
		t.Error("Scrub should replace secrets with a mask")
	}
	if !strings.Contains(out, "OAuth returned no valid access_token") {
		t.Error("Scrub should leave non-secret text intact")
	}
}

// TestProxyPassword_CoveredBySelfCheckAndScrub guards that a proxy password
// is caught by ScanForLeak (refuse-to-emit on file writes) and masked by
// Scrub (stdout).
func TestProxyPassword_CoveredBySelfCheckAndScrub(t *testing.T) {
	s := Secrets{ProxyPassword: "pr0xy-pw"}
	if s.ScanForLeak("effective proxy http://user:pr0xy-pw@p:8080") == "" {
		t.Error("ScanForLeak should flag the proxy password")
	}
	if got := s.Scrub("proxy pr0xy-pw here"); strings.Contains(got, "pr0xy-pw") {
		t.Errorf("Scrub left the proxy password: %q", got)
	}
}

func TestScrub_EmptySecretsIsNoOp(t *testing.T) {
	s := Secrets{}
	in := "nothing secret here"
	if got := s.Scrub(in); got != in {
		t.Errorf("Scrub with no known secrets changed the text: %q", got)
	}
}

// TestScrub_DoesNotMaskShortEmptyToken guards against masking every empty
// string (strings.ReplaceAll with "" would insert masks everywhere).
func TestScrub_DoesNotMangleWhenOnlyOneSecretSet(t *testing.T) {
	s := Secrets{ClientSecret: "abc123def456"}
	out := s.Scrub("value abc123def456 end")
	if strings.Contains(out, "abc123def456") || !strings.Contains(out, "value") || !strings.Contains(out, "end") {
		t.Errorf("unexpected scrub result: %q", out)
	}
}

// A typo'd client id makes the OAuth server reflect it back in
// error_description; that text lands in a Stage.Detail which reaches BOTH
// stdout and the shareable result JSON, so it must be masked, not raw.
func TestScrub_MasksClientIDReflectedByServer(t *testing.T) {
	s := Secrets{ClientID: "abcd1234WXYZ"}
	reflected := "OAuth returned no valid access_token. Server said: client 'abcd1234WXYZ' not found"
	got := s.Scrub(reflected)
	if strings.Contains(got, "abcd1234WXYZ") {
		t.Fatalf("raw client id survived Scrub: %q", got)
	}
	if !strings.Contains(got, "abcd...WXYZ") {
		t.Fatalf("expected first4...last4 mask (diagnostically useful), got %q", got)
	}
}

// A client id is NOT a hard secret: it must be masked, never trigger the
// refuse-to-write guard (that would throw away the whole result over
// non-secret material).
func TestScanForLeak_ClientIDDoesNotBlockWriting(t *testing.T) {
	s := Secrets{ClientID: "abcd1234WXYZ", ClientSecret: "REAL-SECRET-VALUE"}
	if reason := s.ScanForLeak("mentions client abcd1234WXYZ only"); reason != "" {
		t.Fatalf("client id must not trip refuse-to-write, got %q", reason)
	}
	// ...but a real secret still must.
	if reason := s.ScanForLeak("oops REAL-SECRET-VALUE"); reason == "" {
		t.Fatal("client secret MUST still trip refuse-to-write")
	}
}

// Truncate is applied to server-controlled text that is often non-ASCII on a
// localized corporate proxy. A naive byte slice can split a multi-byte rune.
func TestTruncate_DoesNotSplitMultiByteRune(t *testing.T) {
	// Each 'ü' is 2 bytes, so a cut at an odd byte offset lands mid-rune.
	s := strings.Repeat("ü", 50)
	got := Truncate(s, 15)
	if !utf8.ValidString(got) {
		t.Fatalf("Truncate produced invalid UTF-8: %q", got)
	}
	if len(got) == 0 {
		t.Fatal("Truncate returned nothing")
	}
}

// TestMaskHomeDir covers the common case: a resolved binary path routinely
// runs through a per-user profile directory -- a pyenv/nvm install, a Windows
// Store App Execution Alias, a personal venv -- and that path is always in the
// result JSON, not just --verbose.
func TestMaskHomeDir(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{
			"windows store alias",
			`C:\Users\jsmith\AppData\Local\Microsoft\WindowsApps\python3.exe`,
			`C:\Users\<redacted-user>\AppData\Local\Microsoft\WindowsApps\python3.exe`,
		},
		{"windows jdk home", `C:\Users\jsmith\.jdks\jdk-21\bin\java.exe`, `C:\Users\<redacted-user>\.jdks\jdk-21\bin\java.exe`},
		{"macos", `/Users/jsmith/.pyenv/versions/3.11/bin/python`, `/Users/<redacted-user>/.pyenv/versions/3.11/bin/python`},
		{"linux", `/home/jsmith/.nvm/versions/node/v22/bin/node`, `/home/<redacted-user>/.nvm/versions/node/v22/bin/node`},
		{"wsl", `/mnt/c/Users/jsmith/venv/Scripts/python.exe`, `/mnt/c/Users/<redacted-user>/venv/Scripts/python.exe`},
		{"windows path escaped by %q", `"C:\\Users\\jsmith\\ca.pem"`, `"C:\\Users\\<redacted-user>\\ca.pem"`},
		{"lower-case windows path", `c:\users\jsmith\x`, `c:\users\<redacted-user>\x`},
		{"message continues after the name", `mkdir C:\Users\jsmith: Access is denied. Re-run with --out C:\temp`, `mkdir C:\Users\<redacted-user>: Access is denied. Re-run with --out C:\temp`},
		{"windows name with a space", `C:\Users\John Doe\x`, `C:\Users\<redacted-user>\x`},
		{"url path is not a home dir", `GET https://h.example/v2/users/search`, `GET https://h.example/v2/users/search`},
		{"no home dir segment", `C:\Program Files\dotnet\dotnet.exe`, `C:\Program Files\dotnet\dotnet.exe`},
		{"empty", "", ""},
	}
	for _, c := range cases {
		if got := MaskHomeDir(c.in); got != c.want {
			t.Errorf("%s: MaskHomeDir(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// TestMaskProxyValue guards the two properties that actually matter: presence
// of a proxy is never hidden (an empty input must stay empty, or "no proxy"
// becomes indistinguishable from "a proxy, hidden"), and a non-empty value
// never leaks any part of the real host/IP into the placeholder.
func TestMaskProxyValue(t *testing.T) {
	if got := MaskProxyValue(""); got != "" {
		t.Errorf(`MaskProxyValue("") = %q, want "" -- absence of a proxy must not be masked`, got)
	}
	for _, raw := range []string{
		"http://proxy.internal.corp:8080",
		"10.20.30.40:3128",
		"http=proxy:80;https=proxy:8080",
	} {
		got := MaskProxyValue(raw)
		if got == raw {
			t.Errorf("MaskProxyValue(%q) returned the value unchanged", raw)
		}
		if strings.Contains(got, "proxy.internal.corp") || strings.Contains(got, "10.20.30.40") {
			t.Errorf("MaskProxyValue(%q) = %q leaked part of the real value", raw, got)
		}
	}
}

// TestScanForLeak_CatchesJSONEscapedSecret closes a real gap: the scan runs
// against already-marshalled JSON, where encoding/json escapes " and \ and
// HTML-escapes & < >. A plaintext comparison therefore missed exactly the
// characters a user-chosen proxy or truststore password is most likely to
// contain, so the refuse-to-write guard would pass and the secret would be
// written into the file the tool tells people to share.
func TestScanForLeak_CatchesJSONEscapedSecret(t *testing.T) {
	for _, secret := range []string{`P@ss&w0rd`, `a<b>c`, `tok"en`, `back\slash`, `plainSecret123`} {
		s := Secrets{ProxyPassword: secret}
		marshalled, err := json.Marshal(map[string]string{"detail": "proxy said: " + secret})
		if err != nil {
			t.Fatal(err)
		}
		if reason := s.ScanForLeak(string(marshalled)); reason == "" {
			t.Errorf("secret %q survived the leak scan in marshalled JSON: %s", secret, marshalled)
		}
	}
}

// TestScrub_MasksJSONEscapedSecret is the same gap on the masking path: Scrub
// also runs over marshalled JSON, so it has to recognize the escaped form too
// or the raw value stays in the written file.
func TestScrub_MasksJSONEscapedSecret(t *testing.T) {
	secret := `P@ss&w0rd`
	s := Secrets{ProxyPassword: secret}
	marshalled, err := json.Marshal(map[string]string{"detail": "proxy said: " + secret})
	if err != nil {
		t.Fatal(err)
	}
	got := s.Scrub(string(marshalled))
	if strings.Contains(got, `P@ss&w0rd`) || strings.Contains(got, secret) {
		t.Errorf("Scrub left the secret in either form: %q", got)
	}
}

// TestScanForLeak_ProxyProseDoesNotSuppressOutput guards a remote
// denial-of-output: a bare match on the literal substring "Bearer " would trip
// on prose a hostile or merely chatty proxy can put in an error page. That text
// reaches a stage detail, and tripping the guard suppresses the ENTIRE result
// file — on exactly the broken-network run where the participant needs one.
func TestScanForLeak_ProxyProseDoesNotSuppressOutput(t *testing.T) {
	var s Secrets
	for _, prose := range []string{
		`Authorization must use the "Bearer " scheme`,
		`Bearer token required`,
		`bearer authentication is not enabled`,
	} {
		if reason := s.ScanForLeak(prose); reason != "" {
			t.Errorf("proxy prose %q suppressed the result file: %s", prose, reason)
		}
	}
	// A real token must still be caught.
	realToken := "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdefghij"
	if reason := s.ScanForLeak(realToken); reason == "" {
		t.Error("an actual bearer token was not detected")
	}
}

// A secret too short to tell apart from ordinary text still blocks the write,
// but must not be reported as a bug in the tool.
func TestScanForLeakShortSecret(t *testing.T) {
	short := Secrets{ProxyPassword: "pw"}.ScanForLeak("the path goes upward")
	if short == "" || LeakIsUnexpected(short) || !strings.Contains(short, "too short") {
		t.Errorf("short secret: %q", short)
	}
	long := Secrets{ProxyPassword: "Pr0xy-Pw9"}.ScanForLeak("auth Pr0xy-Pw9 failed")
	if !LeakIsUnexpected(long) {
		t.Errorf("a real leak must be reported as one: %q", long)
	}
}
