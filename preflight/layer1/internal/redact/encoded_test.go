package redact

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// A made-up token with the shape of a JWT: header {"alg":"HS256"}, payload
// {"sub":"test"}, a dummy signature.
const fakeJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"

func TestScanForLeakFindsURLEncodedSecret(t *testing.T) {
	const secret = "p@ss w/rd&x+1"
	s := Secrets{ClientSecret: secret}
	for _, form := range []string{url.QueryEscape(secret), url.PathEscape(secret)} {
		if s.ScanForLeak("POST body: client_secret="+form) == "" {
			t.Errorf("leak of URL-encoded secret %q not detected", form)
		}
	}
}

func TestScanForLeakFindsSecretInBasicCredential(t *testing.T) {
	s := Secrets{ProxyPassword: "Pr0xy-Pw9!"}
	header := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("jdoe:Pr0xy-Pw9!"))
	if reason := s.ScanForLeak("proxy said: 407, you sent " + header); !LeakIsUnexpected(reason) {
		t.Errorf("Basic-encoded proxy password not detected, reason %q", reason)
	}
}

func TestScanForLeakIgnoresBasicAuthProse(t *testing.T) {
	s := Secrets{ProxyPassword: "Pr0xy-Pw9!"}
	for _, text := range []string{
		"Basic authentication required",
		"proxy wants Basic realm=corp",
		"use basic auth only",
	} {
		if reason := s.ScanForLeak(text); reason != "" {
			t.Errorf("ScanForLeak(%q) = %q, want no leak", text, reason)
		}
	}
}

func TestScanForLeakFindsJWT(t *testing.T) {
	if reason := (Secrets{}).ScanForLeak(`{"detail":"token ` + fakeJWT + ` expired"}`); reason == "" {
		t.Error("JWT-shaped token not detected")
	}
}

func TestScanForLeakFindsEnvCredentials(t *testing.T) {
	s := Secrets{EnvCredentials: []string{"zeebe-secret-value"}}
	if reason := s.ScanForLeak("echo zeebe-secret-value"); !LeakIsUnexpected(reason) {
		t.Errorf("environment credential not detected, reason %q", reason)
	}
}

func TestScrubReplacesEncodedForms(t *testing.T) {
	const secret = "p@ss w/rd&x+1"
	s := Secrets{ClientSecret: secret, EnvCredentials: []string{"zeebe-secret-value"}}
	out := s.Scrub("a=" + url.QueryEscape(secret) + " b=" + url.PathEscape(secret) + " c=zeebe-secret-value")
	for _, bad := range []string{url.QueryEscape(secret), url.PathEscape(secret), "zeebe-secret-value"} {
		if strings.Contains(out, bad) {
			t.Errorf("Scrub left %q in %q", bad, out)
		}
	}
}

func TestRedactCredentialTokens(t *testing.T) {
	basic := base64.StdEncoding.EncodeToString([]byte("someone:hunter2"))
	got := RedactCredentialTokens("Authorization: Basic " + basic + " and token " + fakeJWT + ".")
	if strings.Contains(got, basic) || strings.Contains(got, fakeJWT) {
		t.Errorf("credentials left in %q", got)
	}
	if !strings.Contains(got, "Authorization: Basic <redacted>") {
		t.Errorf("Basic scheme should stay readable, got %q", got)
	}
	for _, keep := range []string{
		"Basic authentication required",
		"Basic realm=corp",
		"basic setup done",
	} {
		if out := RedactCredentialTokens(keep); out != keep {
			t.Errorf("RedactCredentialTokens(%q) = %q, want unchanged", keep, out)
		}
	}
}

func TestMaskHomeDirRedirectedProfiles(t *testing.T) {
	for _, in := range []string{
		`D:\Profiles\jdoe\AppData\Local\Programs\Python\python.exe`,
		`\fileserver\profiles$\jdoe\bin\java.exe`,
		`C:\Documents and Settings\jdoe\node.exe`,
	} {
		if out := MaskHomeDir(in); strings.Contains(out, "jdoe") {
			t.Errorf("MaskHomeDir(%q) = %q, user name left", in, out)
		}
	}
	// A path segment that only starts like one stays untouched.
	if in := `C:\ProfilesArchive\data`; MaskHomeDir(in) != in {
		t.Errorf("MaskHomeDir(%q) changed it to %q", in, MaskHomeDir(in))
	}
}
