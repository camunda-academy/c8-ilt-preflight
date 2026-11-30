package config

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testHost = "https://bru-2.api.camunda.io/11111111-2222-3333-4444-555555555555"

func mustParse(t *testing.T, argv ...string) *Config {
	t.Helper()
	clearProxyEnv(t)
	cfg, err := Parse(argv)
	if err != nil {
		t.Fatalf("Parse(%q): %v", argv, err)
	}
	return cfg
}

func TestCommandLineRemovesSecretsInEveryNotation(t *testing.T) {
	const secret = `S3cr3t&"v@lue`
	const tsPass = "truststore-pw"
	ts := filepath.Join(t.TempDir(), "ts.jks")
	if err := os.WriteFile(ts, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{
		{"--host", testHost, "--client-secret", secret, "--java-truststore", ts, "--java-truststore-password", tsPass},
		{"--host=" + testHost, "--client-secret=" + secret, "--java-truststore=" + ts, "--java-truststore-password=" + tsPass},
		{"-host", testHost, "-client-secret", secret, "-java-truststore", ts, "-java-truststore-password", tsPass},
	} {
		got := mustParse(t, argv...).CommandLine("preflight")
		if strings.Contains(got, "S3cr3t") || strings.Contains(got, tsPass) {
			t.Errorf("secret survived in %q", got)
		}
		if strings.Count(got, redactedValue) != 2 {
			t.Errorf("want both secret flags shown as %s, got %q", redactedValue, got)
		}
	}
}

func TestCommandLineMasksClientID(t *testing.T) {
	got := mustParse(t, "--host", testHost, "--client-id", "abcdefghijklmnop").CommandLine("preflight")
	if strings.Contains(got, "abcdefghijklmnop") || !strings.Contains(got, "abcd...mnop") {
		t.Errorf("client id not masked: %q", got)
	}
}

func TestCommandLineProxy(t *testing.T) {
	const proxy = "http://jdoe:p@ss:w&rd@proxy.corp.example:3128"
	tests := []struct {
		name     string
		argv     []string
		want     string
		mustMiss []string
	}{
		{"masked by default", []string{"--host", testHost, "--proxy", proxy},
			`--proxy "http://<credentials>@<hidden>:3128"`, []string{"jdoe", "p@ss", "w&rd", "proxy.corp"}},
		{"host shown with --unmasked-hostnames", []string{"--host", testHost, "--unmasked-hostnames", "--proxy=" + proxy},
			`"--proxy=http://<credentials>@proxy.corp.example:3128"`, []string{"jdoe", "p@ss", "w&rd"}},
		{"no credentials", []string{"--host", testHost, "--proxy", "http://proxy.corp.example:8080"},
			`--proxy "http://<hidden>:8080"`, []string{"proxy.corp"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := mustParse(t, tc.argv...).CommandLine("preflight")
			if !strings.Contains(got, tc.want) {
				t.Errorf("want %q in %q", tc.want, got)
			}
			for _, m := range tc.mustMiss {
				if strings.Contains(got, m) {
					t.Errorf("%q leaked in %q", m, got)
				}
			}
		})
	}
}

func TestCommandLineRedactsURLCredentialsAndHomeDirs(t *testing.T) {
	got := mustParse(t, "--host", testHost, "--stacks", "java",
		"--maven-mirror", "https://builduser:mirrorpass@nexus.corp.example/repository/maven/",
		"--trust-ca", `C:\Users\jdoe\Desktop\proxy-ca.pem`,
		"--java-home", "/home/jdoe/jdk-21",
		"--node-bin", "/Users/jdoe/.nvm/versions/node/v24/bin/node",
	).CommandLine(`C:\Users\jdoe\Downloads\preflight-windows-amd64\preflight-windows-amd64.exe`)
	for _, leak := range []string{"builduser", "mirrorpass", "jdoe"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q leaked in %q", leak, got)
		}
	}
	for _, want := range []string{
		"https://<credentials>@nexus.corp.example/repository/maven/",
		`C:\Users\<redacted-user>\Desktop\proxy-ca.pem`,
		"/home/<redacted-user>/jdk-21",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
	if !strings.HasPrefix(got, "preflight-windows-amd64.exe ") {
		t.Errorf("program should be reduced to its file name: %q", got)
	}
}

func TestCommandLineBoolFlagsDoNotSwallowNextArgument(t *testing.T) {
	got := mustParse(t, "--verbose", "--host", testHost, "--maven-depcheck", "--stacks", "java,typescript").CommandLine("preflight")
	want := "preflight --verbose --host " + testHost + " --maven-depcheck --stacks java,typescript"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestCommandLineKeepsOrdinaryValues(t *testing.T) {
	got := mustParse(t, "--host", testHost, "--training-group", "TG-EXAMPLE-01", "--stacks", "java").CommandLine("./preflight")
	want := "preflight --host " + testHost + " --training-group TG-EXAMPLE-01 --stacks java"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestRedactArgsDropsUnknownFlags(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.String("host", "", "")
	got := redactArgs(fs, []string{"--not-a-flag=secret", "--host", testHost}, false)
	if got[0] != redactedArgument || strings.Contains(strings.Join(got, " "), "secret") {
		t.Errorf("unknown flag should be dropped entirely, got %q", got)
	}
}

func TestRedactProxyURLFailsClosed(t *testing.T) {
	for _, v := range []string{"jdoe:secret@proxy.corp.example:3128", "proxy.corp.example:3128", "::not a url::"} {
		if got := redactProxyURL(v, true); got != redactedValue {
			t.Errorf("redactProxyURL(%q) = %q, want %q", v, got, redactedValue)
		}
	}
}

func TestCensorMessage(t *testing.T) {
	clearProxyEnv(t)
	tests := []struct {
		name     string
		argv     []string
		msg      string
		mustMiss []string
		want     string // exact result; empty = only check mustMiss
	}{
		{"schemeless proxy in a config error",
			[]string{"--proxy", "jdoe:secret@proxy.corp.example:3128"},
			`config error: --proxy "jdoe:secret@proxy.corp.example:3128" has scheme "jdoe", which this tool does not support`,
			[]string{"jdoe", "secret", "proxy.corp"}, ""},
		{"secret starting with a dash, quoted with %q",
			[]string{"--client-secret", `-pa"ss`},
			`config error: bad value "-pa\"ss"`,
			[]string{"-pa", `pa\"ss`}, ""},
		{"percent-encoded proxy password, decoded in the message",
			[]string{"--proxy=http://jdoe:p%40ss%3Aw%26rd@proxy.corp.example:3128"},
			`proxy refused: user jdoe password p@ss:w&rd host proxy.corp.example`,
			[]string{"jdoe", "p@ss", "w&rd", "proxy.corp"}, ""},
		{"home directory path, raw and quoted with %q",
			[]string{"--trust-ca", `C:\Users\jdoe\ca.pem`},
			`could not read CAMUNDA_MTLS_CA_PATH "C:\\Users\\jdoe\\ca.pem": open C:\Users\jdoe\ca.pem: not found`,
			[]string{"jdoe"},
			`could not read CAMUNDA_MTLS_CA_PATH "C:\\Users\\<redacted-user>\\ca.pem": open C:\Users\<redacted-user>\ca.pem: not found`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := CensorMessage(tc.msg, tc.argv)
			if tc.want != "" && got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
			for _, m := range tc.mustMiss {
				if strings.Contains(got, m) {
					t.Errorf("%q leaked in %q", m, got)
				}
			}
		})
	}
}

func TestCensorMessageUsesEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://envuser:envpass@envproxy.corp.example:8080")
	t.Setenv("CAMUNDA_CLIENT_SECRET", "env-client-secret")
	got := CensorMessage("envuser envpass envproxy.corp.example env-client-secret", nil)
	for _, m := range []string{"envuser", "envpass", "envproxy", "env-client-secret"} {
		if strings.Contains(got, m) {
			t.Errorf("%q leaked in %q", m, got)
		}
	}
}

func TestCensorMessageKeepsProxyHostWhenUnmasked(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	got := CensorMessage("host proxy.corp.example", []string{"--unmasked-hostnames", "--proxy", "http://proxy.corp.example:8080"})
	if !strings.Contains(got, "proxy.corp.example") {
		t.Errorf("host should stay visible with --unmasked-hostnames: %q", got)
	}
}

func TestRedactGenericURLCredentialsAndTokens(t *testing.T) {
	tests := []struct{ in, want string }{
		// The password ends at the first '/', as in a real URL; a raw '/' in a
		// known password is covered by Censor's exact-value replacement.
		{"https://nexus.corp.example:8443/repository/npm/@camunda8/x", "https://nexus.corp.example:8443/repository/npm/@camunda8/x"},
		{"https://h.example/a?keyword=x&designation=y", "https://h.example/a?keyword=x&designation=y"},
		{"-Djavax.net.ssl.trustStorePassword=changeme -Dfoo=bar", "-Djavax.net.ssl.trustStorePassword=<redacted> -Dfoo=bar"},
		{"http://u:p@ss@proxy.corp.example:3128", "http://<credentials>@proxy.corp.example:3128"},
		{"https://user@nexus.corp.example/x", "https://<credentials>@nexus.corp.example/x"},
		{"https://nexus.corp.example/repo?apikey=SECRET&x=1", "https://nexus.corp.example/repo?apikey=<redacted>&x=1"},
		{"https://h.example/a?access_token=abc.def", "https://h.example/a?access_token=<redacted>"},
		// An '@' in a path is not userinfo.
		{"https://registry.npmjs.org/@camunda8/orchestration-cluster-api", "https://registry.npmjs.org/@camunda8/orchestration-cluster-api"},
	}
	for _, tc := range tests {
		if got := redactGeneric(tc.in); got != tc.want {
			t.Errorf("redactGeneric(%q)\n got  %q\n want %q", tc.in, got, tc.want)
		}
	}
}

func TestCensorHidesProxyHostAsWholeName(t *testing.T) {
	clearProxyEnv(t)
	c := NewCensor([]string{"--proxy", "http://proxy.corp.example:3128"})
	c.AddHosts("10.1.2.3")
	got := c.Text("dial tcp 10.1.2.3:3128 via proxy proxy.corp.example; other host 110.1.2.30 and myproxy.corp.example")
	want := "dial tcp <hidden>:3128 via proxy <hidden>; other host 110.1.2.30 and myproxy.corp.example"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestCensorKeepsGenericProxyNames(t *testing.T) {
	clearProxyEnv(t)
	got := NewCensor([]string{"--proxy", "http://proxy:3128"}).Text("could not reach proxy proxy:3128")
	if got != "could not reach proxy proxy:3128" {
		t.Errorf("a bare \"proxy\" host must not garble the message: %q", got)
	}
}

func TestCensorExtraProxiesAndUnmasked(t *testing.T) {
	clearProxyEnv(t)
	got := NewCensor(nil, "sysproxy.corp.example:8080", "http://wpad.corp.example/proxy.pac").Text("via sysproxy.corp.example and wpad.corp.example")
	if got != "via <hidden> and <hidden>" {
		t.Errorf("system proxy hosts not hidden: %q", got)
	}
	c := NewCensor([]string{"--unmasked-hostnames"}, "sysproxy.corp.example:8080")
	c.AddHosts("10.1.2.3")
	if got := c.Text("sysproxy.corp.example 10.1.2.3"); got != "sysproxy.corp.example 10.1.2.3" {
		t.Errorf("--unmasked-hostnames must keep hosts: %q", got)
	}
}

func TestCensorMessageFlagSyntaxError(t *testing.T) {
	clearProxyEnv(t)
	argv := []string{"---client-secret=S3cretVal"}
	if got := CensorMessage("bad flag syntax: ---client-secret=S3cretVal", argv); strings.Contains(got, "S3cretVal") {
		t.Errorf("secret survived: %q", got)
	}
}

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, env := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "CAMUNDA_CLIENT_SECRET",
		"CAMUNDA_JAVA_TRUSTSTORE_PASSWORD", "CAMUNDA_MAVEN_MIRROR", "CAMUNDA_CLIENT_ID",
		"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "MAVEN_OPTS",
		"CAMUNDA_OAUTH_URL", "CAMUNDA_REST_ADDRESS", "CAMUNDA_REGION", "CAMUNDA_CLUSTER_ID",
		"CAMUNDA_MTLS_CA_PATH", "CAMUNDA_JAVA_TRUSTSTORE", "CAMUNDA_MAVEN_SETTINGS"} {
		t.Setenv(env, "")
	}
}

func TestCensorUsesJVMProxyOptions(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("_JAVA_OPTIONS", "")
	t.Setenv("JDK_JAVA_OPTIONS", "")
	t.Setenv("MAVEN_OPTS", "")
	t.Setenv("JAVA_TOOL_OPTIONS", `-Xmx1g -Dhttps.proxyHost=jproxy.corp.example -Dhttps.proxyUser=jvmuser -Dhttps.proxyPassword="hunter2 xyz" -DsocksProxyHost=socks.corp.example`)
	got := NewCensor(nil).Text(`UnknownHostException (jproxy.corp.example) user jvmuser pass hunter2 xyz via socks.corp.example`)
	for _, leak := range []string{"jproxy", "jvmuser", "hunter2", "socks.corp"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q leaked in %q", leak, got)
		}
	}
}

func TestCensorKnownPasswordWithSlash(t *testing.T) {
	clearProxyEnv(t)
	got := NewCensor([]string{"--proxy", "http://deploy:Ab/c+tok@proxy.corp.example:3128"}).Text(
		`could not parse --proxy "http://deploy:Ab/c+tok@proxy.corp.example:3128"`)
	for _, leak := range []string{"Ab/c", "c+tok", "proxy.corp"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q leaked in %q", leak, got)
		}
	}
}

// A user name is replaced only where it stands on its own; a password is
// replaced anywhere.
func TestCensorUserNameIsWholeWordOnly(t *testing.T) {
	clearProxyEnv(t)
	got := NewCensor([]string{"--proxy", "http://camunda:Pr0xy-Pw9@proxy.corp.example:3128"}).Text(
		"user camunda reached bru-2.api.camunda.io with Pr0xy-Pw9")
	if got != "user <redacted> reached bru-2.api.camunda.io with <redacted>" {
		t.Errorf("got %q", got)
	}
}

func TestCensorUnmaskedHostnamesFalse(t *testing.T) {
	clearProxyEnv(t)
	got := NewCensor([]string{"--unmasked-hostnames=false", "--proxy", "http://proxy.corp.example:3128"}).Text("via proxy.corp.example")
	if got != "via <hidden>" {
		t.Errorf("--unmasked-hostnames=false must keep hosts hidden: %q", got)
	}
}

func TestCensorIgnoresLoopback(t *testing.T) {
	clearProxyEnv(t)
	c := NewCensor([]string{"--proxy", "http://localhost:3128"})
	c.AddHosts("127.0.0.1", "::1")
	if got := c.Text("dial tcp 127.0.0.1:3128 via localhost"); got != "dial tcp 127.0.0.1:3128 via localhost" {
		t.Errorf("loopback must not be hidden: %q", got)
	}
}

func TestCensorHidesAliasEnvCredentials(t *testing.T) {
	t.Setenv("ZEEBE_CLIENT_SECRET", "zeebe-secret-value")
	t.Setenv("ZEEBE_CLIENT_ID", "zeebe-client-id-1234567")
	t.Setenv("CAMUNDA_BASIC_AUTH_USERNAME", "svc-preflight")
	got := NewCensor(nil).Text("auth failed for svc-preflight with zeebe-client-id-1234567 / zeebe-secret-value")
	for _, bad := range []string{"zeebe-secret-value", "zeebe-client-id-1234567", "svc-preflight"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q left in %q", bad, got)
		}
	}
	if got := EnvAliasSecrets(); len(got) != 1 || got[0] != "zeebe-secret-value" {
		t.Errorf("EnvAliasSecrets() = %q", got)
	}
}

func TestCensorHidesURLEncodedSecret(t *testing.T) {
	const secret = "a b/c&d+1"
	got := NewCensor([]string{"--client-secret", secret}).Text("body: client_secret=a+b%2Fc%26d%2B1 path: a%20b%2Fc&d+1")
	if strings.Contains(got, "a+b%2Fc%26d%2B1") || strings.Contains(got, "a%20b%2Fc&d+1") {
		t.Errorf("URL-encoded secret left in %q", got)
	}
}

func TestCensorRedactsCredentialTokens(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"
	got := NewCensor(nil).Text("proxy echoed Proxy-Authorization: Basic c29tZW9uZTpodW50ZXIy, SDK said token " + jwt)
	if strings.Contains(got, "c29tZW9uZTpodW50ZXIy") || strings.Contains(got, jwt) {
		t.Errorf("credential tokens left in %q", got)
	}
}

func TestCensorHidesLocalUserName(t *testing.T) {
	t.Setenv("USERNAME", `CORP\jdoe-tester`)
	t.Setenv("USER", "")
	t.Setenv("LOGNAME", "")
	got := NewCensor(nil).Text(`binary D:\Data\jdoe-tester\jdk\bin\java.exe, account CORP\jdoe-tester, mail jdoe-tester@company.example`)
	if strings.Contains(got, "jdoe-tester") {
		t.Errorf("local user name left in %q", got)
	}
}

func TestCensorKeepsGenericLocalUserName(t *testing.T) {
	t.Setenv("USERNAME", "training")
	t.Setenv("USER", "")
	t.Setenv("LOGNAME", "")
	const msg = "send the result file to your training contact"
	if got := NewCensor(nil).Text(msg); got != msg {
		t.Errorf("generic account name garbled the message: %q", got)
	}
}
