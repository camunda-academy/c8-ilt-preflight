package config

import (
	"flag"
	"net"
	"net/url"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"

	"c8preflight/internal/redact"
)

// The run's own command line is recorded in the result file so whoever reads
// it can see exactly which flags produced it. That file is sent to a third
// party by design, so every argument is censored before it is stored:
//
//   - values of secret flags are replaced outright,
//   - the client ID is masked like everywhere else in the output,
//   - credentials embedded in any URL are removed,
//   - the proxy host is hidden unless --unmasked-hostnames was given (the
//     same rule the result applies to the detected proxy),
//   - the username segment of home-directory paths is masked,
//   - the program path is reduced to its file name.
//
// The leak self-check in report.WriteResultJSON remains the backstop.

const (
	redactedValue    = "<redacted>"
	redactedCreds    = "<credentials>"
	hiddenProxyHost  = "<hidden>"
	redactedArgument = "<redacted-argument>"
)

// aliasSecretEnvNames are the other names a Camunda client secret or password
// goes by: older SDK conventions (ZEEBE_*), the basic-auth pairs and the
// Console API client. The tool itself never reads them, but they reach the
// probes in full mode and are what a credentials download often exports, so a
// probe or SDK echoing one back must still be caught.
var aliasSecretEnvNames = []string{
	"CAMUNDA_CLIENT_AUTH_CLIENTSECRET", "ZEEBE_CLIENT_SECRET",
	"CAMUNDA_BASIC_AUTH_PASSWORD", "CAMUNDA_CLIENT_AUTH_PASSWORD",
	"CAMUNDA_CONSOLE_CLIENT_SECRET",
}

// aliasIDEnvNames are the matching client-ID and user-name names, masked like
// the client ID.
var aliasIDEnvNames = []string{
	"CAMUNDA_CLIENT_AUTH_CLIENTID", "ZEEBE_CLIENT_ID", "CAMUNDA_CONSOLE_CLIENT_ID",
}

// aliasUserEnvNames are basic-auth user names, hidden where they stand alone.
var aliasUserEnvNames = []string{"CAMUNDA_BASIC_AUTH_USERNAME", "CAMUNDA_CLIENT_AUTH_USERNAME"}

// EnvAliasSecrets returns the non-empty values of aliasSecretEnvNames, for the
// leak self-check.
func EnvAliasSecrets() []string {
	var out []string
	for _, name := range aliasSecretEnvNames {
		if v := os.Getenv(name); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// secretFlags have values that must never be recorded, in any form.
var secretFlags = map[string]bool{
	"client-secret":            true,
	"java-truststore-password": true,
}

// urlCredsPattern matches the userinfo part of a URL: scheme://user[:pass]@.
// The userinfo ends at the last '@' before the first '/', so an unencoded '@'
// inside a password is covered, while an '@' in a path
// (https://nexus:8443/repository/npm/@scope/...) is not mistaken for one.
// Credentials this tool was given are also replaced as exact values (see
// Censor), which covers the rare password containing an unencoded '/'.
var urlCredsPattern = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^\s"'<>/@]*(?:@[^\s"'<>/@]*)*@`)

// urlSecretParamPattern matches query parameters that commonly carry a
// credential (?apikey=..., &access_token=..., &password=...): a name ending in
// one of the keywords, or with the keyword as a separated part. "keyword=" or
// "designation=" are left alone.
var urlSecretParamPattern = regexp.MustCompile(`(?i)([?&][A-Za-z0-9_.-]*(?:token|key|secret|password|passwd|pwd|auth|signature|sig)(?:[_.-][A-Za-z0-9_.-]*)?=)[^&#\s"'<>]+`)

// jvmSecretOptionPattern matches JVM system properties that carry a secret
// (-Djavax.net.ssl.trustStorePassword=..., -Djava.net.socks.password=...),
// which the JVM echoes in its "Picked up JAVA_TOOL_OPTIONS" notice.
var jvmSecretOptionPattern = regexp.MustCompile(`(-D[A-Za-z0-9_.-]*(?i:password|passwd|secret|token)[A-Za-z0-9_.-]*=)("[^"]*"|[^\s"]+)`)

// jvmProxyOptionPattern matches JVM proxy system properties
// (-Dhttps.proxyHost=..., -Dhttp.proxyUser=..., -DsocksProxyHost=...).
var jvmProxyOptionPattern = regexp.MustCompile(`-D(?:https?\.|ftp\.)?(?:socks)?(?i:proxy)(Host|User|Password)=("[^"]*"|\S+)`)

// redactArgs returns argv with every value censored as described above. fs
// must be the flag set argv was parsed with, so that boolean flags (which take
// no separate value) are told apart from flags whose value is the next token.
func redactArgs(fs *flag.FlagSet, argv []string, unmaskedHostnames bool) []string {
	out := make([]string, 0, len(argv))
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if tok == "--" {
			// Parse rejects anything after "--", so this is defensive: the
			// values can't be classified, so none of them is recorded.
			out = append(out, tok)
			for range argv[i+1:] {
				out = append(out, redactedArgument)
			}
			break
		}
		if len(tok) < 2 || tok[0] != '-' {
			out = append(out, redactGeneric(tok))
			continue
		}
		dashes := "-"
		if strings.HasPrefix(tok, "--") {
			dashes = "--"
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(tok, dashes), "=")
		f := fs.Lookup(name)
		if f == nil {
			// Not a flag this tool defines (Parse would have rejected it, so
			// this is defensive). Its value can't be classified -- drop it.
			out = append(out, redactedArgument)
			continue
		}
		if hasValue {
			out = append(out, dashes+name+"="+redactFlagValue(name, value, unmaskedHostnames))
			continue
		}
		out = append(out, tok)
		if isBoolFlag(f) {
			continue
		}
		if i+1 < len(argv) {
			i++
			out = append(out, redactFlagValue(name, argv[i], unmaskedHostnames))
		}
	}
	return out
}

func isBoolFlag(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

func redactFlagValue(name, value string, unmaskedHostnames bool) string {
	switch {
	case secretFlags[name]:
		return redactedValue
	case name == "client-id":
		return redact.MaskID(value)
	case name == "proxy":
		return redactProxyURL(value, unmaskedHostnames)
	default:
		return redactGeneric(value)
	}
}

// redactGeneric removes URL credentials, credential-like query parameters,
// Basic credentials, JWT-shaped tokens and home-directory usernames.
func redactGeneric(s string) string {
	s = urlCredsPattern.ReplaceAllString(s, "${1}"+redactedCreds+"@")
	s = urlSecretParamPattern.ReplaceAllString(s, "${1}"+redactedValue)
	s = jvmSecretOptionPattern.ReplaceAllString(s, "${1}"+redactedValue)
	s = redact.RedactCredentialTokens(s)
	return redact.MaskHomeDir(s)
}

// redactProxyURL keeps the scheme and port (useful for diagnosis), removes
// credentials, and hides the host unless unmaskedHostnames. Anything that
// doesn't parse as scheme://host[:port] is hidden entirely -- failing closed,
// since a proxy value without a scheme ("user:pass@host:port") would
// otherwise slip past the URL-credentials pattern.
func redactProxyURL(value string, unmaskedHostnames bool) string {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return redactedValue
	}
	creds := ""
	if u.User != nil {
		creds = redactedCreds + "@"
	}
	host := hiddenProxyHost
	if unmaskedHostnames {
		host = u.Hostname()
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return u.Scheme + "://" + creds + host
}

// Censor removes from free text the same material the recorded command line
// hides: secret flag values and their environment variables, proxy and URL
// credentials, the proxy host unless --unmasked-hostnames was given, and the
// username segment of home-directory paths. It is applied to console errors
// and warnings (participants share those too) and to every stage and probe
// detail before it is printed or stored, since that text can quote paths,
// URLs and runtime output. It works from the raw arguments and environment
// because it is also needed when Parse fails.
type Censor struct {
	secrets    []string
	users      []string
	hosts      []string
	ids        []string
	localUsers []string
	unmasked   bool
}

// NewCensor builds a Censor for argv. extraProxies are further proxy settings
// whose host and credentials must be hidden as well (the OS-configured proxy,
// which is not visible in argv or the environment).
func NewCensor(argv []string, extraProxies ...string) *Censor {
	vals := rawFlagValues(argv)
	c := &Censor{unmasked: flagIsTrue(vals["unmasked-hostnames"])}
	for _, name := range []string{"client-secret", "java-truststore-password"} {
		c.secrets = append(c.secrets, vals[name]...)
	}
	c.secrets = append(c.secrets, os.Getenv("CAMUNDA_CLIENT_SECRET"), os.Getenv("CAMUNDA_JAVA_TRUSTSTORE_PASSWORD"))
	c.secrets = append(c.secrets, EnvAliasSecrets()...)
	for _, name := range aliasUserEnvNames {
		if v := os.Getenv(name); v != "" {
			c.users = append(c.users, v)
		}
	}
	c.localUsers = localUserNames()

	proxies := append([]string{}, vals["proxy"]...)
	for _, env := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		proxies = append(proxies, os.Getenv(env))
	}
	proxies = append(proxies, extraProxies...)
	for _, p := range proxies {
		c.addUserinfo(p)
		c.AddHosts(hostOf(p))
	}
	for _, m := range append(vals["maven-mirror"], os.Getenv("CAMUNDA_MAVEN_MIRROR")) {
		c.addUserinfo(m)
	}
	// A JVM can be given its proxy through options variables instead, and Java
	// reports that host in its own errors.
	for _, env := range []string{"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "MAVEN_OPTS"} {
		for _, m := range jvmProxyOptionPattern.FindAllStringSubmatch(os.Getenv(env), -1) {
			v := strings.Trim(m[2], `"`)
			switch m[1] {
			case "Host":
				c.AddHosts(v)
			case "User":
				c.users = append(c.users, v)
			default:
				c.secrets = append(c.secrets, v)
			}
		}
	}
	ids := append(vals["client-id"], os.Getenv("CAMUNDA_CLIENT_ID"))
	for _, name := range aliasIDEnvNames {
		ids = append(ids, os.Getenv(name))
	}
	for _, id := range ids {
		if id != "" {
			c.ids = append(c.ids, id)
		}
	}
	return c
}

// AddHosts adds proxy hosts (or their resolved addresses) to hide. It does
// nothing when --unmasked-hostnames was given.
func (c *Censor) AddHosts(hosts ...string) {
	if c.unmasked {
		return
	}
	for _, h := range hosts {
		// "localhost", a loopback address and a bare "proxy" identify nothing,
		// and replacing them would garble messages that mention them.
		if ip := net.ParseIP(h); len(h) < 3 || (ip != nil && ip.IsLoopback()) ||
			strings.EqualFold(h, "localhost") || strings.EqualFold(h, "proxy") {
			continue
		}
		c.hosts = append(c.hosts, h)
	}
}

// addUserinfo records the credentials in a URL-like value: the password (and
// the whole userinfo) as secrets, replaced wherever they occur, and the user
// name as a name, replaced only where it stands on its own -- a proxy account
// called "camunda" must not turn every "api.camunda.io" into a placeholder.
func (c *Censor) addUserinfo(v string) {
	users, secrets := userinfoParts(v)
	c.users = append(c.users, users...)
	c.secrets = append(c.secrets, secrets...)
}

// flagIsTrue reports whether a boolean flag's raw values switch it on: given
// without a value, or with one that Go's flag parser reads as true.
func flagIsTrue(vals []string) bool {
	if vals == nil {
		return false
	}
	if len(vals) == 0 {
		return true
	}
	b, err := strconv.ParseBool(vals[len(vals)-1])
	return err == nil && b
}

// Text returns s with everything the Censor knows about removed.
func (c *Censor) Text(s string) string {
	for _, v := range c.secrets {
		s = replaceValue(s, v, redactedValue)
	}
	for _, u := range c.users {
		if len(u) >= 3 {
			s = replaceWhole(s, u, redactedValue)
		}
	}
	for _, h := range c.hosts {
		s = replaceWhole(s, h, hiddenProxyHost)
	}
	for _, id := range c.ids {
		s = strings.ReplaceAll(s, id, redact.MaskID(id))
	}
	s = redactGeneric(s)
	// After the home-directory pattern, so a path it already handled keeps its
	// usual placeholder; this catches the name everywhere else -- a redirected
	// profile folder, DOMAIN\name, name@company.example.
	for _, u := range c.localUsers {
		s = replaceWhole(s, u, "<redacted-user>")
	}
	return s
}

// genericAccountNames are login names that identify nobody and occur in
// ordinary output as words, so hiding them would only garble messages.
var genericAccountNames = map[string]bool{
	"root": true, "user": true, "users": true, "admin": true, "administrator": true,
	"guest": true, "test": true, "dev": true, "default": true, "system": true,
	"java": true, "python": true, "node": true, "dotnet": true, "camunda": true,
	// Shared accounts on training and cloud machines: words this tool prints
	// itself ("your training contact"), and naming no one in particular.
	"training": true, "trainee": true, "student": true, "participant": true,
	"workshop": true, "demo": true, "lab": true, "developer": true, "owner": true,
	"vagrant": true, "ubuntu": true, "ec2-user": true, "azureuser": true,
}

// localUserNames returns the name of the account running the tool, from the
// OS and the usual environment variables, without a Windows domain prefix and
// minus names too short or too generic to identify anyone. Participants share
// the output with a third party, and the account name is usually the person's
// own name; the home-directory pattern only catches it inside standard profile
// paths.
func localUserNames() []string {
	candidates := []string{os.Getenv("USERNAME"), os.Getenv("USER"), os.Getenv("LOGNAME")}
	if u, err := user.Current(); err == nil {
		candidates = append(candidates, u.Username)
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range candidates {
		if i := strings.LastIndexAny(c, `\`); i >= 0 {
			c = c[i+1:]
		}
		c = strings.TrimSpace(c)
		key := strings.ToLower(c)
		if len(c) < 3 || genericAccountNames[key] || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

// CensorMessage is NewCensor(argv).Text(msg), for one-off console messages.
func CensorMessage(msg string, argv []string) string {
	return NewCensor(argv).Text(msg)
}

// replaceWhole replaces whole-name occurrences of name, so hiding "10.1.2.3"
// leaves "110.1.2.30" alone and hiding "proxy.corp" leaves "myproxy.corp".
func replaceWhole(s, name, with string) string {
	re := regexp.MustCompile(`(?i)(^|[^A-Za-z0-9.-])` + regexp.QuoteMeta(name) + `($|[^A-Za-z0-9-])`)
	// The trailing boundary is consumed, so adjacent occurrences need a second
	// pass to catch the one that shared it.
	for i := 0; i < 2; i++ {
		s = re.ReplaceAllString(s, "${1}"+with+"${2}")
	}
	return s
}

// censoredValueFlags take a value whose content CensorMessage must know.
// Like Go's flag parser, the token after one of them is its value even when
// it starts with '-' (a password may).
var censoredValueFlags = map[string]bool{
	"client-secret": true, "java-truststore-password": true, "client-id": true,
	"proxy": true, "maven-mirror": true,
}

// rawFlagValues collects flag values straight from argv (--x v, --x=v, -x v,
// -x=v), without a flag set: it must work even when Parse rejected argv. Any
// other flag that is present maps to an empty, non-nil slice.
func rawFlagValues(argv []string) map[string][]string {
	vals := map[string][]string{}
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if len(tok) < 2 || tok[0] != '-' || tok == "--" {
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(tok, "-"), "=")
		if _, ok := vals[name]; !ok {
			vals[name] = []string{}
		}
		switch {
		case hasValue:
			vals[name] = append(vals[name], value)
		case censoredValueFlags[name] && i+1 < len(argv):
			i++
			vals[name] = append(vals[name], argv[i])
		}
	}
	return vals
}

// userinfoParts returns the credentials embedded in a URL-like value, with or
// without a scheme ("user:pass@host:port" is a common way to get --proxy
// wrong), in raw and percent-decoded form: the whole userinfo, the username
// and the password.
func userinfoParts(v string) (users, secrets []string) {
	rest := v
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	authority := rest
	if i := strings.Index(authority, "/"); i >= 0 {
		authority = authority[:i]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		// A password with an unencoded '/' ends the authority early; the
		// userinfo then runs to the last '@' in the whole value.
		if at = strings.LastIndex(rest, "@"); at < 0 {
			return nil, nil
		}
		authority = rest
	}
	info := authority[:at]
	user, pass, _ := strings.Cut(info, ":")
	users = []string{user}
	secrets = []string{info, pass}
	if dec, err := url.PathUnescape(user); err == nil && dec != user {
		users = append(users, dec)
	}
	for _, p := range []string{info, pass} {
		if dec, err := url.PathUnescape(p); err == nil && dec != p {
			secrets = append(secrets, dec)
		}
	}
	return users, secrets
}

// hostOf returns the host of a URL-like value (scheme optional, credentials
// and port stripped), or "" if there is none.
func hostOf(v string) string {
	rest := v
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	// Same rule as userinfoParts: when the first '/' comes before any '@', it
	// may be part of a password, and the host follows the last '@'.
	if at := strings.LastIndex(rest, "@"); at >= 0 && !strings.Contains(rest[:strings.IndexAny(rest+"/", "/")], "@") {
		rest = rest[at+1:]
	}
	if i := strings.Index(rest, "/"); i >= 0 {
		rest = rest[:i]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	if h, _, err := net.SplitHostPort(rest); err == nil {
		return h
	}
	return rest
}

// replaceValue replaces s in msg as written, as Go's %q would print it, and
// URL-encoded (query and path escaping). Values shorter than 3 characters are skipped: replacing them would
// garble unrelated text without hiding anything meaningful.
func replaceValue(msg, s, with string) string {
	if len(s) < 3 {
		return msg
	}
	q := strconv.Quote(s)
	for _, form := range []string{s, q[1 : len(q)-1], url.QueryEscape(s), url.PathEscape(s)} {
		msg = strings.ReplaceAll(msg, form, with)
	}
	return msg
}

// CommandLine renders the censored invocation for the result file: the
// program's file name followed by the censored arguments, quoted where a
// shell would need it so it reads like the command that was typed.
func (c *Config) CommandLine(program string) string {
	// Split on both separators rather than filepath.Base, which only knows the
	// running OS's separator.
	base := program[strings.LastIndexAny(program, `/\`)+1:]
	parts := []string{quoteArg(base)}
	for _, a := range c.redactedArgs {
		parts = append(parts, quoteArg(a))
	}
	return strings.Join(parts, " ")
}

func quoteArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"'&|;<>()$`") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}
