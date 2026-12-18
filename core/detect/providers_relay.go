package detect

import "strings"

// Relay-gateway and package-registry tokens.
// Both carry a structure the scanner can check offline, so neither needs
// a name around it.

func init() {
	for _, d := range gapK1() {
		Register(d.build())
	}
}

func gapK1() []p3 {
	return []p3{
		{id: "oneapi-relay-key", name: "One API / New API relay key (OpenAI-compatible gateway)", kind: Secret, sev: High,
			kw: []string{"sk-"}, lit: "sk-",
			core: `(?:^|[^A-Za-z0-9_\-+/])(?P<secret>sk-[A-Za-z0-9]{16}[0-9A-Fa-f]{32})(?:$|[^A-Za-z0-9_\-+/=])`, raw: true,
			check: oneAPIKey,
			ex:    `sk-u8jzPde0IgxLd6Gn6b0d549b6f03475a9600A35a099950D8`,
			not:   []string{`var k = "sk-u8jzPde0IgxLd6Gn6b0d549b6f03475a9600a35a099950d8";`, `var k = "sk-0123456789abcdef0123456789abcdef0123456789abcdef";`},
			note:  "A key issued by a self-hosted One API / New API gateway, which relays OpenAI, Claude and other model APIs on the owner's account. Test it against the gateway's own base URL (GET /v1/models).",
			src:   "https://github.com/songquanpeng/one-api"},
		{id: "nexus-npm-token", name: "Sonatype Nexus npm bearer token", kind: Secret, sev: High,
			kw: []string{"npmtoken."}, lit: "NpmToken.",
			core: `NpmToken\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`,
			ex:   `NpmToken.8d116ece-1738-47d9-bd9c-172411e20b8f`,
			js:   `var npmrc = "//nexus.acme.io/repository/npm/:_authToken=NpmToken.8d116ece-1738-47d9-bd9c-172411e20b8f";`,
			note: "Issued by `npm login` against a Nexus Repository with the npm Bearer Token Realm; it reads and publishes packages as that user. Test it with `npm whoami --registry <the registry URL>`.",
			src:  "https://help.sonatype.com/en/npm-security.html"},
	}
}

// oneAPIKey: the 48 characters One API's key generator writes - 16 random
// characters, then a version-4 UUID without dashes whose letters at even
// positions are upper-cased. The UUID's version nibble (4) and variant
// nibble (8, 9, a, b) and the case pattern are what set it apart from any
// other "sk-" + 48 key.
func oneAPIKey(s string) bool {
	if len(s) != 51 {
		return false
	}
	u := s[3+16:]
	if u[12] != '4' || !strings.ContainsRune("89abAB", rune(u[16])) {
		return false
	}
	letters := 0
	for i := 0; i < len(u); i++ {
		c := u[i]
		switch {
		case c >= 'a' && c <= 'f':
			if i%2 == 0 {
				return false
			}
			letters++
		case c >= 'A' && c <= 'F':
			if i%2 == 1 {
				return false
			}
			letters++
		}
	}
	// a UUID's 32 hex draw about 12 letters; a handful proves the pattern
	return letters >= 6
}
