package textscan

import "testing"

func TestCodeComparisonsAndCalls(t *testing.T) {
	cases := []struct{ name, src, value, key, call string }{
		{"a.py", `if request.headers["X-Api-Key"] != "9f8a7c6d5e4b3a2918f7e6d5c4b3a291":`, "9f8a7c6d5e4b3a2918f7e6d5c4b3a291", "X-Api-Key", ""},
		{"a.py", `if request.headers.get("X-Auth-Token") == "Hq83nVz0Lp2mX7rT5wKc9dYb":`, "Hq83nVz0Lp2mX7rT5wKc9dYb", "X-Auth-Token", ""},
		{"a.py", `if "Mn4vB8xQ2zR7tY1pK6wJ3hF9" == self.api_token:`, "Mn4vB8xQ2zR7tY1pK6wJ3hF9", "api_token", ""},
		{"a.py", `enc = jwt.encode({"a": 1}, "Zq8vR2mK9xT4wL7pN3bH6cJ2", algorithm="HS256")`, "Zq8vR2mK9xT4wL7pN3bH6cJ2", "", "jwt.encode"},
		{"a.ts", "import { verify } from \"jsonwebtoken\";\nverify(token, \"64348efc-bbc2-43ee-91bd-54919047226c\")", "64348efc-bbc2-43ee-91bd-54919047226c", "", "jsonwebtoken.verify"},
		{"a.md", "Abaixo o codigo:\n\nimport { verify } from \"jsonwebtoken\";\ntry {\n  verify(token, \"64348efc-bbc2-43ee-91bd-54919047226c\")\n} catch (e) {}\n", "64348efc-bbc2-43ee-91bd-54919047226c", "", "jsonwebtoken.verify"},
	}
	for _, c := range cases {
		found := false
		for _, s := range Extract(c.name, []byte(c.src)) {
			if s.Value == c.value && (c.key == "" || s.Key == c.key) && (c.call == "" || s.Call == c.call) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: %q not extracted with key %q / call %q", c.name, c.value, c.key, c.call)
		}
	}
	// a block before a literal is not an argument list
	for _, s := range Extract("a.js", []byte("function f() { return 1 }\nfoo = \"Zq8vR2mK9xT4wL7pN3bH6cJ2\"")) {
		if s.Value == "Zq8vR2mK9xT4wL7pN3bH6cJ2" && s.Call != "" {
			t.Errorf("a block was read as an argument: call %q", s.Call)
		}
	}
}
