package verify

import "testing"

func TestC3KieInterpret(t *testing.T) {
	v := registry["kie-ai-api-key"]
	if v == nil || v.Interpret == nil {
		t.Fatal("kie-ai-api-key check not registered")
	}
	for body, want := range map[string]Status{
		`{"code":200,"msg":"success","data":100}`: Live,
		`{"code":401,"msg":"Unauthorized"}`:       Revoked,
		`{"code":500,"msg":"busy"}`:               Unknown,
	} {
		if got, _ := v.Interpret(Response{Status: 200, Body: []byte(body)}); got != want {
			t.Errorf("%s: got %s, want %s", body, got, want)
		}
	}
}

func TestC3Registered(t *testing.T) {
	for _, id := range []string{"fish-audio-api-key", "serpapi-api-key", "lightfield-api-key", "planning-center-pat-secret", "giphy-api-key"} {
		if registry[id] == nil {
			t.Errorf("%s: no check registered", id)
		}
	}
	if !registry["giphy-api-key"].OptIn {
		t.Error("giphy check spends quota: it must be opt-in")
	}
}
