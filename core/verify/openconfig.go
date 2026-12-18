package verify

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
)

// Configs that ship on purpose: a Firebase Realtime Database URL or Cloud
// Storage bucket in a web or mobile app is public by design, but whether
// its security rules let anyone read it is the finding. The check is one
// unauthenticated read: the database's top-level keys only (shallow), or
// the bucket's first object name. Nothing is written and no data is
// downloaded beyond that. It reaches the target's own backend, so it is
// in the "hosts" class, run by --verify.

// "live" here means open: readable without credentials.

func firebaseRequest(in Input) (Request, error) {
	h := strings.ToLower(strings.TrimSpace(in.Secret))
	h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
	h, _, _ = strings.Cut(h, "/")
	if !validHost(h) || strings.Contains(h, ":") {
		return Request{}, fmt.Errorf("not a host name: %q", in.Secret)
	}
	switch {
	case strings.HasSuffix(h, ".firebaseio.com") || strings.HasSuffix(h, ".firebasedatabase.app"):
		return Request{Method: "GET", URL: "https://" + h + "/.json?shallow=true"}, nil
	case strings.HasSuffix(h, ".appspot.com") || strings.HasSuffix(h, ".firebasestorage.app"):
		return Request{Method: "GET", URL: "https://firebasestorage.googleapis.com/v0/b/" + url.PathEscape(h) + "/o?maxResults=1"}, nil
	}
	return Request{}, fmt.Errorf("not a Firebase database or bucket: %q", h)
}

func firebaseStatus(r Response) (Status, string) {
	body := bytes.TrimSpace(r.Body)
	switch {
	case r.Status == 200 && bytes.HasPrefix(body, []byte("null")):
		return Live, "open: anyone can read it (empty now)"
	case r.Status == 200 && bytes.Contains(body, []byte(`"items"`)):
		return Live, "open: anyone can list the bucket's files"
	case r.Status == 200 && bytes.HasPrefix(body, []byte("{")):
		if bytes.Contains(body, []byte(`"prefixes"`)) {
			return Live, "open: anyone can list the bucket's files"
		}
		return Live, "open: anyone can read the whole database"
	case r.Status == 401 || r.Status == 403:
		return Unknown, "closed: the rules deny unauthenticated reads"
	case r.Status == 404:
		return Unknown, "no such database or bucket (deleted or a different region)"
	case r.Status == 423:
		return Unknown, "the database is disabled"
	}
	return Unknown, fmt.Sprintf("HTTP %d", r.Status)
}

func init() {
	Register(&Verifier{
		Detector: "firebase-database", Provider: "firebase",
		// the host is the target's: any Firebase database host, or Google's
		// storage API with the bucket in the path (checked by Build)
		Endpoint:    Endpoint{Method: "GET", Host: "PAIR", Path: "/", SecretInURL: true},
		OptIn:       true,
		OptInClass:  "hosts",
		OptInReason: "one unauthenticated read of the target's own Firebase database or bucket; jsift --verify runs it",
		Build:       firebaseRequest,
		Interpret:   firebaseStatus,
	})
}
