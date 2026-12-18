package cli

import (
	"regexp"
	"runtime/debug"
	"strings"
)

// Version of jsift. A release sets it at build time with
// -ldflags "-X github.com/theLabXHQ/jsift/cli.Version=0.2.1"; "go install
// …@v0.2.1" reports that released tag. Every other build — a local `go
// build`, or an install from an untagged revision — shows this clean base
// version rather than a go pseudo-version.
var Version = "0.2.1"

// pseudoVersion matches the timestamp-and-revision tail of a go
// pseudo-version (vX.Y.Z-0.20060102150405-abcdefabcdef), which is a build
// from an untagged commit, not a release.
var pseudoVersion = regexp.MustCompile(`\d{14}-[0-9a-f]{12}`)

func init() {
	if Version != "0.2.1" {
		return // set explicitly with -ldflags
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	// Prefer a real released tag (go install …@vX.Y.Z); ignore "(devel)"
	// and pseudo-versions, which carry no clean version to show.
	if v := bi.Main.Version; v != "" && v != "(devel)" && !pseudoVersion.MatchString(v) && !strings.Contains(v, "+") {
		Version = strings.TrimPrefix(v, "v")
	}
}
