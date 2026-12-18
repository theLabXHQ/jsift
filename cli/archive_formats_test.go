package cli

import (
	"fmt"
	"strings"
	"testing"
)

func arMember(name, data string) string {
	h := fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "100644", len(data))
	s := h + data
	if len(data)%2 == 1 {
		s += "\n"
	}
	return s
}

func cpioMember(name, data string, mode int) string {
	nl := len(name) + 1
	h := fmt.Sprintf("070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x", 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, nl, 0)
	s := h + name + "\x00"
	for len(s)%4 != 0 {
		s += "\x00"
	}
	s += data
	for len(s)%4 != 0 {
		s += "\x00"
	}
	return s
}

func TestArEntries(t *testing.T) {
	long := "a-very-long-member-name.conf"
	b := "!<arch>\n" + arMember("//", long+"/\n") + arMember("debian-binary", "2.0\n") + arMember("/0", "odd") + arMember("#1/8", "bsd.confhello")
	if !isAr([]byte(b)) {
		t.Fatal("not recognised as ar")
	}
	got := map[string]string{}
	arEntries([]byte(b), func(n string, d []byte) { got[n] = string(d) })
	want := map[string]string{"debian-binary": "2.0\n", long: "odd", "bsd.conf": "hello"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (all: %q)", k, got[k], v, got)
		}
	}
}

func TestCpioEntries(t *testing.T) {
	b := cpioMember("etc", "", 0o040755) + cpioMember("./etc/app.env", "KEY=value\n", 0o100644) + cpioMember("TRAILER!!!", "", 0)
	if !isCpio([]byte(b)) {
		t.Fatal("not recognised as cpio")
	}
	var names []string
	cpioEntries([]byte(b), func(n string, d []byte) { names = append(names, n+"="+string(d)) })
	if strings.Join(names, ",") != "etc/app.env=KEY=value\n" {
		t.Fatalf("entries = %q", names)
	}
}

func TestArchiveTruncated(t *testing.T) {
	// a cut archive must not panic or read out of range
	b := "!<arch>\n" + arMember("x.txt", "hello world")
	for i := 8; i < len(b); i++ {
		arEntries([]byte(b[:i]), func(string, []byte) {})
	}
	c := cpioMember("./a", "data", 0o100644)
	for i := 110; i < len(c); i++ {
		cpioEntries([]byte(c[:i]), func(string, []byte) {})
	}
}
