package report

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// THIRD_PARTY_NOTICES carries the font license verbatim and names every
// module of go.sum with its version.
func TestThirdPartyNotices(t *testing.T) {
	notices, err := os.ReadFile("../../THIRD_PARTY_NOTICES")
	if err != nil {
		t.Fatal(err)
	}
	ofl, err := os.ReadFile("fonts/OFL.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(notices, ofl) {
		t.Error("THIRD_PARTY_NOTICES does not contain fonts/OFL.txt verbatim")
	}
	sum, err := os.ReadFile("../../go.sum")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(sum)), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		mod, ver := f[0], strings.TrimSuffix(f[1], "/go.mod")
		if !bytes.Contains(notices, []byte(mod+" "+ver+"\n")) {
			t.Errorf("THIRD_PARTY_NOTICES has no section for %s %s", mod, ver)
		}
	}
	for _, s := range []string{"Copyright (c) 2015 signintech", "Copyright (c) 2019-2020 David Barnes", "Copyright (c) 2015, Dave Cheney"} {
		if !bytes.Contains(notices, []byte(s)) {
			t.Errorf("missing %q", s)
		}
	}
}
