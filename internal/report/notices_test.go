package report

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

// THIRD_PARTY_NOTICES carries the font license verbatim and names every
// module of go.sum with its version.
func TestThirdPartyNotices(t *testing.T) {
	notices, ofl, sum := readNoticeInputs(t)
	for _, p := range checkNotices(notices, ofl, sum) {
		t.Error(p)
	}
}

// The check must not depend on line endings: a Windows checkout with
// core.autocrlf turns every LF into CRLF.
func TestThirdPartyNoticesLineEndings(t *testing.T) {
	notices, ofl, sum := readNoticeInputs(t)
	crlf := func(b []byte) []byte { return bytes.ReplaceAll(toLF(b), []byte("\n"), []byte("\r\n")) }
	for _, tc := range []struct {
		name string
		conv func([]byte) []byte
	}{{"LF", toLF}, {"CRLF", crlf}} {
		t.Run(tc.name, func(t *testing.T) {
			for _, p := range checkNotices(tc.conv(notices), tc.conv(ofl), tc.conv(sum)) {
				t.Error(p)
			}
		})
	}
}

func readNoticeInputs(t *testing.T) (notices, ofl, sum []byte) {
	t.Helper()
	var err error
	if notices, err = os.ReadFile("../../THIRD_PARTY_NOTICES"); err != nil {
		t.Fatal(err)
	}
	if ofl, err = os.ReadFile("fonts/OFL.txt"); err != nil {
		t.Fatal(err)
	}
	if sum, err = os.ReadFile("../../go.sum"); err != nil {
		t.Fatal(err)
	}
	return notices, ofl, sum
}

// checkNotices returns one message per problem found in notices. CRLF is
// read as LF in all three inputs.
func checkNotices(notices, ofl, sum []byte) []string {
	notices, ofl, sum = toLF(notices), toLF(ofl), toLF(sum)
	var problems []string
	if !bytes.Contains(notices, ofl) {
		problems = append(problems, "THIRD_PARTY_NOTICES does not contain fonts/OFL.txt verbatim")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(sum)), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		mod, ver := f[0], strings.TrimSuffix(f[1], "/go.mod")
		if !bytes.Contains(notices, []byte(mod+" "+ver+"\n")) {
			problems = append(problems, fmt.Sprintf("THIRD_PARTY_NOTICES has no section for %s %s", mod, ver))
		}
	}
	for _, s := range []string{"Copyright (c) 2015 signintech", "Copyright (c) 2019-2020 David Barnes", "Copyright (c) 2015, Dave Cheney"} {
		if !bytes.Contains(notices, []byte(s)) {
			problems = append(problems, fmt.Sprintf("missing %q", s))
		}
	}
	return problems
}

func toLF(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")) }
