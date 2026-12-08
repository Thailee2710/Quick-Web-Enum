package cli

import (
	"strings"
	"testing"
)

// 'qwe paths -h' mentions -format on its first line and 'qwe -h' shows a
// -format example.
func TestHelpMentionsFormat(t *testing.T) {
	r := run("paths", "-h")
	if r.code != 0 || !strings.Contains(strings.SplitN(r.stdout, "\n", 2)[0], "-format") {
		t.Errorf("paths -h first line: %+v", r)
	}
	r = run("-h")
	if r.code != 0 || !strings.Contains(r.stdout, "\n  qwe check -l hosts.txt -format html,pdf -o out/\n") {
		t.Errorf("qwe -h: %+v", r)
	}
}
