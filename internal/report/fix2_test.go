package report

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// listDir returns the names in dir.
func listDir(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// SEC-G1-R1-02: a target swapped for a symlink after the Lstat check is
// replaced, not followed; the file outside the output dir keeps its content.
func TestWriteFileSymlinkSwapAfterCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix symlink semantics: creating symlinks on Windows needs Developer Mode or SeCreateSymbolicLinkPrivilege, and rename over a reparse point differs; covered on Linux/macOS")
	}
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("keep this content"), 0o644); err != nil {
		t.Fatal(err)
	}
	vst, _ := os.Stat(victim)
	t.Cleanup(func() { testHookBeforeReplace = nil })
	for _, write := range map[string]func(string) error{
		"WriteFile": func(p string) error { return WriteFile(p, []byte("new content\n")) },
		"WriteCSV":  func(p string) error { return WriteCSV(p, sample().Findings) },
	} {
		dir := t.TempDir()
		target := filepath.Join(dir, "out.csv")
		if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		swapped := false
		testHookBeforeReplace = func(p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, p); err != nil {
				t.Skipf("symlink not supported: %v", err)
			}
			swapped = true
		}
		err := write(target)
		testHookBeforeReplace = nil
		if !swapped {
			t.Fatal("hook did not run")
		}
		if err != nil {
			t.Fatalf("write after swap: %v", err)
		}
		b, _ := os.ReadFile(victim)
		st, _ := os.Stat(victim)
		if string(b) != "keep this content" || st.Size() != vst.Size() || !st.ModTime().Equal(vst.ModTime()) {
			t.Fatalf("file outside -o changed: %q size %d", b, st.Size())
		}
		lst, err := os.Lstat(target)
		if err != nil || !lst.Mode().IsRegular() {
			t.Fatalf("target is not a regular file after write: %v %v", lst, err)
		}
		if got, _ := os.ReadFile(target); len(got) == 0 || string(got) == "keep this content" {
			t.Errorf("target content %q", got)
		}
		if names := listDir(t, dir); len(names) != 1 || names[0] != "out.csv" {
			t.Errorf("leftover files: %v", names)
		}
	}
}

// SEC-G1-R1-02: an existing regular file is replaced with the new content
// and mode 0600; a directory target is refused; no temp file is left.
func TestWriteFileReplacesRegularFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, SummaryFile)
	if err := os.WriteFile(p, []byte(strings.Repeat("old content ", 100)), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteFile(p, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "new\n" {
		t.Errorf("content %q", b)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(p); st.Mode().Perm() != FileMode {
			t.Errorf("mode %v, want %v", st.Mode().Perm(), FileMode)
		}
	}
	// A directory in place of an output file is an error and stays intact.
	sub := filepath.Join(dir, "sub.csv")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(sub, []byte("x")); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory target: %v", err)
	}
	if st, err := os.Stat(sub); err != nil || !st.IsDir() {
		t.Errorf("directory changed: %v", err)
	}
	// Swapped for a directory after the check: rename fails, temp removed.
	p2 := filepath.Join(dir, "late.csv")
	testHookBeforeReplace = func(p string) { _ = os.Mkdir(p, 0o700) }
	t.Cleanup(func() { testHookBeforeReplace = nil })
	if err := WriteFile(p2, []byte("x")); err == nil {
		t.Error("write over a late directory succeeded")
	}
	testHookBeforeReplace = nil
	names := listDir(t, dir)
	if len(names) != 3 {
		t.Errorf("leftover temp files: %v", names)
	}
}
