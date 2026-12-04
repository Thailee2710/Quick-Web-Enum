package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/Thailee2710/Quick-Web-Enum/internal/wordlist"
)

var cmdDoctor = command{
	name: "doctor",
	summary: "Check the installation: version, OS/arch, embedded wordlists, output directory\n" +
		"and optional external tools (only looked up in PATH, never executed).",
	usage: "qwe doctor [-o dir]",
	examples: []string{
		"qwe doctor",
		"qwe doctor -o /tmp/qwe-out",
	},
	flags: fOut,
	out:   "qwe-out",
}

func runDoctor(_ context.Context, env Env, o *options, args []string) (int, error) {
	if len(args) > 0 {
		return ExitUsage, usagef("doctor takes no arguments")
	}
	w := env.Stdout
	ok := true
	fmt.Fprintf(w, "qwe        %s\n", VersionString())
	fmt.Fprintf(w, "os/arch    %s/%s (%s)\n", runtime.GOOS, runtime.GOARCH, runtime.Version())
	for _, name := range []string{wordlist.Small, wordlist.Common} {
		lines, err := wordlist.Embedded(name)
		n := len(wordlist.Clean(lines))
		if err != nil || n == 0 {
			ok = false
			fmt.Fprintf(w, "wordlist   %-7s FAIL %v\n", name, err)
			continue
		}
		fmt.Fprintf(w, "wordlist   %-7s ok   %d words (embedded)\n", name, n)
	}
	abs, err := filepath.Abs(o.out)
	if err != nil {
		abs = o.out
	}
	if note, err := checkWritable(abs); err != nil {
		ok = false
		fmt.Fprintf(w, "output     FAIL %s: %v\n", abs, err)
	} else {
		fmt.Fprintf(w, "output     ok   %s%s\n", abs, note)
	}
	for _, tool := range []string{"nmap", "masscan", "ffuf"} {
		// exec.LookPath only searches PATH; nothing is executed.
		if p, err := exec.LookPath(tool); err == nil {
			fmt.Fprintf(w, "optional   %-7s found %s\n", tool, p)
		} else {
			fmt.Fprintf(w, "optional   %-7s not found (not required)\n", tool)
		}
	}
	if !ok {
		return ExitFail, errors.New("doctor found problems")
	}
	return ExitOK, nil
}

// checkWritable verifies that dir (or, when it does not exist yet, its
// nearest existing parent) accepts new files. Nothing is left behind.
func checkWritable(dir string) (string, error) {
	probeDir := dir
	note := ""
	for {
		st, err := os.Stat(probeDir)
		if err == nil {
			if !st.IsDir() {
				return "", fmt.Errorf("%s is not a directory", probeDir)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(probeDir)
		if parent == probeDir {
			return "", err
		}
		probeDir = parent
		note = " (will be created)"
	}
	f, err := os.CreateTemp(probeDir, ".qwe-doctor-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	_, werr := f.WriteString("ok")
	cerr := f.Close()
	rerr := os.Remove(name)
	if err := errors.Join(werr, cerr, rerr); err != nil {
		return "", err
	}
	return note, nil
}
