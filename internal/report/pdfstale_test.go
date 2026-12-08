package report

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A failed PDF export removes report.pdf left by an earlier run in the
// same -o directory, so it is not mistaken for this run's report.
func TestPDFFailureRemovesStaleReport(t *testing.T) {
	testHookPDF = func() { panic(errors.New("forced")) }
	t.Cleanup(func() { testHookPDF = nil })
	dir := t.TempDir()
	old := filepath.Join(dir, PDFFile)
	if err := os.WriteFile(old, []byte("%PDF- old run"), 0o600); err != nil {
		t.Fatal(err)
	}
	pdfErr, err := WriteOutputs(dir, Formats{PDF: true, TXT: true}, Output{Table: sampleTable()})
	if err != nil || pdfErr == nil {
		t.Fatalf("pdfErr %v err %v", pdfErr, err)
	}
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Errorf("old report.pdf still there: %v", err)
	}
	if !strings.Contains(pdfErr.Error(), "forced") {
		t.Errorf("pdfErr %q", pdfErr)
	}
	var pe *PDFError
	if !errors.As(pdfErr, &pe) || pe.Removed != old || pe.RemoveErr != nil {
		t.Errorf("PDFError %+v", pe)
	}

	// No earlier file: nothing removed.
	pdfErr, _ = WriteOutputs(dir, Formats{PDF: true}, Output{Table: sampleTable()})
	if !errors.As(pdfErr, &pe) || pe.Removed != "" || pe.RemoveErr != nil {
		t.Errorf("PDFError %+v", pe)
	}
}

// A report.pdf that is a symlink (or a directory) is not followed or
// removed; the error says it was left in place.
func TestPDFFailureKeepsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	testHookPDF = func() { panic(errors.New("forced")) }
	t.Cleanup(func() { testHookPDF = nil })
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "victim.pdf")
	if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, PDFFile)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	pdfErr, err := WriteOutputs(dir, Formats{PDF: true}, Output{Table: sampleTable()})
	if err != nil || pdfErr == nil {
		t.Fatalf("pdfErr %v err %v", pdfErr, err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink gone: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep me" {
		t.Errorf("target changed: %q", b)
	}
	var pe *PDFError
	if !errors.As(pdfErr, &pe) || pe.Removed != "" || pe.RemoveErr == nil || !strings.Contains(pe.RemoveErr.Error(), "not a regular file") {
		t.Errorf("PDFError %+v", pe)
	}
}
