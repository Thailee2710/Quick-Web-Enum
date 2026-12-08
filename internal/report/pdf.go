package report

import (
	"errors"
	"io"
)

// SafeRenderPDF renders report.pdf.
func SafeRenderPDF(io.Writer, Table) error {
	return errors.New("pdf output is not available yet")
}
