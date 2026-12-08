package report

import (
	"errors"
	"io"
)

// RenderTableHTML renders report.html for a command other than scan.
func RenderTableHTML(io.Writer, Table) error {
	return errors.New("html output is not available for this command yet")
}
