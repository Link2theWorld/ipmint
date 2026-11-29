// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"encoding/json"
	"io"

	"github.com/Link2theWorld/ipmint/internal/model"
)

// JSON writes the full report as indented JSON.
func JSON(w io.Writer, rep *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
