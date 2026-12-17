// Package schemas provides published contracts needed by the standalone CLI.
package schemas

import _ "embed"

//go:embed coverage.v1.schema.json
var Coverage string
