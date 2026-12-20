package apadana

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var version string

func ReleaseVersion() string {
	return strings.TrimSpace(version)
}
