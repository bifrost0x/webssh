package servicemap

import _ "embed"

// Program is the fixed shell program that reads the host.
//
//go:embed collect.sh
var Program string
