package local

import (
	_ "embed"
	"slices"
	"strings"
	"sync"
)

// commonPasswordList holds common passwords of eight or more characters,
// lower-cased, sorted, one per line (see THIRD-PARTY-NOTICES). Shorter
// ones are refused by length already.
//
//go:embed common_passwords.txt
var commonPasswordList string

var commonPasswords = sync.OnceValue(func() []string {
	return strings.Fields(commonPasswordList)
})

// isCommonPassword reports whether password, ignoring case, is on the list.
func isCommonPassword(password string) bool {
	_, found := slices.BinarySearch(commonPasswords(), strings.ToLower(password))
	return found
}
