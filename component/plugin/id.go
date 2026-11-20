// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import "regexp"

var (
	validIDPattern   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]*$`)
	validTypePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
)

// IsReservedCommandName reports whether name collides with a built-in
// `dae plugins` subcommand and cannot be used as a compiled plugin type.
func IsReservedCommandName(name string) bool {
	return name == "status" || name == "help"
}

// ValidID reports whether id is a valid plugin instance identifier.
// Valid IDs are non-empty safe single path components.
func ValidID(id string) bool {
	return validIDPattern.MatchString(id)
}

// ValidType reports whether typ is a valid compiled plugin type name.
func ValidType(typ string) bool {
	return validTypePattern.MatchString(typ) && !IsReservedCommandName(typ)
}
