package db

import (
	"errors"
	"strings"
)

// Task focus values. A task keeps its normal security/coverage behavior unless
// it is explicitly created with the people-OSINT focus.
const (
	TaskFocusSecurity    = "security"
	TaskFocusPeopleOSINT = "people_osint"
)

var ErrTaskFocusInvalid = errors.New("invalid task focus")

// NormalizeTaskFocus validates a task focus. Empty input means the default
// "security" focus; matching is case- and surrounding-space-insensitive.
func NormalizeTaskFocus(focus string) (string, error) {
	switch f := strings.ToLower(strings.TrimSpace(focus)); f {
	case "":
		return TaskFocusSecurity, nil
	case TaskFocusSecurity, TaskFocusPeopleOSINT:
		return f, nil
	default:
		return "", ErrTaskFocusInvalid
	}
}
