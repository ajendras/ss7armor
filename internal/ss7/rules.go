package ss7

import (
	"fmt"
	"strings"
)

// Common MAP operation codes (derived from 3GPP TS 29.002).
const (
	MAP_UPDATE_LOCATION          = 2
	MAP_CANCEL_LOCATION          = 3
	MAP_PROVIDE_ROAMING_NUMBER  = 4
	MAP_SEND_ROUTING_INFO        = 45
	MAP_SEND_ROUTING_INFO_FOR_SM = 46
	MAP_FORWARD_SM               = 67
	MAP_INSERT_SUBSCRIBER_DATA   = 58
	MAP_DELETE_SUBSCRIBER_DATA   = 55
	MAP_PROVIDE_SUBSCRIBER_INFO  = 85
	MAP_ANY_TIME_INTERROGATION   = 71
	MAP_PURGE_MS                 = 24
	MAP_SEND_AUTHENTICATION_INFO = 87

	// Special sentinel values.
	OpCodeAny = 0 // matches any opcode (used for default-deny rules)
)

// Rule represents a single SS7/MAP firewall rule.
// Fields are intentionally exported and tagged for seamless YAML/JSON
// (de)serialization by the generator, validator, and renderer.
type Rule struct {
	// GT is a glob-style prefix for the calling Global Title (e.g. "447.*").
	GT string `yaml:"gt,omitempty" json:"gt,omitempty"`
	// OpCode is the MAP operation code. OpCodeAny (0) acts as a wildcard.
	OpCode int `yaml:"opcode,omitempty" json:"opcode,omitempty"`
	// RateLimit expresses a token-bucket limit such as "10/m" or "50/s".
	RateLimit string `yaml:"rate_limit,omitempty" json:"rate_limit,omitempty"`
	// Description explains the intent of the rule in plain English.
	Description string `yaml:"description" json:"description"`
}

// String returns a compact one-line representation suitable for logs and CLI output.
func (r Rule) String() string {
	var parts []string
	if r.GT != "" {
		parts = append(parts, fmt.Sprintf("GT=%s", r.GT))
	}
	if r.OpCode != 0 {
		parts = append(parts, fmt.Sprintf("OP=%d", r.OpCode))
	} else if r.OpCode == OpCodeAny {
		parts = append(parts, "ANY")
	}
	if r.RateLimit != "" {
		parts = append(parts, fmt.Sprintf("RL=%s", r.RateLimit))
	}
	if r.Description != "" {
		parts = append(parts, fmt.Sprintf("(%s)", r.Description))
	}
	if len(parts) == 0 {
		return "empty-rule"
	}
	return strings.Join(parts, " ")
}

// IsDefaultDeny returns true if the rule implements a catch-all deny policy.
func (r Rule) IsDefaultDeny() bool {
	return r.OpCode == OpCodeAny &&
		r.GT == "" &&
		strings.Contains(strings.ToLower(r.Description), "default-deny")
}

// Matches returns whether this rule would match a given incoming opcode and GT.
func (r Rule) Matches(opcode int, gt string) bool {
	if r.GT != "" {
		// simplistic glob match for demo purposes
		if !strings.HasPrefix(strings.Trim(gt, "+"), strings.TrimPrefix(r.GT, ".*")) {
			return false
		}
	}
	if r.OpCode != OpCodeAny && r.OpCode != opcode {
		return false
	}
	return true
}
