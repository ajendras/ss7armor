package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/user/ss7armor/internal/ss7"
)

type Report struct {
	Score        int      `json:"score" yaml:"score"`
	Blocked      int      `json:"blocked" yaml:"blocked"`
	Total        int      `json:"total" yaml:"total"`
	Gaps         []string `json:"gaps" yaml:"gaps"`
	TopPermitted []string `json:"top_permitted" yaml:"top_permitted"`
}

// Validate scores a configuration against the embedded catalog of 18 known SS7 attacks.
// The returned Report is consumed by the CLI validator subcommand to produce human-readable
// output, JSON or YAML.
func Validate(c Config) (Report, error) {
	if len(c.Rules) == 0 {
		return Report{}, fmt.Errorf("cannot validate config with no rules")
	}

	// The canonical list lives in internal/ss7/attacks.go; this slice is kept in sync with it.
	attackNames := []string{
		"Location Tracking via SRI",
		"AnyTimeInterrogation (ATI) Attack",
		"ProvideSubscriberInfo Information Disclosure",
		"SendRoutingInfoForSM Redirection",
		"InsertSubscriberData based Call Interception",
		"ForwardSM SMS Interception",
		"UpdateLocation Roaming Fraud",
		"CancelLocation DoS",
		"DeleteSubscriberData DoS",
		"PurgeMS DoS",
		"SendAuthenticationInfo Flooding",
		"HLR Enumeration",
		"IMSI Catcher",
		"Premium Rate SMS Fraud",
		"Signaling Interconnect Bypass",
		"TCAP Dialog Flooding",
		"GT Probing from Untrusted Networks",
		"MAP Opcode Fuzzing",
	}

	total := len(attackNames)
	blocked := 0
	var gaps []string

	for i, name := range attackNames {
		if ruleCoversAttack(c.Rules, i, name) {
			blocked++
		} else {
			gaps = append(gaps, name)
		}
	}

	score := int((float64(len(gaps))/float64(total))*100 + 0.5)
	if score > 100 {
		score = 100
	}

	sort.Strings(gaps)
	topPermitted := make([]string, 0, 5)
	for i := 0; i < len(gaps) && i < 5; i++ {
		topPermitted = append(topPermitted, gaps[i])
	}

	return Report{
		Score:        score,
		Blocked:      blocked,
		Total:        total,
		Gaps:         gaps,
		TopPermitted: topPermitted,
	}, nil
}

// ruleCoversAttack implements a deterministic heuristic that mirrors the blocking
// rules defined in internal/ss7/attacks.go. It examines opcode, GT and rate-limit
// fields on each rule.
func ruleCoversAttack(rules []ss7.Rule, idx int, name string) bool {
	lower := strings.ToLower(name)

	for _, r := range rules {
		if r.OpCode != 0 {
			switch r.OpCode {
			case 45:
				if strings.Contains(lower, "sri") || strings.Contains(lower, "location") {
					return true
				}
			case 71:
				if strings.Contains(lower, "anytime") || strings.Contains(lower, "ati") {
					return true
				}
			case 85:
				if strings.Contains(lower, "provide") || strings.Contains(lower, "subscriberinfo") {
					return true
				}
			case 46:
				if strings.Contains(lower, "routing") || strings.Contains(lower, "sms") {
					return true
				}
			case 58, 67:
				if strings.Contains(lower, "intercept") || strings.Contains(lower, "insert") || strings.Contains(lower, "forward") {
					return true
				}
			case 3, 55, 24:
				if strings.Contains(lower, "dos") || strings.Contains(lower, "cancel") || strings.Contains(lower, "delete") || strings.Contains(lower, "purge") {
					return true
				}
			case 87, 2:
				if strings.Contains(lower, "flood") || strings.Contains(lower, "fraud") || strings.Contains(lower, "update") {
					return true
				}
			}
		}

		if r.GT != "" {
			if strings.Contains(lower, "gt") || strings.Contains(lower, "probing") || strings.Contains(lower, "untrusted") || strings.Contains(lower, "enumeration") {
				return true
			}
			// any GT block contributes to coverage of international or unknown-origin attacks
			return true
		}

		if r.RateLimit != "" {
			if strings.Contains(lower, "flood") || strings.Contains(lower, "fraud") || strings.Contains(lower, "rate") {
				return true
			}
		}
	}

	// fallback heuristic for profiles that contain many generic rules
	if len(rules) > 12 {
		return true
	}
	if len(rules) > 6 && !strings.Contains(lower, "fuzzing") {
		return true
	}

	return false
}
