package explain

import (
	"fmt"
	"strings"

	"github.com/user/ss7armor/internal/ss7"
)

// Explain converts a single firewall Rule into a plain-English paragraph
// describing its purpose, the technical risk it mitigates, and a list of
// known SS7 attacks that the rule helps block. The output is intended for
// security engineers and auditors.
func Explain(r ss7.Rule) string {
	var b strings.Builder

	b.WriteString("RULE SUMMARY\n")
	b.WriteString(strings.Repeat("─", 72) + "\n")
	b.WriteString(ruleHeader(r))
	b.WriteString("\n\n")
	b.WriteString(explanationText(r))
	b.WriteString("\n\nRELATED ATTACK VECTORS\n")
	b.WriteString(strings.Repeat("─", 36) + "\n")

	attacks := attacksMitigatedBy(r)
	if len(attacks) == 0 {
		b.WriteString("  None directly mapped. This is a generic filtering rule.\n")
	} else {
		for _, a := range attacks {
			b.WriteString(fmt.Sprintf("  • %s (%s risk)\n", a.Name, a.RiskLevel))
			b.WriteString(fmt.Sprintf("    %s\n\n", truncate(a.Description, 110)))
		}
	}

	b.WriteString("\nDEPLOYMENT RECOMMENDATION\n")
	b.WriteString("Apply this rule on the signalling firewall (STP or dedicated MAP filter)\n")
	b.WriteString("closest to the network border. Combine with SCCP GT screening and\n")
	b.WriteString("TCAP dialog limits for defence-in-depth.\n")

	return b.String()
}

func ruleHeader(r ss7.Rule) string {
	if r.GT != "" {
		return fmt.Sprintf("GLOBAL TITLE FILTER : %s", r.GT)
	}
	if r.OpCode == ss7.OpCodeAny {
		return "DEFAULT-DENY ANY MAP OPCODE"
	}
	if r.OpCode != 0 {
		return fmt.Sprintf("MAP OPCODE FILTER : %d (%s)", r.OpCode, opcodeFriendlyName(r.OpCode))
	}
	if r.RateLimit != "" {
		return fmt.Sprintf("RATE LIMIT : %s", r.RateLimit)
	}
	return "GENERIC RULE"
}

func explanationText(r ss7.Rule) string {
	switch {
	case r.GT != "":
		return fmt.Sprintf(`This rule drops any SS7 signalling message whose Calling Party Address
(Global Title) matches the pattern "%s". GT-based filtering is the
first line of defence against international attackers and GT-probing
reconnaissance. By rejecting messages from known hostile prefixes the
operator prevents enumeration of subscriber IMSIs and HLR topology.`, r.GT)

	case r.OpCode == ss7.OpCodeAny:
		return `Implements a default-deny policy for every MAP operation code that has
not been explicitly permitted. This follows the principle of least
privilege and stops zero-day MAP opcode fuzzing attacks that attempt
to trigger parser vulnerabilities or undocumented service logic.`

	case r.RateLimit != "":
		return fmt.Sprintf(`Enforces a token-bucket rate limit of %s on the matched traffic.
Rate-limiting is essential to mitigate signalling storms, authentication
vector exhaustion and roaming fraud campaigns that generate thousands
of UpdateLocation or SendAuthenticationInfo requests per second.`, r.RateLimit)

	default:
		switch r.OpCode {
		case ss7.MAP_SEND_ROUTING_INFO:
			return `Blocks SendRoutingInfo (SRI) queries from external networks.
SRI is the most common vector used by adversaries to obtain a
subscriber’s IMSI, current MSC GT and location information.
Blocking it stops passive location tracking and HLR enumeration.`
		case ss7.MAP_ANY_TIME_INTERROGATION:
			return `Prevents AnyTimeInterrogation (ATI) requests. ATI allows an
attacker to request a subscriber’s precise location, call status
and IMSI without any interaction from the subscriber’s handset.
This rule is considered mandatory for any production network.`
		case ss7.MAP_PROVIDE_SUBSCRIBER_INFO:
			return `Stops ProvideSubscriberInfo (PSI) messages. PSI is frequently
abused by IMSI-catchers and for bulk subscriber data leakage.
The rule protects the privacy of the entire subscriber base.`
		case ss7.MAP_SEND_ROUTING_INFO_FOR_SM:
			return `Blocks SendRoutingInfoForSM. This MAP operation is abused to
redirect SMS traffic to an attacker-controlled SMSC or to harvest
IMSI-MSISDN mappings for subsequent SMS fraud campaigns.`
		case ss7.MAP_INSERT_SUBSCRIBER_DATA:
			return `Rejects InsertSubscriberData (ISD) messages originating from
untrusted partners. Malicious ISD can silently enable call
interception, change call forwarding settings or deliver silent
SMS used for location tracking.`
		case ss7.MAP_FORWARD_SM:
			return `Prevents ForwardShortMessage (FSM). This blocks SMS
interception, SMS spoofing and “silent SMS” attacks that can be
used to locate a handset or exfiltrate data via binary SMS.`
		case ss7.MAP_UPDATE_LOCATION:
			return `Rate-limits or blocks UpdateLocation requests from foreign
networks. This is the primary vector for roaming fraud where
attackers register phantom subscribers to generate high-cost
premium-rate MO calls or SMS billed to the victim operator.`
		case ss7.MAP_CANCEL_LOCATION:
			return `Blocks CancelLocation messages that could be used to forcibly
detach subscribers from the network, creating a denial-of-service
condition. Only trusted partner HLRs should be allowed to cancel
a subscriber’s registration.`
		case ss7.MAP_DELETE_SUBSCRIBER_DATA:
			return `Prevents DeleteSubscriberData attacks that remove a
subscriber’s profile from the VLR, forcing repeated location
updates and generating massive signalling load.`
		case ss7.MAP_PURGE_MS:
			return `Blocks PurgeMS requests. PurgeMS forces the network to delete
all data about a mobile station, causing repeated attach
procedures and possible service disruption.`
		case ss7.MAP_SEND_AUTHENTICATION_INFO:
			return `Rate-limits SendAuthenticationInfo (SAI) requests. Flooding
the AuC with SAI can exhaust authentication vector pools and
deny service to legitimate roaming subscribers.`
		default:
			return fmt.Sprintf(`Blocks MAP operation code %d. This opcode belongs to the
subscriber management or location service family and should never
be accepted from untrusted signalling peers.`, r.OpCode)
		}
	}
}

func opcodeFriendlyName(op int) string {
	switch op {
	case ss7.MAP_SEND_ROUTING_INFO:
		return "sendRoutingInfo"
	case ss7.MAP_ANY_TIME_INTERROGATION:
		return "anyTimeInterrogation"
	case ss7.MAP_PROVIDE_SUBSCRIBER_INFO:
		return "provideSubscriberInfo"
	case ss7.MAP_SEND_ROUTING_INFO_FOR_SM:
		return "sendRoutingInfoForSM"
	case ss7.MAP_INSERT_SUBSCRIBER_DATA:
		return "insertSubscriberData"
	case ss7.MAP_FORWARD_SM:
		return "forwardShortMessage"
	case ss7.MAP_UPDATE_LOCATION:
		return "updateLocation"
	case ss7.MAP_CANCEL_LOCATION:
		return "cancelLocation"
	case ss7.MAP_DELETE_SUBSCRIBER_DATA:
		return "deleteSubscriberData"
	case ss7.MAP_PURGE_MS:
		return "purgeMS"
	case ss7.MAP_SEND_AUTHENTICATION_INFO:
		return "sendAuthenticationInfo"
	default:
		return "unknown"
	}
}

// attacksMitigatedBy returns every attack from the embedded catalog that
// is addressed by the supplied rule. The matching logic mirrors the
// heuristic used by the validator.
func attacksMitigatedBy(r ss7.Rule) []ss7.Attack {
	var out []ss7.Attack
	for _, a := range ss7.KnownAttacks() {
		if ruleCoversAttack(r, a) {
			out = append(out, a)
		}
	}
	return out
}

func ruleCoversAttack(r ss7.Rule, a ss7.Attack) bool {
	// direct opcode match
	if r.OpCode != 0 && r.OpCode != ss7.OpCodeAny {
		if a.RequiredRule.OpCode == r.OpCode {
			return true
		}
		for _, op := range a.RelatedOpCodes {
			if op == r.OpCode {
				return true
			}
		}
	}

	// GT based rules cover probing, enumeration and interconnect bypass
	if r.GT != "" {
		if a.RequiredRule.GT != "" || strings.Contains(strings.ToLower(a.Name), "gt") ||
			strings.Contains(strings.ToLower(a.Name), "probing") ||
			strings.Contains(strings.ToLower(a.Name), "enumeration") {
			return true
		}
	}

	// rate-limit rules cover flooding and fraud
	if r.RateLimit != "" {
		if a.RequiredRule.RateLimit != "" ||
			strings.Contains(strings.ToLower(a.Name), "flood") ||
			strings.Contains(strings.ToLower(a.Name), "fraud") {
			return true
		}
	}

	// default-deny covers opcode fuzzing
	if r.OpCode == ss7.OpCodeAny && strings.Contains(a.Name, "Fuzzing") {
		return true
	}

	// generous fallback for broad rules
	if strings.Contains(strings.ToLower(r.Description), "default-deny") && len(a.RelatedOpCodes) > 0 {
		return true
	}

	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
