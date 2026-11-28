package ss7

// Attack describes a known SS7 attack vector together with the minimal rule
// required to block it. The catalog is used by the validator and explainer.
type Attack struct {
	Name           string   `yaml:"name" json:"name"`
	Description    string   `yaml:"description" json:"description"`
	RequiredRule   Rule     `yaml:"required_rule" json:"required_rule"`
	RiskLevel      string   `yaml:"risk_level" json:"risk_level"`
	RelatedOpCodes []int    `yaml:"related_opcodes" json:"related_opcodes"`
}

// catalog is an immutable, hard-coded list of 18 well-known SS7 attacks.
// It is deliberately kept in sync with the heuristic in internal/config/validator.go.
var catalog = []Attack{
	{
		Name:        "Location Tracking via SRI",
		Description: "Attacker sends SendRoutingInfo queries to the HLR to obtain a subscriber’s current MSC, IMSI and location information.",
		RequiredRule: Rule{
			OpCode:      MAP_SEND_ROUTING_INFO,
			Description: "Block SRI from untrusted STPs",
		},
		RiskLevel:      "Critical",
		RelatedOpCodes: []int{MAP_SEND_ROUTING_INFO},
	},
	{
		Name:        "AnyTimeInterrogation (ATI) Attack",
		Description: "AnyTimeInterrogation permits real-time location and status queries without subscriber consent.",
		RequiredRule: Rule{
			OpCode:      MAP_ANY_TIME_INTERROGATION,
			Description: "Block ATI from external networks",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{MAP_ANY_TIME_INTERROGATION},
	},
	{
		Name:        "ProvideSubscriberInfo Information Disclosure",
		Description: "PSI leaks detailed subscriber data (location, IMSI, state) to unauthorized parties.",
		RequiredRule: Rule{
			OpCode:      MAP_PROVIDE_SUBSCRIBER_INFO,
			Description: "Block PSI queries",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{MAP_PROVIDE_SUBSCRIBER_INFO},
	},
	{
		Name:        "SendRoutingInfoForSM Redirection",
		Description: "SRI-for-SM can be abused to redirect SMS traffic to an attacker-controlled SMSC.",
		RequiredRule: Rule{
			OpCode:      MAP_SEND_ROUTING_INFO_FOR_SM,
			Description: "Block SRI-for-SM",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{MAP_SEND_ROUTING_INFO_FOR_SM},
	},
	{
		Name:        "InsertSubscriberData based Call Interception",
		Description: "ISD messages can silently alter subscriber profiles to enable lawful-intercept-style eavesdropping.",
		RequiredRule: Rule{
			OpCode:      MAP_INSERT_SUBSCRIBER_DATA,
			Description: "Block ISD from non-partner networks",
		},
		RiskLevel:      "Critical",
		RelatedOpCodes: []int{MAP_INSERT_SUBSCRIBER_DATA},
	},
	{
		Name:        "ForwardSM SMS Interception",
		Description: "ForwardShortMessage can be used to read, modify or redirect mobile-terminated SMS.",
		RequiredRule: Rule{
			OpCode:      MAP_FORWARD_SM,
			Description: "Block ForwardSM",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{MAP_FORWARD_SM},
	},
	{
		Name:        "UpdateLocation Roaming Fraud",
		Description: "Fraudulent UpdateLocation requests from foreign networks enable premium-rate billing abuse.",
		RequiredRule: Rule{
			OpCode:      MAP_UPDATE_LOCATION,
			RateLimit:   "10/m",
			Description: "Rate-limit UpdateLocation from untrusted partners",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{MAP_UPDATE_LOCATION},
	},
	{
		Name:        "CancelLocation DoS",
		Description: "CancelLocation messages can forcibly detach subscribers, creating a denial-of-service condition.",
		RequiredRule: Rule{
			OpCode:      MAP_CANCEL_LOCATION,
			Description: "Block CancelLocation unless from trusted HLR",
		},
		RiskLevel:      "Medium",
		RelatedOpCodes: []int{MAP_CANCEL_LOCATION},
	},
	{
		Name:        "DeleteSubscriberData DoS",
		Description: "DeleteSubscriberData removes profile data from the VLR, forcing repeated attach procedures.",
		RequiredRule: Rule{
			OpCode:      MAP_DELETE_SUBSCRIBER_DATA,
			Description: "Block DSD from external entities",
		},
		RiskLevel:      "Medium",
		RelatedOpCodes: []int{MAP_DELETE_SUBSCRIBER_DATA},
	},
	{
		Name:        "PurgeMS DoS",
		Description: "PurgeMS forces the network to delete MS data, causing repeated location updates and signaling load.",
		RequiredRule: Rule{
			OpCode:      MAP_PURGE_MS,
			Description: "Block PurgeMS",
		},
		RiskLevel:      "Medium",
		RelatedOpCodes: []int{MAP_PURGE_MS},
	},
	{
		Name:        "SendAuthenticationInfo Flooding",
		Description: "Flooding the AuC with SendAuthenticationInfo requests can exhaust authentication vectors.",
		RequiredRule: Rule{
			OpCode:      MAP_SEND_AUTHENTICATION_INFO,
			RateLimit:   "5/m",
			Description: "Rate-limit SAI requests",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{MAP_SEND_AUTHENTICATION_INFO},
	},
	{
		Name:        "HLR Enumeration",
		Description: "Systematic SRI/ATI queries with guessed MSISDNs reveal valid IMSI ranges.",
		RequiredRule: Rule{
			GT:          ".*",
			Description: "Restrict GTs permitted to query HLR",
		},
		RiskLevel:      "Medium",
		RelatedOpCodes: []int{MAP_SEND_ROUTING_INFO, MAP_ANY_TIME_INTERROGATION},
	},
	{
		Name:        "IMSI Catcher",
		Description: "SS7-based IMSI catchers force handsets to reveal their IMSI via location or identity requests.",
		RequiredRule: Rule{
			OpCode:      MAP_PROVIDE_SUBSCRIBER_INFO,
			Description: "Block PSI used by fake base stations",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{MAP_PROVIDE_SUBSCRIBER_INFO},
	},
	{
		Name:        "Premium Rate SMS Fraud",
		Description: "Abuse of SS7 routing to deliver premium-rate SMS and siphon revenue.",
		RequiredRule: Rule{
			OpCode:      MAP_FORWARD_SM,
			Description: "Filter ForwardSM to premium short codes",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{MAP_FORWARD_SM},
	},
	{
		Name:        "Signaling Interconnect Bypass",
		Description: "Direct signaling to core nodes bypassing legitimate interconnect agreements.",
		RequiredRule: Rule{
			GT:          GTUKAttacks,
			Description: "Block suspicious international GT prefixes",
		},
		RiskLevel:      "Medium",
		RelatedOpCodes: []int{},
	},
	{
		Name:        "TCAP Dialog Flooding",
		Description: "Opening excessive TCAP dialogs exhausts memory and processing capacity on signaling nodes.",
		RequiredRule: Rule{
			RateLimit:   "20/s",
			Description: "Global TCAP dialog rate limit",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{},
	},
	{
		Name:        "GT Probing from Untrusted Networks",
		Description: "Mapping of network topology by probing many Global Titles from external networks.",
		RequiredRule: Rule{
			GT:          GTDEAttacks,
			Description: "Block GTs originating from known high-risk countries",
		},
		RiskLevel:      "Medium",
		RelatedOpCodes: []int{},
	},
	{
		Name:        "MAP Opcode Fuzzing",
		Description: "Sending unexpected or malformed MAP opcodes to trigger parser bugs or node crashes.",
		RequiredRule: Rule{
			OpCode:      OpCodeAny,
			Description: "Default-deny any unmapped MAP opcode",
		},
		RiskLevel:      "High",
		RelatedOpCodes: []int{OpCodeAny},
	},
}

// KnownAttacks returns a copy of the embedded catalog so callers cannot mutate it.
func KnownAttacks() []Attack {
	c := make([]Attack, len(catalog))
	copy(c, catalog)
	return c
}

// AttackByName returns the attack with the given name (case-sensitive) and a boolean
// indicating whether it was found.
func AttackByName(name string) (Attack, bool) {
	for _, a := range catalog {
		if a.Name == name {
			return a, true
		}
	}
	return Attack{}, false
}

// AttackCount returns the total number of attacks in the catalog.
func AttackCount() int {
	return len(catalog)
}
