package config

import (
	"fmt"
	"os"

	"github.com/user/ss7armor/internal/ss7"
	"gopkg.in/yaml.v3"
)

type Profile string

const (
	// ProfileBasic blocks the highest-impact attack vectors with a minimal rule set.
	ProfileBasic Profile = "basic"
	// ProfileStrict adds rate-limiting and additional opcode/GT filters; recommended for production.
	ProfileStrict Profile = "strict"
	// ProfileParanoid applies aggressive default-deny semantics together with tight rate limits.
	ProfileParanoid Profile = "paranoid"
)

type Config struct {
	Profile string     `yaml:"profile"`
	Rules   []ss7.Rule `yaml:"rules"`
}

type Generator struct{}

// NewGenerator returns a ready-to-use generator for profile-based rule sets.
func NewGenerator() *Generator {
	return &Generator{}
}

// Generate returns a complete firewall configuration for the requested protection level.
// The resulting Config can be passed directly to output.Render.
func (g *Generator) Generate(p Profile) (Config, error) {
	if err := validateProfile(p); err != nil {
		return Config{}, err
	}

	rules := generateRules(p)
	return Config{
		Profile: string(p),
		Rules:   rules,
	}, nil
}

func validateProfile(p Profile) error {
	switch p {
	case ProfileBasic, ProfileStrict, ProfileParanoid:
		return nil
	}
	return fmt.Errorf("invalid profile %q: must be one of basic, strict, paranoid", p)
}

// generateRules returns the concrete rule list for a given profile.
// Rules are ordered from most specific to most general.
func generateRules(p Profile) []ss7.Rule {
	// base rules that every profile receives
	rules := []ss7.Rule{
		{
			OpCode:      45,
			Description: "Block SendRoutingInfo (SRI) - primary vector for location tracking",
		},
		{
			OpCode:      71,
			Description: "Block AnyTimeInterrogation (ATI)",
		},
		{
			OpCode:      85,
			Description: "Block ProvideSubscriberInfo (PSI) - subscriber data leak",
		},
	}

	switch p {
	case ProfileBasic:
		rules = append(rules, ss7.Rule{
			OpCode:      46,
			Description: "Block SendRoutingInfoForSM - prevents SMS redirection",
		})
		return rules

	case ProfileStrict:
		rules = append(rules, []ss7.Rule{
			{
				OpCode:      58,
				Description: "Block InsertSubscriberData - used for silent SMS and call interception",
			},
			{
				OpCode:      67,
				Description: "Block ForwardSM - SMS interception vector",
			},
			{
				OpCode:      3,
				Description: "Block CancelLocation unless from a trusted partner",
			},
			{
				OpCode:      55,
				Description: "Block DeleteSubscriberData denial-of-service",
			},
			{
				GT:          "447.*",
				Description: "Block known attacker GT prefix (UK)",
			},
			{
				GT:          "49.*",
				Description: "Block known attacker GT prefix (Germany)",
			},
			{
				OpCode:     2,
				RateLimit:  "10/m",
				Description: "Rate-limit UpdateLocation to mitigate roaming fraud",
			},
			{
				OpCode:      0,
				Description: "Default-deny any unmapped MAP opcode",
			},
		}...)
		return rules

	case ProfileParanoid:
		rules = append(rules, []ss7.Rule{
			{
				OpCode:      58,
				Description: "Block InsertSubscriberData - used for silent SMS and call interception",
			},
			{
				OpCode:      67,
				Description: "Block ForwardSM - SMS interception vector",
			},
			{
				OpCode:      3,
				Description: "Block CancelLocation unless from a trusted partner",
			},
			{
				OpCode:      55,
				Description: "Block DeleteSubscriberData denial-of-service",
			},
			{
				OpCode:      24,
				Description: "Block PurgeMS",
			},
			{
				OpCode:      87,
				Description: "Block SendAuthenticationInfo flooding",
			},
			{
				GT:          "447.*",
				Description: "Block known attacker GT prefix (UK)",
			},
			{
				GT:          "49.*",
				Description: "Block known attacker GT prefix (Germany)",
			},
			{
				GT:          "1[0-9].*",
				Description: "Block North-American suspicious GT ranges",
			},
			{
				OpCode:     2,
				RateLimit:  "5/m",
				Description: "Aggressive rate-limit on UpdateLocation",
			},
			{
				OpCode:      0,
				Description: "Default-deny any unmapped MAP opcode",
			},
			{
				GT:          ".*",
				Description: "Catch-all GT block (paranoid mode)",
			},
		}...)
		return rules
	}

	// unreachable because of validateProfile
	return rules
}

// Load reads and unmarshals a Config from a YAML file.
// Used by the validate and explain subcommands.
func Load(path string) (Config, error) {
	if path == "" {
		return Config{}, fmt.Errorf("config path cannot be empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("failed to read config file %q: %w", path, err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("config file %q is not valid YAML: %w", path, err)
	}
	if len(c.Rules) == 0 {
		return Config{}, fmt.Errorf("config contains no rules")
	}
	return c, nil
}
