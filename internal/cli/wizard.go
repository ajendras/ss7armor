package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/AlecAivazis/survey/v2"
	"github.com/spf13/cobra"
	"github.com/user/ss7armor/internal/config"
	"github.com/user/ss7armor/internal/output"
)

var wizardCmd = &cobra.Command{
	Use:   "wizard",
	Short: "Interactive questionnaire that builds a custom SS7 firewall config",
	Long: `Launches a guided interview about your network size, threat model and vendor.
Maps the answers to an appropriate protection profile, generates the rule set,
renders it for the chosen vendor and optionally writes it to disk.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		answers := struct {
			NetworkSize string `survey:"networksize"`
			ThreatModel string `survey:"threatmodel"`
			Vendor      string `survey:"vendor"`
		}{}

		questions := []*survey.Question{
			{
				Name: "networksize",
				Prompt: &survey.Select{
					Message: "Approximate number of subscribers in your network?",
					Options: []string{
						"Small (<1 million)",
						"Medium (1-10 million)",
						"Large (>10 million)",
					},
					Default: "Medium (1-10 million)",
				},
			},
			{
				Name: "threatmodel",
				Prompt: &survey.Select{
					Message: "What are you most concerned about?",
					Options: []string{
						"Location tracking and enumeration",
						"SMS and voice interception",
						"Fraud and revenue loss",
						"Comprehensive protection against all known vectors",
					},
					Default: "Comprehensive protection against all known vectors",
				},
			},
			{
				Name: "vendor",
				Prompt: &survey.Select{
					Message: "Which vendor or stack do you use for SS7 signaling?",
					Options: []string{"Osmocom", "Open5GS", "Tekelec", "Generic"},
					Default: "Osmocom",
				},
			},
		}

		if err := survey.Ask(questions, &answers); err != nil {
			return fmt.Errorf("wizard cancelled or failed: %w", err)
		}

		profile := mapToProfile(answers.ThreatModel, answers.NetworkSize)
		vendor := mapToVendor(answers.Vendor)

		gen := config.NewGenerator()
		cfg, err := gen.Generate(profile)
		if err != nil {
			return fmt.Errorf("failed to generate config: %w", err)
		}

		rendered, err := output.Render(cfg, vendor, outputFormat)
		if err != nil {
			return fmt.Errorf("failed to render for vendor %s: %w", vendor, err)
		}

		fmt.Fprint(os.Stdout, rendered)

		if verbose {
			fmt.Fprintf(os.Stderr, "Wizard assembled %s profile (%d rules) for %s using %s vendor\n",
				profile, len(cfg.Rules), answers.NetworkSize, vendor)
		}

		// offer to persist the generated config
		var savePath string
		savePrompt := &survey.Input{
			Message: "Save this configuration to a file? (empty to skip)",
			Default: "ss7-firewall.yaml",
		}
		if err := survey.AskOne(savePrompt, &savePath); err == nil && savePath != "" {
			if err := os.WriteFile(savePath, []byte(rendered), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not save file: %v\n", err)
			} else {
				fmt.Printf("Saved to %s\n", savePath)
			}
		}

		return nil
	},
}

func mapToProfile(threat, size string) config.Profile {
	tl := strings.ToLower(threat)
	if strings.Contains(tl, "comprehensive") || strings.Contains(tl, "all") {
		return config.ProfileParanoid
	}
	if strings.Contains(tl, "fraud") || strings.Contains(strings.ToLower(size), "large") {
		return config.ProfileStrict
	}
	return config.ProfileBasic
}

func mapToVendor(v string) string {
	vl := strings.ToLower(v)
	switch {
	case strings.Contains(vl, "osmo"):
		return "osmo"
	case strings.Contains(vl, "open5gs") || strings.Contains(vl, "5gs"):
		return "open5gs"
	case strings.Contains(vl, "tekelec"):
		return "tekelec"
	default:
		return "generic"
	}
}

func init() {
	rootCmd.AddCommand(wizardCmd)
}
