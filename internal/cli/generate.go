package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/user/ss7armor/internal/config"
	"github.com/user/ss7armor/internal/output"
)

var (
	generateProfile string
	generateVendor  string
)

var generateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Generate SS7 firewall rules from a protection profile",
	Long: `Generates a complete firewall rule set from a high-level protection profile.
Supported profiles: basic, strict, paranoid.
The resulting config is rendered for the selected vendor (osmo, open5gs, tekelec, generic).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		profile := config.Profile(strings.ToLower(generateProfile))
		if err := validateProfile(profile); err != nil {
			return err
		}
		if err := validateVendor(generateVendor); err != nil {
			return err
		}

		gen := config.NewGenerator()
		cfg, err := gen.Generate(profile)
		if err != nil {
			return fmt.Errorf("failed to generate config for profile %q: %w", profile, err)
		}

		rendered, err := output.Render(cfg, generateVendor, outputFormat)
		if err != nil {
			return fmt.Errorf("failed to render config for vendor %q: %w", generateVendor, err)
		}

		if rendered == "" {
			return fmt.Errorf("renderer produced empty output")
		}

		fmt.Fprint(os.Stdout, rendered)
		if verbose {
			fmt.Fprintf(os.Stderr, "Generated %d rules for %s profile (vendor: %s, format: %s)\n",
				len(cfg.Rules), profile, generateVendor, outputFormat)
		}
		return nil
	},
}

func validateProfile(p config.Profile) error {
	switch p {
	case config.ProfileBasic, config.ProfileStrict, config.ProfileParanoid:
		return nil
	}
	return fmt.Errorf("invalid profile %q: must be one of basic, strict, paranoid", p)
}

func validateVendor(v string) error {
	switch strings.ToLower(v) {
	case "osmo", "osmocom", "open5gs", "tekelec", "generic", "iptables":
		return nil
	}
	return fmt.Errorf("invalid vendor %q: supported vendors are osmo, open5gs, tekelec, generic", v)
}

func init() {
	generateCmd.Flags().StringVarP(&generateProfile, "profile", "p", "strict", "Protection profile (basic|strict|paranoid)")
	generateCmd.Flags().StringVarP(&generateVendor, "vendor", "V", "osmo", "Target vendor (osmo|open5gs|tekelec|generic)")
	// --output and --verbose are inherited from root command

	rootCmd.AddCommand(generateCmd)
}
