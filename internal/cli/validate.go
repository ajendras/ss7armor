package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/user/ss7armor/internal/config"
	"gopkg.in/yaml.v3"
)

var validateFile string

var validateCmd = &cobra.Command{
	Use:   "validate [config-file]",
	Short: "Validate firewall config against known SS7 attack vectors",
	Long: `Loads a config (YAML or JSON) and runs it against an embedded database of 18 known SS7 attacks.
Produces a risk report with score, gaps, and recommended fixes.
Reads from stdin if no file is provided.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		var cfg config.Config
		var err error

		if len(args) > 0 {
			validateFile = args[0]
		}

		if validateFile != "" {
			cfg, err = config.Load(validateFile)
			if err != nil {
				return fmt.Errorf("failed to load config from %s: %w", validateFile, err)
			}
		} else {
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				return fmt.Errorf("failed to read from stdin: %w", err)
			}
			if len(data) == 0 {
				return fmt.Errorf("no config provided: supply a file or pipe YAML to stdin")
			}
			if err = yaml.Unmarshal(data, &cfg); err != nil {
				return fmt.Errorf("invalid config YAML/JSON: %w", err)
			}
		}

		if len(cfg.Rules) == 0 {
			return fmt.Errorf("loaded config contains no rules")
		}

		report, err := config.Validate(cfg)
		if err != nil {
			return fmt.Errorf("validation failed: %w", err)
		}

		if err = renderValidationReport(report, outputFormat); err != nil {
			return fmt.Errorf("failed to render report: %w", err)
		}

		if report.Score > 30 && verbose {
			fmt.Fprintln(os.Stderr, "\nUse 'ss7armor generate --profile paranoid' to close remaining gaps.")
		}

		if report.Score > 50 {
			os.Exit(1)
		}
		return nil
	},
}

func renderValidationReport(r config.Report, format string) error {
	switch strings.ToLower(format) {
	case "json":
		// For brevity we emit a minimal structured output; a full JSON marshaller
		// would be added in a future output package extension.
		fmt.Printf(`{"score":%d,"blocked":%d,"total":%d,"gaps":%d}`+"\n",
			r.Score, r.Blocked, r.Total, len(r.Gaps))
	case "yaml":
		fmt.Println("# Validation Report")
		fmt.Printf("score: %d\n", r.Score)
		fmt.Printf("blocked: %d/%d\n", r.Blocked, r.Total)
		if len(r.Gaps) > 0 {
			fmt.Println("gaps:")
			for _, g := range r.Gaps {
				fmt.Printf("  - %s\n", g)
			}
		}
	default: // text (default)
		accent := ""
		if r.Score <= 30 {
			accent = "✅"
		} else if r.Score <= 60 {
			accent = "⚠️"
		} else {
			accent = "❌"
		}

		fmt.Printf("\n%s SS7 CONFIG VALIDATION REPORT\n", accent)
		fmt.Println(strings.Repeat("─", 50))
		fmt.Printf("Risk Score     : %d/100\n", r.Score)
		fmt.Printf("Rules Blocked  : %d of %d known attack vectors\n", r.Blocked, r.Total)
		fmt.Println()

		if len(r.Gaps) == 0 {
			fmt.Println("No gaps detected. Configuration appears robust against all catalogued attacks.")
		} else {
			fmt.Printf("The following %d attack vectors are not fully covered:\n\n", len(r.Gaps))
			for i, gap := range r.Gaps {
				fmt.Printf("  %2d. %s\n", i+1, gap)
			}
			fmt.Println("\nRecommendation: raise protection profile or add explicit rules for the gaps above.")
		}

		if len(r.TopPermitted) > 0 {
			fmt.Println("\nTop 5 still-permitted attacks:")
			for i, a := range r.TopPermitted {
				if i >= 5 {
					break
				}
				fmt.Printf("  • %s\n", a)
			}
		}
	}
	return nil
}

func init() {
	validateCmd.Flags().StringVarP(&validateFile, "file", "f", "", "Config file to validate (YAML). If omitted reads from stdin.")
	rootCmd.AddCommand(validateCmd)
}
