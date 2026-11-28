package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/user/ss7armor/internal/config"
	"github.com/user/ss7armor/internal/explain"
	"github.com/user/ss7armor/internal/ss7"
)

var explainCmd = &cobra.Command{
	Use:   "explain [config-file]",
	Short: "Convert rules into plain-English explanations with risk context",
	Long: `Parses a generated config and prints a human-readable description for every MAP/TCAP rule.
Includes related attack names and why the rule matters.
If no file is supplied, a default strict profile is generated and explained.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		var cfg config.Config
		var err error

		if len(args) > 0 {
			cfg, err = config.Load(args[0])
			if err != nil {
				return fmt.Errorf("could not load config %s: %w", args[0], err)
			}
		} else {
			// default to explaining a strict profile when no file given
			gen := config.NewGenerator()
			cfg, err = gen.Generate(config.ProfileStrict)
			if err != nil {
				return fmt.Errorf("failed to generate default config for explanation: %w", err)
			}
			fmt.Println("Explaining default STRICT profile (use a config file argument to explain custom rules)")
			fmt.Println(strings.Repeat("=", 72))
		}

		if len(cfg.Rules) == 0 {
			return fmt.Errorf("config contains no rules to explain")
		}

		fmt.Println("SS7 RULE EXPLANATIONS")
		fmt.Println(strings.Repeat("=", 72))
		fmt.Printf("Total rules: %d\n\n", len(cfg.Rules))

		for i, rule := range cfg.Rules {
			fmt.Printf("Rule %d — %s\n", i+1, ruleID(rule))
			fmt.Println(explain.Explain(rule))
			fmt.Println(strings.Repeat("─", 72))
		}

		if verbose {
			fmt.Fprintf(os.Stderr, "Explained %d rules using %d known attack mappings\n",
				len(cfg.Rules), len(ss7.KnownAttacks()))
		}
		return nil
	},
}

// ruleID returns a short identifier for a rule for display purposes.
func ruleID(r ss7.Rule) string {
	if r.GT != "" {
		return fmt.Sprintf("GT:%s", r.GT)
	}
	if r.OpCode != 0 {
		return fmt.Sprintf("OP:%d", r.OpCode)
	}
	return "ANY"
}

func init() {
	rootCmd.AddCommand(explainCmd)
}
