package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	outputFormat string
	verbose      bool
)

var rootCmd = &cobra.Command{
	Use:     "ss7armor",
	Short:   "SS7 Armor — Generates, validates and explains SS7 firewall configs",
	Long: `SS7 Armor turns high-level protection goals into vendor-ready firewall rules.
Defend mobile networks from signaling attacks with profile-based generation,
validation against known attack vectors, plain-English explanations,
lab environments, and multi-vendor exports (Osmocom, Open5GS, Tekelec).`,
	Version:       "0.1.0",
	SilenceUsage:  true,
	SilenceErrors: true,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&outputFormat, "output", "o", "text", "Output format (text|yaml|json)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Enable verbose output")

	// Subcommands (generate, validate, explain, wizard, etc.) register themselves
	// via their own init() functions in the respective files.
}
