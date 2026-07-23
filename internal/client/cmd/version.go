package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

// BuildVersion and BuildDate are injected via ldflags at build time:
//
//	-ldflags "-X github.com/FopQer/GophKeeper/internal/client/cmd.BuildVersion=v1.0.0
//	          -X github.com/FopQer/GophKeeper/internal/client/cmd.BuildDate=2025-01-01"
var (
	// BuildVersion is the client binary version.
	BuildVersion = "dev"
	// BuildDate is the client binary build date.
	BuildDate = "unknown"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print client version and build date",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("GophKeeper client %s (built %s)\n", BuildVersion, BuildDate)
	},
}
