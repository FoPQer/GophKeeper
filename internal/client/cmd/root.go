// Package cmd contains Cobra commands for the GophKeeper CLI client.
package cmd

import (
	"fmt"
	"os"

	"github.com/FopQer/GophKeeper/internal/client/apiclient"
	"github.com/spf13/cobra"
)

var (
	serverURL string
	tokenFile string
	apiClient *apiclient.Client
)

// Root is the root CLI command.
var Root = &cobra.Command{
	Use:   "gophkeeper",
	Short: "GophKeeper — private data manager",
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		apiClient = apiclient.New(serverURL)
		token := loadToken()
		if token != "" {
			apiClient.SetToken(token)
		}
		return nil
	},
}

func init() {
	Root.PersistentFlags().StringVar(&serverURL, "server", "http://localhost:8080", "GophKeeper server address")
	Root.PersistentFlags().StringVar(&tokenFile, "token-file", defaultTokenFile(), "File for storing the JWT token")

	Root.AddCommand(registerCmd, loginCmd, secretCmd, versionCmd)
}

func defaultTokenFile() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".gophkeeper_token"
	}
	return home + "/.gophkeeper_token"
}

// saveToken writes the JWT to the token file.
func saveToken(token string) error {
	return os.WriteFile(tokenFile, []byte(token), 0o600)
}

// loadToken reads the JWT from the token file; returns an empty string on error.
func loadToken() string {
	data, err := os.ReadFile(tokenFile)
	if err != nil {
		return ""
	}
	return string(data)
}

// fatalf prints an error message to stderr and exits the process.
func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
