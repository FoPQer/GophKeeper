package cmd

import (
	"encoding/base64"
	"fmt"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

var secretCmd = &cobra.Command{
	Use:   "secret",
	Short: "Manage secrets",
}

var secretListCmd = &cobra.Command{
	Use:   "list",
	Short: "List secrets",
	RunE: func(cmd *cobra.Command, args []string) error {
		sinceStr, _ := cmd.Flags().GetString("since")
		var since time.Time
		if sinceStr != "" {
			t, err := time.Parse(time.RFC3339, sinceStr)
			if err != nil {
				return fmt.Errorf("--since: invalid RFC3339 format")
			}
			since = t
		}
		secrets, err := apiClient.ListSecrets(since)
		if err != nil {
			return err
		}
		if len(secrets) == 0 {
			fmt.Println("No secrets found.")
			return nil
		}
		for _, s := range secrets {
			fmt.Printf("[%s] %s  type:%s  v%d  updated:%s\n",
				s.ID, s.Name, s.Type, s.Version, s.UpdatedAt.Local().Format("2006-01-02 15:04:05"))
		}
		return nil
	},
}

var secretGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Get a secret by UUID",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := uuid.Parse(args[0])
		if err != nil {
			return fmt.Errorf("invalid UUID: %w", err)
		}
		s, err := apiClient.GetSecret(id)
		if err != nil {
			return err
		}
		fmt.Printf("ID:       %s\n", s.ID)
		fmt.Printf("Type:     %s\n", s.Type)
		fmt.Printf("Name:     %s\n", s.Name)
		fmt.Printf("Metadata: %s\n", s.Metadata)
		fmt.Printf("Version:  %d\n", s.Version)
		fmt.Printf("Data:     %s\n", string(s.Data))
		return nil
	},
}

var secretAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a secret",
	RunE: func(cmd *cobra.Command, args []string) error {
		typ, _ := cmd.Flags().GetString("type")
		name, _ := cmd.Flags().GetString("name")
		meta, _ := cmd.Flags().GetString("metadata")
		dataStr, _ := cmd.Flags().GetString("data")
		b64, _ := cmd.Flags().GetBool("base64")

		if name == "" || typ == "" || dataStr == "" {
			return fmt.Errorf("--name, --type and --data are required")
		}
		data := []byte(dataStr)
		if b64 {
			var err error
			data, err = base64.StdEncoding.DecodeString(dataStr)
			if err != nil {
				return fmt.Errorf("base64 decode: %w", err)
			}
		}
		s, err := apiClient.CreateSecret(domain.SecretType(typ), name, meta, data)
		if err != nil {
			return err
		}
		fmt.Printf("Secret created: %s\n", s.ID)
		return nil
	},
}

var secretUpdateCmd = &cobra.Command{
	Use:   "update <id>",
	Short: "Update a secret",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := uuid.Parse(args[0])
		if err != nil {
			return fmt.Errorf("invalid UUID: %w", err)
		}
		name, _ := cmd.Flags().GetString("name")
		meta, _ := cmd.Flags().GetString("metadata")
		dataStr, _ := cmd.Flags().GetString("data")
		b64, _ := cmd.Flags().GetBool("base64")

		data := []byte(dataStr)
		if b64 && dataStr != "" {
			data, err = base64.StdEncoding.DecodeString(dataStr)
			if err != nil {
				return fmt.Errorf("base64 decode: %w", err)
			}
		}
		if err = apiClient.UpdateSecret(id, name, meta, data); err != nil {
			return err
		}
		fmt.Println("Secret updated.")
		return nil
	},
}

var secretDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Delete a secret",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := uuid.Parse(args[0])
		if err != nil {
			return fmt.Errorf("invalid UUID: %w", err)
		}
		if err = apiClient.DeleteSecret(id); err != nil {
			return err
		}
		fmt.Println("Secret deleted.")
		return nil
	},
}

func init() {
	secretListCmd.Flags().String("since", "", "Return only secrets updated after this time (RFC3339)")

	secretAddCmd.Flags().String("type", "", fmt.Sprintf("Secret type: %s|%s|%s|%s",
		domain.SecretTypeLoginPassword, domain.SecretTypeText,
		domain.SecretTypeBinary, domain.SecretTypeCard))
	secretAddCmd.Flags().String("name", "", "Secret name")
	secretAddCmd.Flags().String("metadata", "", "Metadata")
	secretAddCmd.Flags().String("data", "", "Data (text or base64 when --base64 is set)")
	secretAddCmd.Flags().Bool("base64", false, "Decode --data from base64")

	secretUpdateCmd.Flags().String("name", "", "New name")
	secretUpdateCmd.Flags().String("metadata", "", "New metadata")
	secretUpdateCmd.Flags().String("data", "", "New data")
	secretUpdateCmd.Flags().Bool("base64", false, "Decode --data from base64")

	secretCmd.AddCommand(secretListCmd, secretGetCmd, secretAddCmd, secretUpdateCmd, secretDeleteCmd)
}
