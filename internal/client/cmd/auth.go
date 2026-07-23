package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var registerCmd = &cobra.Command{
	Use:   "register",
	Short: "Register a new user",
	RunE: func(cmd *cobra.Command, args []string) error {
		login, _ := cmd.Flags().GetString("login")
		password, _ := cmd.Flags().GetString("password")
		if login == "" || password == "" {
			return fmt.Errorf("--login and --password are required")
		}
		token, err := apiClient.Register(login, password)
		if err != nil {
			return err
		}
		if err = saveToken(token); err != nil {
			return fmt.Errorf("save token: %w", err)
		}
		fmt.Println("Registration successful. Token saved.")
		return nil
	},
}

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Log in",
	RunE: func(cmd *cobra.Command, args []string) error {
		login, _ := cmd.Flags().GetString("login")
		password, _ := cmd.Flags().GetString("password")
		if login == "" || password == "" {
			return fmt.Errorf("--login and --password are required")
		}
		token, err := apiClient.Login(login, password)
		if err != nil {
			return err
		}
		if err = saveToken(token); err != nil {
			return fmt.Errorf("save token: %w", err)
		}
		fmt.Println("Logged in. Token saved.")
		return nil
	},
}

func init() {
	for _, cmd := range []*cobra.Command{registerCmd, loginCmd} {
		cmd.Flags().String("login", "", "User login")
		cmd.Flags().String("password", "", "User password")
	}
}
