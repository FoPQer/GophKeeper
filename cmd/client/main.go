// Package main is the GophKeeper CLI client entry point.
package main

import (
	"fmt"
	"os"

	"github.com/FopQer/GophKeeper/internal/client/cmd"
)

func main() {
	if err := cmd.Root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
