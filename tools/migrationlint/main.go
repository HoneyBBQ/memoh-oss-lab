package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	migrationsDir := flag.String("migrations", "db/migrations", "path to centralized SQL migrations directory")
	domainsDir := flag.String("domains", "domains", "path to isolated domains directory")
	flag.Parse()

	violations, err := Lint(*migrationsDir, *domainsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "migrationlint: %v\n", err)
		os.Exit(1)
	}

	if len(violations) > 0 {
		for _, v := range violations {
			fmt.Fprintf(os.Stderr, "%s\n", v.String())
		}
		fmt.Fprintf(os.Stderr, "migrationlint failed with %d violation(s)\n", len(violations))
		os.Exit(1)
	}
}
