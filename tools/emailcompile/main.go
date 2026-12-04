// Package main implements a pure-Go offline email template compiler with deterministic CSS inlining and drift checking.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	if err := runCLI(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "emailcompile: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(args []string, errOut io.Writer) error {
	fs := flag.NewFlagSet("emailcompile", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var opts Options
	fs.StringVar(&opts.SrcDir, "src", "", "source templates directory containing *.html.tmpl, *.txt.tmpl, *.subject.tmpl")
	fs.StringVar(&opts.PartialsDir, "partials", "", "shared partials directory (defaults to <src>/partials when present)")
	fs.StringVar(&opts.StylesPath, "styles", "", "shared CSS stylesheet path (defaults to <src>/styles.css when present)")
	fs.StringVar(&opts.OutDir, "out", "", "output directory for compiled dist/*.tmpl files")
	fs.BoolVar(&opts.Check, "check", false, "verify compiled output byte-for-byte against -out without writing")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	return Run(opts)
}
