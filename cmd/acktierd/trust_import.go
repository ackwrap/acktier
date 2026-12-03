package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
)

func runTrustImport(args []string) {
	fs := flag.NewFlagSet("trust-import", flag.ExitOnError)
	file := fs.String("file", "", "Public trust.json to import")
	save := fs.String("save", "", "Path for the validated public trust document")
	_ = fs.Parse(args)
	if fs.NArg() != 0 || strings.TrimSpace(*file) == "" || strings.TrimSpace(*save) == "" {
		fatalf("trust-import requires --file and --save")
	}
	trust, err := importTrust(*file, *save)
	if err != nil {
		fatalf("%v", err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(trust); err != nil {
		fatalf("%v", err)
	}
}

func importTrust(file, save string) (owner.Trust, error) {
	info, err := os.Stat(file)
	if err != nil {
		return owner.Trust{}, err
	}
	if !info.Mode().IsRegular() {
		return owner.Trust{}, errors.New("trust.json must be a regular file")
	}
	trust, err := owner.LoadTrust(file)
	if err != nil {
		return owner.Trust{}, fmt.Errorf("validate trust.json: %w", err)
	}
	raw, err := json.Marshal(trust)
	if err != nil {
		return owner.Trust{}, err
	}
	if err := secfile.WritePrivate(save, raw); err != nil {
		return owner.Trust{}, fmt.Errorf("save imported trust: %w", err)
	}
	return trust, nil
}
