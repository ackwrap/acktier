package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
)

func runTrustImport(args []string) {
	fs := flag.NewFlagSet("trust-import", flag.ExitOnError)
	file := fs.String("file", "", "Public trust.json to import")
	fromStdin := fs.Bool("stdin", false, "Read public trust.json from stdin")
	save := fs.String("save", "", "Path for the validated public trust document")
	_ = fs.Parse(args)
	hasFile := strings.TrimSpace(*file) != ""
	if fs.NArg() != 0 || strings.TrimSpace(*save) == "" || hasFile == *fromStdin {
		fatalf("trust-import requires --save and exactly one of --file or --stdin")
	}
	var (
		trust owner.Trust
		err   error
	)
	if *fromStdin {
		trust, err = importTrustReader(os.Stdin, *save)
	} else {
		trust, err = importTrust(*file, *save)
	}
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
	return persistValidatedTrust(trust, save)
}

func importTrustReader(r io.Reader, save string) (owner.Trust, error) {
	raw, err := io.ReadAll(io.LimitReader(r, owner.MaxTrust+1))
	if err != nil {
		return owner.Trust{}, err
	}
	if len(raw) > owner.MaxTrust {
		return owner.Trust{}, errors.New("trust.json exceeds the maximum size")
	}
	trust, err := owner.DecodeTrust(raw)
	if err != nil {
		return owner.Trust{}, fmt.Errorf("validate trust.json: %w", err)
	}
	return persistValidatedTrust(trust, save)
}

func persistValidatedTrust(trust owner.Trust, save string) (owner.Trust, error) {
	raw, err := json.Marshal(trust)
	if err != nil {
		return owner.Trust{}, err
	}
	if err := secfile.WritePrivate(save, raw); err != nil {
		return owner.Trust{}, fmt.Errorf("save imported trust: %w", err)
	}
	return trust, nil
}
