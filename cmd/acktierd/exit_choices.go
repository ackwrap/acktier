package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func runInternetExit(w io.Writer, api string, args []string) error {
	dc := client.NewDaemonClient(api, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	switch {
	case len(args) == 2 && args[0] == "list":
		v, err := dc.InternetExits(ctx, args[1])
		if err != nil {
			return err
		}
		return writeIndentedJSON(w, v)
	case len(args) == 3 && args[0] == "select":
		v, err := dc.InternetExits(ctx, args[1])
		if err != nil {
			return err
		}
		id := args[2]
		if id == "default" {
			id = ""
		}
		return dc.SelectInternetExit(ctx, args[1], v.Selected, id)
	case (len(args) == 1 || len(args) == 2) && args[0] == "publish":
		var cfg *types.ExitPublication
		if len(args) == 2 {
			data, err := os.ReadFile(args[1])
			if err != nil {
				return err
			}
			cfg = new(types.ExitPublication)
			if err := json.Unmarshal(data, cfg); err != nil {
				return err
			}
		}
		out, err := dc.ExitPublication(ctx, cfg)
		if err != nil {
			return err
		}
		return writeIndentedJSON(w, out)
	default:
		return errors.New("usage: acktierd exit-upstream list <exit> | select <exit> <id|default> | publish [config.json]")
	}
}
