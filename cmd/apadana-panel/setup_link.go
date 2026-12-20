package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"apadana.local/apadana/internal/app/panelapi"
	"apadana.local/apadana/internal/panel/identity"
)

func setupLink(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("setup-link", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "/etc/apadana/panel-api.json", "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *path == "" {
		_, _ = fmt.Fprintln(errOut, "usage: apadana-panel setup-link --config <file>")
		return 2
	}
	if os.Geteuid() == 0 {
		exe, err := os.Executable()
		if err != nil {
			return 1
		}
		cmd := exec.Command("runuser", "-u", "apadana", "--", exe, "setup-link", "--config", *path)
		cmd.Stdout = out
		cmd.Stderr = errOut
		if err = cmd.Run(); err != nil {
			return 1
		}
		return 0
	}
	cfg, err := panelapi.Load(*path)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "panel configuration is unreadable")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := panelapi.OpenPool(ctx, cfg.Postgres)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "panel database is unavailable")
		return 1
	}
	defer pool.Close()
	store, err := identity.NewStore(pool)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "panel database is unavailable")
		return 1
	}
	token, err := store.RotateSetup(ctx)
	if errors.Is(err, identity.ErrSetupComplete) {
		_, _ = fmt.Fprintln(errOut, "an administrator already exists")
		return 1
	}
	if err != nil || token == "" {
		_, _ = fmt.Fprintln(errOut, "setup link was not created")
		return 1
	}
	parsed, err := url.Parse(cfg.Origin)
	if err != nil || parsed.Host == "" {
		_, _ = fmt.Fprintln(errOut, "panel address is invalid")
		return 1
	}
	ep := loadPanelEndpoints(ctx, pool, cfg)
	base := strings.TrimRight(ep.PanelURL, "/")
	if base == "" {
		base = fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)
	}
	_, _ = fmt.Fprintf(out, "%s/setup?token=%s\n", base, token)
	return 0
}
