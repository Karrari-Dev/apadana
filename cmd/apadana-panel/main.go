package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"apadana.local/apadana/internal/app/install"
	"apadana.local/apadana/internal/app/localnode"
	"apadana.local/apadana/internal/app/panelapi"
	"apadana.local/apadana/internal/app/sslhost"
	"apadana.local/apadana/internal/panel/backup"
)

var sourceCommit = "development"

func panelSeat(args []string, errOut io.Writer) int {
	config := ""
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" && i+1 < len(args) {
			config = args[i+1]
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	if config == "" || len(rest) != 4 {
		_, _ = fmt.Fprintln(errOut, "invalid seat arguments")
		return 2
	}
	action, username, protocol, instance := rest[0], rest[1], rest[2], rest[3]
	switch protocol {
	case "openvpn", "wireguard", "anyconnect", "l2tp", "l2tp_ipsec":
	default:
		_, _ = fmt.Fprintln(errOut, "invalid seat arguments")
		return 2
	}
	if action != "hold" && action != "drop" {
		_, _ = fmt.Fprintln(errOut, "invalid seat arguments")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return panelapi.Seat(ctx, config, action == "drop", username, protocol, instance)
}

func sslIssue(args []string, errOut io.Writer) int {
	flags := flag.NewFlagSet("ssl-issue", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	line := flags.String("request", "", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *line == "" {
		_, _ = fmt.Fprintln(errOut, "invalid certificate request")
		return 2
	}
	if strings.HasPrefix(*line, sslhost.ImportPrefix) {
		req, err := sslhost.ParseImport(*line)
		if err == nil {
			err = sslhost.Import(req)
		}
		if err != nil {
			_, _ = fmt.Fprintln(errOut, sslhost.ImportCode(err))
			return 1
		}
		return 0
	}
	req, err := sslhost.Parse(*line)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "invalid certificate request")
		return 2
	}
	if err = sslhost.Run(req); err != nil {
		_, _ = fmt.Fprintln(errOut, sslhost.PublicError(err.Error()))
		return 1
	}
	return 0
}

func backupJob(args []string, errOut io.Writer) int {
	flags := flag.NewFlagSet("backup-job", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	journal := flags.String("journal", "", "")
	uid := flags.Int("uid", 0, "")
	gid := flags.Int("gid", 0, "")
	body := flags.String("command", "", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !filepath.IsAbs(*journal) || *uid <= 0 || *gid <= 0 {
		_, _ = fmt.Fprintln(errOut, "invalid backup job")
		return 2
	}
	if _, _, _, _, ok := backup.ParseCommand(*body); !ok {
		_, _ = fmt.Fprintln(errOut, "invalid backup job")
		return 2
	}
	runBackupJob(*journal, *uid, *gid, *body)
	return 0
}

var runBackupJob = backup.RunCommand

func init() {
	backup.SyncRestoredOwnership = install.SyncRestoredOwnership
	backup.ResetRestoredNetworkArtifacts = install.ResetRestoredNetworkArtifacts
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
func run(args []string, out, errOut io.Writer) int {
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		_, _ = fmt.Fprintf(out, "apadana-panel %s (%s)\n", localnode.Version, sourceCommit)
		return 0
	}
	if len(args) > 0 && args[0] == "ssl-issue" {
		return sslIssue(args[1:], errOut)
	}
	if len(args) > 0 && args[0] == "backup-job" {
		return backupJob(args[1:], errOut)
	}
	if len(args) > 0 && (args[0] == "openvpn-seat" || args[0] == "l2tp-seat") {
		return localnode.ProtocolSeatCommand(strings.TrimSuffix(args[0], "-seat"), args[1:])
	}
	if len(args) > 0 && args[0] == "seat" {
		return panelSeat(args[1:], errOut)
	}
	if len(args) > 0 && args[0] == "setup-link" {
		return setupLink(args[1:], out, errOut)
	}
	if len(args) > 0 && isHost(args[0]) {
		return hostCommand(args[0], args[1:], out, errOut)
	}
	if len(args) == 0 || (args[0] != "local-node" && args[0] != "serve" && args[0] != "install" && args[0] != "install-refresh" && args[0] != "install-refresh-local-node" && args[0] != "install-publish-units" && args[0] != "install-migrate" && args[0] != "network-up" && args[0] != "postgres-bootstrap") {
		_, _ = fmt.Fprintln(errOut, "usage: apadana-panel version | serve --config <absolute-file> | local-node --config <absolute-file> | install --request <private-file> | install-refresh --request <private-file> | install-refresh-local-node --request <private-file> | install-publish-units | install-migrate")
		return 2
	}
	role := args[0]
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if role == "install-publish-units" {
		if len(args) != 1 {
			_, _ = fmt.Fprintln(errOut, "invalid unit publication arguments")
			return 2
		}
		result, e := install.PublishUnits(ctx)
		if e != nil {
			return installExit(e, errOut)
		}
		_, _ = fmt.Fprintf(out, "units published; receipt_revision=%d replay=%t units=%s\n", result.ReceiptRevision, result.Replay, strings.Join(result.Published, ","))
		return 0
	}
	if role == "install-refresh-local-node" {
		flags := flag.NewFlagSet(role, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		path := flags.String("request", "", "root-private local-node release refresh request")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *path == "" {
			_, _ = fmt.Fprintln(errOut, "invalid local-node refresh arguments")
			return 2
		}
		request, e := install.LoadReleaseRefreshRequest(*path)
		if e != nil {
			return installExit(e, errOut)
		}
		result, e := install.RefreshLocalNode(ctx, request)
		if e != nil {
			return installExit(e, errOut)
		}
		_, _ = fmt.Fprintf(out, "local-node release refreshed; receipt_revision=%d replay=%t\n", result.ReceiptRevision, result.Replay)
		return 0
	}
	if role == "install-refresh" {
		flags := flag.NewFlagSet(role, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		path := flags.String("request", "", "root-private release refresh request")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *path == "" {
			_, _ = fmt.Fprintln(errOut, "invalid refresh arguments")
			return 2
		}
		request, e := install.LoadReleaseRefreshRequest(*path)
		if e != nil {
			return installExit(e, errOut)
		}
		result, e := install.RefreshExisting(ctx, request)
		if e != nil {
			return installExit(e, errOut)
		}
		_, _ = fmt.Fprintf(out, "release refreshed; receipt_revision=%d replay=%t\n", result.ReceiptRevision, result.Replay)
		return 0
	}
	if role == "network-up" || role == "postgres-bootstrap" || role == "install-migrate" {
		if len(args) != 1 {
			_, _ = fmt.Fprintln(errOut, "invalid fixed helper arguments")
			return 2
		}
		var e error
		if role == "network-up" {
			e = install.NetworkUp(ctx)
		} else if role == "postgres-bootstrap" {
			e = install.PostgresBootstrap(ctx)
		} else {
			e = install.MigrateExisting(ctx)
		}
		return installExit(e, errOut)
	}
	if role == "install" {
		flags := flag.NewFlagSet(role, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		path := flags.String("request", "", "root-private installation request")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *path == "" {
			_, _ = fmt.Fprintln(errOut, "invalid install arguments")
			return 2
		}
		request, e := install.LoadRequest(*path)
		if e != nil {
			return installExit(e, errOut)
		}
		result, e := install.Apply(ctx, request)
		if e != nil {
			return installExit(e, errOut)
		}
		_, _ = fmt.Fprintf(out, "installation %s; completed=%d unchanged=%d blocked=%d\n", result.State, result.Completed, result.Unchanged, result.Blocked)
		return 0
	}
	flags := flag.NewFlagSet(role, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "private role configuration")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *path == "" {
		_, _ = fmt.Fprintf(errOut, "invalid %s arguments\n", role)
		return 2
	}
	var err error
	if role == "serve" {
		var cfg panelapi.Config
		cfg, err = panelapi.Load(*path)
		if err == nil {
			err = panelapi.Run(ctx, cfg)
		}
	} else {
		var cfg localnode.Config
		cfg, err = localnode.Load(*path)
		if err == nil {
			err = localnode.Run(ctx, cfg)
		}
	}
	if err == nil || errors.Is(err, context.Canceled) {
		return 0
	}

	kind := "runtime"
	switch {
	case errors.Is(err, localnode.ErrConfig):
		kind = "config"
	case errors.Is(err, localnode.ErrInterface):
		kind = "interface"
	case errors.Is(err, context.DeadlineExceeded):
		kind = "deadline"
	}
	_, _ = fmt.Fprintf(errOut, "%s stopped: %s\n", role, kind)
	return 1
}

func installExit(err error, out io.Writer) int {
	if err == nil {
		return 0
	}
	code := "unavailable"
	for _, item := range []struct {
		err  error
		code string
	}{
		{install.ErrInvalid, "invalid_private_input"}, {install.ErrDenied, "denied"},
		{install.ErrUnsupported, "unsupported_platform"}, {install.ErrBootIdentity, "network_boot_identity_unavailable"}, {install.ErrDependency, "dependency_unavailable"},
		{install.ErrConflict, "unknown_existing_resource"}, {install.ErrDrift, "owned_resource_changed"},
		{install.ErrStorage, "storage_unavailable"}, {install.ErrNetwork, "network_unavailable"},
		{install.ErrPartial, "partial_requires_recovery"}, {install.ErrBusy, "operation_busy"},
		{context.Canceled, "cancelled"}, {context.DeadlineExceeded, "deadline"},
	} {
		if errors.Is(err, item.err) {
			code = item.code
			break
		}
	}
	_, _ = fmt.Fprintln(out, "installation/helper stopped: "+code)
	return 1
}
