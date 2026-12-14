package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"apadana.local/apadana/internal/agent/nodeagent"
	"apadana.local/apadana/internal/panel/nodesvc"
)

func agentStop(err error) string {
	switch {
	case errors.Is(err, nodesvc.ErrPanel):
		return "panel address was rejected"
	case errors.Is(err, nodesvc.ErrInvalid):
		return "node request was rejected"
	case strings.Contains(err.Error(), "panel rejected"):
		return "panel rejected the node"
	case strings.Contains(err.Error(), "listener"):
		return "a selected listener did not start"
	case strings.Contains(err.Error(), "token"):
		return "enrollment was rejected"
	default:
		text := err.Error()
		low := strings.ToLower(text)
		if strings.Contains(low, "certificate") || strings.Contains(low, "tls") || strings.Contains(low, "connection refused") || strings.Contains(low, "no such host") {
			return "panel rejected the node"
		}
		if len(text) > 0 && len(text) < 100 && !strings.Contains(text, "://") && !strings.Contains(low, "token") && !strings.Contains(low, "password") && !strings.Contains(low, "private") {
			return text
		}
		return "node agent stopped"
	}
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: apadana-agent install | run | ports | reconnect | remove")
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	if len(args) > 0 && args[0] == "seat" {
		if len(args) == 5 && args[1] == "drop" {
			return nodeagent.ReleaseSeat(ctx, args[2], args[3], args[4])
		}
		if len(args) != 4 {
			return 2
		}
		return nodeagent.SeatHook(ctx, args[1], args[2], args[3])
	}
	switch args[0] {
	case "install":
		err = nodeagent.Install(ctx, args[1:], os.Stdin, os.Stdout)
	case "run":
		err = nodeagent.Run(ctx)
	case "ports":
		err = nodeagent.Ports(ctx, args[1:])
	case "reconnect":
		panel := ""
		if len(args) >= 3 && args[1] == "--panel" {
			panel = args[2]
		}
		err = nodeagent.Reconnect(panel)
	case "remove":
		err = nodeagent.Remove(ctx)
	default:
		fmt.Fprintln(os.Stderr, "usage: apadana-agent install | run | ports | reconnect | remove")
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, agentStop(err))
		return 1
	}
	return 0
}
