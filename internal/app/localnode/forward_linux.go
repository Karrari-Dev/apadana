//go:build linux

package localnode

import (
	"context"
	"errors"
	"os/exec"
	"strings"
)

var errTransit = errors.New("transit egress is not usable")

func ensureTransit(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return ctx.Err()
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		return err
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		return err
	}
	route, err := exec.CommandContext(ctx, ip, "-4", "route", "show", "default").Output()
	if err != nil {
		return err
	}
	egress, ok := egressName(string(route))
	program, ready := transitProgram(egress)
	if !ok || !ready {
		return errTransit
	}
	current, _ := exec.CommandContext(ctx, nft, "list", "table", "ip", "apadana_transit").CombinedOutput()
	if transitReady(string(current), egress) {
		return nil
	}
	_ = exec.CommandContext(ctx, nft, "delete", "table", "ip", "apadana_transit").Run()
	cmd := exec.CommandContext(ctx, nft, "-f", "-")
	cmd.Stdin = strings.NewReader(program)
	return cmd.Run()
}
