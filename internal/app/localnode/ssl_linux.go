//go:build linux

package localnode

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"apadana.local/apadana/internal/app/sslhost"
)

func startCertificate(body string) error {
	if strings.HasPrefix(body, sslhost.ImportPrefix) {
		if _, err := sslhost.ParseImport(body); err != nil {
			return err
		}
		bin, err := os.Executable()
		if err != nil || bin == "" {
			return sslhost.ImportError("helper")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--wait", "--pipe", "--quiet", "--collect",
			"-p", "ProtectHome=no", "-p", "PrivateTmp=no", "-p", "RuntimeMaxSec=10s", bin, "ssl-issue", "--request", body)
		raw, err := cmd.CombinedOutput()
		if err == nil {
			return nil
		}
		return sslhost.ImportError(strings.TrimSpace(string(raw)))
	}
	req, err := sslhost.Parse(body)
	if err != nil {
		return err
	}
	bin, err := os.Executable()
	if err != nil || bin == "" {
		return err
	}
	unit := "apadana-certificate-" + strings.ReplaceAll(req.Hostname, ".", "-")
	if req.Renew {
		unit = "apadana-certificate-renew-" + strings.ReplaceAll(req.Hostname, ".", "-")
	}
	return exec.Command("/usr/bin/systemd-run", "--unit="+unit, "--collect", "-p", "ProtectSystem=no", "-p", "ProtectHome=no", bin, "ssl-issue", "--request", body).Run()
}
