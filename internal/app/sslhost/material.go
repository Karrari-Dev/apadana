package sslhost

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func Dir(root, surface string, reseller int64, host string) string {
	if root == "" {
		root = Root
	}
	return filepath.Join(root, surface, strconv.FormatInt(reseller, 10), host)
}

func Write(dir, certPEM, keyPEM string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0644); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0600)
}

func Present(dir string) bool {
	cert, certErr := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	key, keyErr := os.ReadFile(filepath.Join(dir, "privkey.pem"))
	return certErr == nil && keyErr == nil && strings.Contains(string(cert), "BEGIN CERTIFICATE") && strings.Contains(string(key), "PRIVATE KEY")
}

func Remove(dir string) {
	_ = os.RemoveAll(dir)
}

func WriteStatus(dir, status, detail string) error {
	return WriteProgress(dir, status, detail, "")
}

func WriteProgress(dir, status, detail string, stage Stage) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	text := status + "\n" + strings.ReplaceAll(detail, "\n", " ") + "\n" + string(stage) + "\n"
	return writeFile(filepath.Join(dir, "status.txt"), text, 0644)
}

func ReadStatus(dir string) (string, string, bool) {
	status, detail, _, ok := ReadProgress(dir)
	return status, detail, ok
}

func ReadProgress(dir string) (string, string, Stage, bool) {
	f, err := os.Open(filepath.Join(dir, "status.txt"))
	if err != nil {
		return "", "", "", false
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(body) > 1024 {
		return "", "", "", false
	}
	lines := strings.SplitN(string(body), "\n", 4)
	if len(lines) == 0 || (lines[0] != "active" && lines[0] != "error" && lines[0] != "pending") {
		return "", "", "", false
	}
	var detail string
	var stage Stage
	if len(lines) > 1 {
		detail = lines[1]
	}
	if len(lines) > 2 && validStage(Stage(lines[2])) {
		stage = Stage(lines[2])
	}
	return lines[0], detail, stage, true
}

func writeFile(path, text string, mode os.FileMode) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".ssl-next-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.WriteString(text); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
