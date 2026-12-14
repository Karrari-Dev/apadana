//go:build !linux

package l2tp

import "apadana.local/apadana/internal/domain/command"

func ApplySpeed(dir, name string, kbps *int64) error {
	if dir != ProductDirectory || !command.ValidLoginName(name) {
		return ErrInvalid
	}
	if kbps != nil && (*kbps < 0 || *kbps > 100000000) {
		return ErrInvalid
	}
	return nil
}
