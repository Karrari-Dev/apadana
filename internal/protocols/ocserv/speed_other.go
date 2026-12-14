//go:build !linux

package ocserv

func (*Running) ApplySpeeds([]SpeedLimit) error { return ErrDaemon }

func (*Running) MergeSpeeds([]SpeedLimit) error { return ErrDaemon }
