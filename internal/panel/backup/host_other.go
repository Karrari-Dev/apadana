//go:build !linux

package backup

import "context"

func ServeQueue(context.Context, string, uint32, uint32) {}

func RunCommand(string, int, int, string) {}

func Dispatch(string, int, int, string) {}

func ApplySSL(string) error { return ErrFailed }

func RestartRuntimeServices() {}

var SyncRestoredOwnership func(uid, gid int, paths []string) error
var ResetRestoredNetworkArtifacts func()
