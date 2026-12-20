//go:build !linux

package install

func SyncRestoredOwnership(int, int, []string) error { return nil }
func ResetRestoredNetworkArtifacts() {}
