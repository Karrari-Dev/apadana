//go:build !linux && !windows

package journal

import "os"

func verifyDirectoryInfo(os.FileInfo, bool) error { return ErrUnsafePath }
func verifyFileInfo(os.FileInfo) error            { return ErrUnsafePath }
func verifyHandle(*os.File) error                 { return ErrUnsafePath }
func verifyExistingHandle(string) error           { return ErrUnsafePath }
func openPrivateFile(string) (*os.File, error)    { return nil, ErrUnsafePath }
func lockOwner(*os.File) error                    { return ErrUnsafePath }
func unlockOwner(*os.File) error                  { return nil }
func syncDirectory(string) error                  { return ErrUnsafePath }
