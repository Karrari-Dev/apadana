//go:build !linux

package panelapi

import "context"

func platformAllowed() error                                         { return ErrUnsupported }
func Load(string) (Config, error)                                    { return Config{}, ErrUnsupported }
func privateFile(string, int) ([]byte, error)                        { return nil, ErrUnsupported }
func Seat(context.Context, string, bool, string, string, string) int { return 2 }
