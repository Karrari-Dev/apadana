//go:build !linux

package install

func privateInput(string, int) ([]byte, error) { return nil, ErrUnsupported }
func LoadRequest(string) (Request, error)      { return Request{}, ErrUnsupported }
