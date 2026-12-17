//go:build !unix

package pgpagent

import "net"

func listen(string) (net.Listener, error) { return nil, ErrUnsupported }
