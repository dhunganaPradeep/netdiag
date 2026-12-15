//go:build linux

package testserver

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

func listenBlackhole() (string, func(), error) {
	// A backlog of 1 is the smallest queue this kernel honors. One completed
	// handshake fills it; a later dial never finishes. Go's net.Listen uses
	// somaxconn, which is too deep to fill portably.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return "", nil, fmt.Errorf("blackhole socket: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		_ = syscall.Close(fd)
		return "", nil, fmt.Errorf("blackhole reuseaddr: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		_ = syscall.Close(fd)
		return "", nil, fmt.Errorf("blackhole bind: %w", err)
	}
	if err := syscall.Listen(fd, 1); err != nil {
		_ = syscall.Close(fd)
		return "", nil, fmt.Errorf("blackhole listen: %w", err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		_ = syscall.Close(fd)
		return "", nil, fmt.Errorf("blackhole name: %w", err)
	}
	bound, ok := sa.(*syscall.SockaddrInet4)
	if !ok {
		_ = syscall.Close(fd)
		return "", nil, errors.New("blackhole name: not an IPv4 socket")
	}
	addr := net.JoinHostPort("127.0.0.1", itoa(bound.Port))
	held, err := fillBacklog(bound.Port)
	if err != nil {
		_ = syscall.Close(fd)
		closeRaw(held)
		return "", nil, fmt.Errorf("blackhole fill %s: %w", addr, err)
	}
	stop := func() {
		closeRaw(held)
		_ = syscall.Close(fd)
	}
	return addr, stop, nil
}

// fillBacklog occupies the accept queue with blocking connects. A net.Dial
// against this listener can observe a completed handshake and still not
// return, so the filler does not use it. The connect that finds the queue
// full is closed; it never entered the accept queue.
func fillBacklog(port int) ([]int, error) {
	var held []int
	for range 64 {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			return held, err
		}
		tv := syscall.NsecToTimeval((50 * time.Millisecond).Nanoseconds())
		if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv); err != nil {
			_ = syscall.Close(fd)
			return held, err
		}
		err = syscall.Connect(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}})
		if err != nil {
			_ = syscall.Close(fd)
			if len(held) == 0 {
				return nil, err
			}
			return held, nil
		}
		held = append(held, fd)
	}
	return held, errors.New("accept queue did not block")
}

func closeRaw(fds []int) {
	for _, fd := range fds {
		_ = syscall.Close(fd)
	}
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}
