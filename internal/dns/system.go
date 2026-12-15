package dns

import (
	"context"
	"errors"
	"net"
	"runtime"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/target"
)

// ipLooker is the subset of net.Resolver used when classification is degraded.
type ipLooker func(ctx context.Context, network, host string) ([]net.IP, error)

type systemResolver struct {
	lookup ipLooker
}

func newSystemResolver() *systemResolver {
	r := &net.Resolver{}
	return &systemResolver{lookup: r.LookupIP}
}

// Lookup uses the system resolver. TTLs and the CNAME chain are unavailable.
func (s *systemResolver) Lookup(ctx context.Context, name string, qtype RRType) Answer {
	network := "ip4"
	if qtype == TypeAAAA {
		network = "ip6"
	}
	start := time.Now()
	if err := ctx.Err(); err != nil {
		return Answer{Class: ClassTimeout, Duration: time.Since(start), Resolver: "system", Err: err}
	}
	ips, err := s.lookup(ctx, network, name)
	ans := Answer{Duration: time.Since(start), Resolver: "system"}
	if err != nil {
		ans.Class = classifySystemError(err)
		ans.Err = err
		if ans.Class == ClassServfail {
			ans.RCode = "SERVFAIL"
		}
		return ans
	}
	for _, ip := range ips {
		if qtype == TypeA {
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			ans.Addrs = append(ans.Addrs, Address{IP: v4.String()})
			continue
		}
		if ip.To4() != nil {
			continue
		}
		ans.Addrs = append(ans.Addrs, Address{IP: ip.String()})
	}
	if len(ans.Addrs) == 0 {
		ans.Class = ClassNodata
		ans.RCode = "NOERROR"
		return ans
	}
	ans.Class = ClassOK
	ans.RCode = "NOERROR"
	return ans
}

func classifySystemError(err error) string {
	if err == nil {
		return ClassOK
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ClassTimeout
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		switch {
		case dnsErr.IsTimeout:
			return ClassTimeout
		case dnsErr.IsNotFound:
			return ClassDegradedNotFound
		case dnsErr.Err == "server misbehaving":
			return ClassServfail
		}
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return ClassTimeout
	}
	return ClassNetwork
}

// SystemOptions selects nameservers for NewSystem.
type SystemOptions struct {
	// Server is the --dns-server value. Empty reads ResolvConf.
	Server string
	// ResolvConf is the resolv.conf path. Empty uses /etc/resolv.conf.
	ResolvConf string

	ex     Exchanger
	lookup ipLooker
}

// NewSystem builds the stub resolver, or the system resolver on Windows when no server is set.
// On Windows, an empty Server uses net.Resolver and marks the check degraded.
func NewSystem(tgt target.Target, opts SystemOptions) (*Check, error) {
	return newCheck(tgt, runtime.GOOS, opts)
}

func newCheck(tgt target.Target, goos string, opts SystemOptions) (*Check, error) {
	if opts.Server != "" {
		addr, err := ParseServer(opts.Server)
		if err != nil {
			return nil, err
		}
		r, err := newStub([]string{addr}, opts.ex)
		if err != nil {
			return nil, err
		}
		return &Check{target: tgt, resolver: r}, nil
	}
	if goos == "windows" {
		lookup := opts.lookup
		var resolver Resolver
		if lookup != nil {
			resolver = &systemResolver{lookup: lookup}
		} else {
			resolver = newSystemResolver()
		}
		return &Check{target: tgt, resolver: resolver, degraded: true}, nil
	}
	path := opts.ResolvConf
	if path == "" {
		path = defaultResolvConf
	}
	servers, err := readResolvServers(path)
	if err != nil || len(servers) == 0 {
		servers = defaultServers()
	}
	r, err := newStub(servers, opts.ex)
	if err != nil {
		return nil, err
	}
	return &Check{target: tgt, resolver: r}, nil
}
