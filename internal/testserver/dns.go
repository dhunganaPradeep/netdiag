package testserver

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

type dnsKind int

const (
	dnsA dnsKind = iota
	dnsAAAA
	dnsDual
	dnsNXDOMAIN
	dnsNodata
	dnsServfail
	dnsRefused
	dnsSilence
	dnsTrunc
	dnsCNAME
	dnsLoop
	dnsBrokenV6
)

type dnsServer struct {
	plans  map[string]dnsKind
	v4     net.IP
	v6     net.IP
	v6Drop net.IP
}

func (d dnsServer) answer(raw []byte, tcp bool) []byte {
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil || len(msg.Questions) != 1 {
		return nil
	}
	q := msg.Questions[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	kind, ok := d.plans[name]
	if !ok {
		kind = dnsNXDOMAIN
	}
	if kind == dnsSilence {
		return nil
	}
	if kind == dnsTrunc && !tcp {
		return packDNS(msg, dnsmessage.RCodeSuccess, nil, true)
	}
	rcode, answers := d.records(name, q.Type, kind)
	return packDNS(msg, rcode, answers, false)
}

func (d dnsServer) records(name string, qtype dnsmessage.Type, kind dnsKind) (dnsmessage.RCode, []dnsmessage.Resource) {
	switch kind {
	case dnsNXDOMAIN:
		return dnsmessage.RCodeNameError, nil
	case dnsNodata:
		return dnsmessage.RCodeSuccess, nil
	case dnsServfail:
		return dnsmessage.RCodeServerFailure, nil
	case dnsRefused:
		return dnsmessage.RCodeRefused, nil
	case dnsCNAME:
		return dnsmessage.RCodeSuccess, cnameChain(name, qtype, d.v4)
	case dnsLoop:
		return dnsmessage.RCodeSuccess, cnameLoop()
	case dnsTrunc:
		kind = dnsA
	}
	return dnsmessage.RCodeSuccess, d.addressRecords(name, qtype, kind)
}

func (d dnsServer) addressRecords(name string, qtype dnsmessage.Type, kind dnsKind) []dnsmessage.Resource {
	want4 := kind == dnsA || kind == dnsDual || kind == dnsBrokenV6
	v6 := d.v6
	if kind == dnsBrokenV6 {
		v6 = d.v6Drop
	}
	want6 := v6 != nil && (kind == dnsAAAA || kind == dnsDual || kind == dnsBrokenV6)
	switch qtype {
	case dnsmessage.TypeA:
		if !want4 {
			return nil
		}
		rec, err := aRecord(name, d.v4)
		if err != nil {
			return nil
		}
		return []dnsmessage.Resource{rec}
	case dnsmessage.TypeAAAA:
		if !want6 {
			return nil
		}
		rec, err := aaaaRecord(name, v6)
		if err != nil {
			return nil
		}
		return []dnsmessage.Resource{rec}
	default:
		return nil
	}
}

func cnameChain(qname string, qtype dnsmessage.Type, v4 net.IP) []dnsmessage.Resource {
	mid := "mid." + qname
	end := "end." + qname
	out := []dnsmessage.Resource{cnameRecord(qname, mid), cnameRecord(mid, end)}
	if qtype == dnsmessage.TypeA {
		if rec, err := aRecord(end, v4); err == nil {
			out = append(out, rec)
		}
	}
	return out
}

func cnameLoop() []dnsmessage.Resource {
	return []dnsmessage.Resource{
		cnameRecord("loop.test", "b.loop.test"),
		cnameRecord("b.loop.test", "loop.test"),
	}
}

func cnameRecord(owner, target string) dnsmessage.Resource {
	from, err := dnsmessage.NewName(owner + ".")
	if err != nil {
		return dnsmessage.Resource{}
	}
	to, err := dnsmessage.NewName(target + ".")
	if err != nil {
		return dnsmessage.Resource{}
	}
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name: from, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60,
		},
		Body: &dnsmessage.CNAMEResource{CNAME: to},
	}
}

func aRecord(owner string, ip net.IP) (dnsmessage.Resource, error) {
	name, err := dnsmessage.NewName(owner + ".")
	if err != nil {
		return dnsmessage.Resource{}, err
	}
	v4 := ip.To4()
	if v4 == nil {
		return dnsmessage.Resource{}, fmt.Errorf("dns A %s: not ipv4", owner)
	}
	var addr [4]byte
	copy(addr[:], v4)
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60,
		},
		Body: &dnsmessage.AResource{A: addr},
	}, nil
}

func aaaaRecord(owner string, ip net.IP) (dnsmessage.Resource, error) {
	name, err := dnsmessage.NewName(owner + ".")
	if err != nil {
		return dnsmessage.Resource{}, err
	}
	v6 := ip.To16()
	if v6 == nil || ip.To4() != nil {
		return dnsmessage.Resource{}, fmt.Errorf("dns AAAA %s: not ipv6", owner)
	}
	var addr [16]byte
	copy(addr[:], v6)
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60,
		},
		Body: &dnsmessage.AAAAResource{AAAA: addr},
	}, nil
}

func packDNS(q dnsmessage.Message, rcode dnsmessage.RCode, answers []dnsmessage.Resource, truncated bool) []byte {
	out := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 q.ID,
			Response:           true,
			Authoritative:      true,
			Truncated:          truncated,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: q.Questions,
		Answers:   answers,
	}
	raw, err := out.Pack()
	if err != nil {
		return nil
	}
	return raw
}

func serveDNS(ctx context.Context, conn net.PacketConn, tcpLn net.Listener, answer func([]byte, bool) []byte) {
	go func() {
		<-ctx.Done()
		_ = conn.Close()
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
	}()
	go readUDP(conn, answer)
	if tcpLn == nil {
		return
	}
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go serveDNSTCP(c, answer)
		}
	}()
}

func readUDP(conn net.PacketConn, answer func([]byte, bool) []byte) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		from := addr
		go func() {
			resp := answer(pkt, false)
			if len(resp) == 0 {
				return
			}
			_, _ = conn.WriteTo(resp, from)
		}()
	}
}

func serveDNSTCP(conn net.Conn, answer func([]byte, bool) []byte) {
	defer func() { _ = conn.Close() }()
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > 65535 {
		return
	}
	q := make([]byte, n)
	if _, err := io.ReadFull(conn, q); err != nil {
		return
	}
	resp := answer(q, true)
	if len(resp) == 0 || len(resp) > 65535 {
		return
	}
	out := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(out[:2], uint16(len(resp))) //nolint:gosec // G115 checked len(resp) <= 65535
	copy(out[2:], resp)
	_, _ = conn.Write(out)
}
