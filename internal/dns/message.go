package dns

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const ednsUDPSize = 1232

func newQueryID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("dns query id: %w", err)
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func absoluteName(name string) (string, error) {
	name = normName(name)
	if name == "" {
		return "", errors.New("empty dns name")
	}
	return name + ".", nil
}

func normName(name string) string {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	return strings.ToLower(name)
}

func buildQuery(id uint16, name string, qtype dnsmessage.Type) ([]byte, error) {
	abs, err := absoluteName(name)
	if err != nil {
		return nil, err
	}
	qname, err := dnsmessage.NewName(abs)
	if err != nil {
		return nil, fmt.Errorf("build dns query: %w", err)
	}
	opt := dnsmessage.ResourceHeader{}
	if err := opt.SetEDNS0(ednsUDPSize, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, fmt.Errorf("build dns query: %w", err)
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               id,
			RecursionDesired: true,
			OpCode:           0,
		},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
		Additionals: []dnsmessage.Resource{{
			Header: opt,
			Body:   &dnsmessage.OPTResource{},
		}},
	}
	raw, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("build dns query: %w", err)
	}
	return raw, nil
}

func responseHeader(raw []byte) (dnsmessage.Header, error) {
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil {
		return dnsmessage.Header{}, fmt.Errorf("dns response header: %w", err)
	}
	return h, nil
}

func parseResponse(raw []byte, wantID uint16, wantName string, wantType dnsmessage.Type) (dnsmessage.Message, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return dnsmessage.Message{}, fmt.Errorf("dns response: %w", err)
	}
	if !msg.Response || msg.ID != wantID {
		return dnsmessage.Message{}, errors.New("dns response: id or flags do not match the query")
	}
	if len(msg.Questions) != 1 {
		return dnsmessage.Message{}, errors.New("dns response: want one question")
	}
	q := msg.Questions[0]
	if q.Type != wantType || normName(q.Name.String()) != normName(wantName) {
		return dnsmessage.Message{}, errors.New("dns response: question does not match the query")
	}
	return msg, nil
}

func rcodeString(r dnsmessage.RCode) string {
	switch r {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE(%d)", uint16(r))
	}
}
