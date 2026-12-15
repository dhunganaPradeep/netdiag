package testserver

import (
	"errors"
	"testing"
)

func TestValidateBind(t *testing.T) {
	t.Parallel()
	if err := validateBind("127.0.0.1", false); err != nil {
		t.Fatal(err)
	}
	if err := validateBind("::1", false); err != nil {
		t.Fatal(err)
	}
	err := validateBind("192.0.2.10", false)
	var refused *ErrNonLocal
	if !errors.As(err, &refused) {
		t.Fatalf("got %v", err)
	}
	if err := validateBind("192.0.2.10", true); err != nil {
		t.Fatal(err)
	}
	if err := validateBind("0.0.0.0", false); err == nil {
		t.Fatal("unspecified address was accepted")
	}
	if err := validateBind("not-an-ip", true); err == nil {
		t.Fatal("name was accepted")
	}
}

func TestParseAdvertise(t *testing.T) {
	t.Parallel()
	ip, err := parseAdvertise("", false)
	if err != nil || ip != nil {
		t.Fatalf("empty %v %v", ip, err)
	}
	ip, err = parseAdvertise("192.0.2.10", false)
	if err != nil || ip.String() != "192.0.2.10" {
		t.Fatalf("v4 %v %v", ip, err)
	}
	if _, err := parseAdvertise("0.0.0.0", false); err == nil {
		t.Fatal("unspecified v4 was accepted")
	}
	if _, err := parseAdvertise("2001:db8::1", false); err == nil {
		t.Fatal("ipv6 was accepted as advertise-ip")
	}
	ip, err = parseAdvertise("2001:db8::1", true)
	if err != nil || ip.String() != "2001:db8::1" {
		t.Fatalf("v6 %v %v", ip, err)
	}
	if _, err := parseAdvertise("::", true); err == nil {
		t.Fatal("unspecified v6 was accepted")
	}
	if _, err := parseAdvertise("192.0.2.10", true); err == nil {
		t.Fatal("ipv4 was accepted as advertise-ip6")
	}
}
