package main

import (
	"net"
	"testing"
)

func TestReverseDNSName_IPv4(t *testing.T) {
	ip := net.ParseIP("104.18.1.79")
	name, err := reverseDNSName(ip)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	expected := "79.1.18.104.origin.asn.cymru.com"
	if name != expected {
		t.Errorf("expected %s, got %s", expected, name)
	}
}

func TestReverseDNSName_IPv6(t *testing.T) {
	ip := net.ParseIP("2001:db8::1")
	name, err := reverseDNSName(ip)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	expectedSuffix := ".origin6.asn.cymru.com"
	if len(name) <= len(expectedSuffix) || name[len(name)-len(expectedSuffix):] != expectedSuffix {
		t.Errorf("expected suffix %s, got %s", expectedSuffix, name)
	}
	// Первый полубайт от ::1 должен быть 1.0.0.0...
	if name[:8] != "1.0.0.0." {
		t.Errorf("expected start with 1.0.0.0., got %s", name[:8])
	}
}

func TestSpecialNetworks(t *testing.T) {
	testCases := []struct {
		ip       string
		expected bool
	}{
		{"127.0.0.1", true},
		{"192.168.1.1", true},
		{"10.20.30.40", true},
		{"::1", true},
		{"fe80::1", true},
		{"fc00::1", true},
		{"8.8.8.8", false},
		{"2606:4700::1", false},
	}

	for _, tc := range testCases {
		ip := net.ParseIP(tc.ip)
		isLocal := false
		for _, sp := range specialNetworks {
			if sp.net.Contains(ip) {
				isLocal = true
				break
			}
		}
		if isLocal != tc.expected {
			t.Errorf("ip %s: expected local=%v, got %v", tc.ip, tc.expected, isLocal)
		}
	}
}
