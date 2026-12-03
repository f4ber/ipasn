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
	expected := "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com"
	if name != expected {
		t.Errorf("expected exact reference vector:\n%s\ngot:\n%s", expected, name)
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
		{"172.20.0.1", true},
		{"169.254.1.1", true},
		{"100.64.1.1", true},
		{"240.0.0.1", true},
		{"198.18.0.1", true},
		{"192.88.99.1", true},
		{"::1", true},
		{"fe80::1", true},
		{"fc00::1", true},
		{"2002::1", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"2606:4700::1", false},
	}

	for _, tc := range testCases {
		ip := net.ParseIP(tc.ip)
		isLocal, name, cidr := isSpecial(ip)
		if isLocal != tc.expected {
			t.Errorf("ip %s: expected special=%v, got %v (name: %q, cidr: %q)", tc.ip, tc.expected, isLocal, name, cidr)
		}
	}
}

func TestParseCymruTXT(t *testing.T) {
	// 1. Выбор более специфичного префикса (/20 вместо /13)
	txts := []string{
		"13335 | 104.16.0.0/13 | US | arin | 2014-03-28",
		"13335 | 104.18.0.0/20 | US | arin | 2014-03-28",
	}
	asnStr, prefixStr, primaryASN, err := parseCymruTXT(txts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if asnStr != "AS13335" || prefixStr != "104.18.0.0/20" || primaryASN != "13335" {
		t.Errorf("got asn=%s, prefix=%s, primary=%s; want AS13335, 104.18.0.0/20, 13335", asnStr, prefixStr, primaryASN)
	}

	// 2. Multiple Origin AS (MOAS)
	moasTXT := []string{
		"15169 13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11",
	}
	asnStr, prefixStr, primaryASN, err = parseCymruTXT(moasTXT)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if asnStr != "AS15169, AS13335" || prefixStr != "1.1.1.0/24" || primaryASN != "15169" {
		t.Errorf("got MOAS asn=%s, prefix=%s, primary=%s; want 'AS15169, AS13335', '1.1.1.0/24', '15169'", asnStr, prefixStr, primaryASN)
	}

	// 3. Пустой ответ
	_, _, _, err = parseCymruTXT(nil)
	if err == nil {
		t.Error("expected error for empty txts, got nil")
	}
}

func TestParseCymruASName(t *testing.T) {
	txt := "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
	name := parseCymruASName(txt)
	if name != "CLOUDFLARENET, US" {
		t.Errorf("got %q, want %q", name, "CLOUDFLARENET, US")
	}
}

func TestParseCymruWHOIS(t *testing.T) {
	sample := `
AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name
13335   | 104.18.1.79      | 104.18.0.0/20       | US | arin     | 2014-03-28 | CLOUDFLARENET, US
`
	target := net.ParseIP("104.18.1.79")
	info, err := parseCymruWHOIS(sample, target)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.ASN != "AS13335" {
		t.Errorf("got ASN %q, want AS13335", info.ASN)
	}
	if info.Prefix != "104.18.0.0/20" {
		t.Errorf("got Prefix %q, want 104.18.0.0/20", info.Prefix)
	}
	if info.ASName != "CLOUDFLARENET, US" {
		t.Errorf("got ASName %q, want 'CLOUDFLARENET, US'", info.ASName)
	}
	if info.IPv4Prefix != "104.18.0.0/20" {
		t.Errorf("got IPv4Prefix %q, want 104.18.0.0/20", info.IPv4Prefix)
	}

	// Несовпадающий IP
	otherIP := net.ParseIP("1.1.1.1")
	_, err = parseCymruWHOIS(sample, otherIP)
	if err == nil {
		t.Error("expected error for non-matching IP, got nil")
	}
}
