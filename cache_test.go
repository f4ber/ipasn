package main

import (
	"net"
	"testing"
)

func TestPrefixCache_LPM(t *testing.T) {
	cache := &PrefixCache{}

	// Добавляем менее специфичный префикс /16
	cache.Add(ASNInfo{
		IP:     "104.18.0.1",
		Prefix: "104.18.0.0/16",
		ASN:    "AS13335",
		ASName: "CLOUDFLARENET-WIDE",
	})

	// Добавляем более специфичный префикс /24
	cache.Add(ASNInfo{
		IP:     "104.18.1.1",
		Prefix: "104.18.1.0/24",
		ASN:    "AS13335",
		ASName: "CLOUDFLARENET-SPECIFIC",
	})

	// 1. IP 104.18.1.50 должен попасть в более специфичный /24
	info, found := cache.Find(net.ParseIP("104.18.1.50"))
	if !found {
		t.Fatalf("expected to find 104.18.1.50 in cache")
	}
	if info.Prefix != "104.18.1.0/24" {
		t.Errorf("expected LPM prefix 104.18.1.0/24, got %s", info.Prefix)
	}
	if info.ASName != "CLOUDFLARENET-SPECIFIC" {
		t.Errorf("expected specific ASName, got %s", info.ASName)
	}

	// 2. IP 104.18.2.50 не входит в /24, но входит в /16
	info2, found2 := cache.Find(net.ParseIP("104.18.2.50"))
	if !found2 {
		t.Fatalf("expected to find 104.18.2.50 in cache")
	}
	if info2.Prefix != "104.18.0.0/16" {
		t.Errorf("expected prefix 104.18.0.0/16, got %s", info2.Prefix)
	}

	// 3. IP 8.8.8.8 не должен найтись
	_, found3 := cache.Find(net.ParseIP("8.8.8.8"))
	if found3 {
		t.Errorf("expected 8.8.8.8 not to be found in cache")
	}
}

func TestPrefixCache_IPv6(t *testing.T) {
	cache := &PrefixCache{}

	cache.Add(ASNInfo{
		IP:     "2606:4700::6812:1",
		Prefix: "2606:4700::/32",
		ASN:    "AS13335",
		ASName: "CLOUDFLARENET",
	})

	info, found := cache.Find(net.ParseIP("2606:4700:4700::1111"))
	if !found {
		t.Fatalf("expected IPv6 to be found in cache")
	}
	if info.Prefix != "2606:4700::/32" {
		t.Errorf("expected 2606:4700::/32, got %s", info.Prefix)
	}
}
