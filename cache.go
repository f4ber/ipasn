package main

import (
	"net"
	"sync"
)

// CachedPrefix хранит маршрутизационную запись с префиксом.
type CachedPrefix struct {
	Net     *net.IPNet
	Prefix  string
	ASN     string
	ASName  string
	MaskLen int
	IsIPv6  bool
}

// PrefixCache потокобезопасно хранит найденные BGP-префиксы и выполняет Longest Prefix Match.
type PrefixCache struct {
	mu      sync.RWMutex
	entries []CachedPrefix
}

var globalCache = &PrefixCache{}

// Add сохраняет префикс и AS в кэш.
func (c *PrefixCache) Add(info ASNInfo) {
	if info.Prefix == "" || info.ASN == "" {
		return
	}
	_, ipnet, err := net.ParseCIDR(info.Prefix)
	if err != nil {
		return
	}
	maskLen, _ := ipnet.Mask.Size()
	isIPv6 := ipnet.IP.To4() == nil

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, entry := range c.entries {
		if entry.Net.String() == ipnet.String() {
			return
		}
	}

	c.entries = append(c.entries, CachedPrefix{
		Net:     ipnet,
		Prefix:  info.Prefix,
		ASN:     info.ASN,
		ASName:  info.ASName,
		MaskLen: maskLen,
		IsIPv6:  isIPv6,
	})
}

// Find выполняет поиск наиболее специфичного префикса (Longest Prefix Match) для заданного IP.
func (c *PrefixCache) Find(ip net.IP) (ASNInfo, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	bestMask := -1
	var best CachedPrefix
	found := false

	isIPv6 := ip.To4() == nil

	for _, entry := range c.entries {
		if entry.IsIPv6 != isIPv6 {
			continue
		}
		if entry.Net.Contains(ip) {
			if entry.MaskLen > bestMask {
				bestMask = entry.MaskLen
				best = entry
				found = true
			}
		}
	}

	if found {
		return ASNInfo{
			IP:      ip.String(),
			Prefix:  best.Prefix,
			ASN:     best.ASN,
			ASName:  best.ASName,
			Source:  "prefix-cache (" + best.Prefix + ")",
			IsLocal: false,
		}, true
	}
	return ASNInfo{}, false
}

// Clear очищает кэш (для тестов).
func (c *PrefixCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = nil
}
