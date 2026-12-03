package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ASNInfo хранит строго типизированную информацию о маршрутизации IP-адреса.
type ASNInfo struct {
	IP      string `json:"ip"`
	Prefix  string `json:"prefix,omitempty"`
	ASN     string `json:"as_number,omitempty"`
	ASName  string `json:"as_name,omitempty"`
	Source  string `json:"source,omitempty"`
	IsLocal bool   `json:"is_local,omitempty"`
}

// LookupResult хранит итоговый результат для одного введенного домена или URL.
type LookupResult struct {
	Input   string    `json:"input"`
	Domain  string    `json:"domain"`
	Records []ASNInfo `json:"records,omitempty"`
	Error   string    `json:"error,omitempty"`
}

var sharedHTTPTransport = &http.Transport{
	MaxIdleConns:        100,
	MaxIdleConnsPerHost: 20,
	IdleConnTimeout:     90 * time.Second,
	DialContext: (&net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext,
}

var sharedHTTPClient = &http.Client{
	Transport: sharedHTTPTransport,
}

type specialNet struct {
	net  *net.IPNet
	name string
}

var specialNetworks = func() []specialNet {
	defs := []struct {
		cidr string
		name string
	}{
		// IPv4
		{"10.0.0.0/8", "Private Network (RFC 1918)"},
		{"172.16.0.0/12", "Private Network (RFC 1918)"},
		{"192.168.0.0/16", "Private Network (RFC 1918)"},
		{"127.0.0.0/8", "Loopback (RFC 1122)"},
		{"169.254.0.0/16", "Link-Local (RFC 3927)"},
		{"100.64.0.0/10", "Carrier-Grade NAT (RFC 6598)"},
		{"192.0.2.0/24", "TEST-NET-1 (RFC 5737)"},
		{"198.51.100.0/24", "TEST-NET-2 (RFC 5737)"},
		{"203.0.113.0/24", "TEST-NET-3 (RFC 5737)"},
		{"0.0.0.0/8", "Current Network (RFC 1122)"},
		{"224.0.0.0/4", "Multicast (RFC 5771)"},
		// IPv6
		{"::1/128", "Loopback (RFC 4291)"},
		{"::/128", "Unspecified (RFC 4291)"},
		{"fe80::/10", "Link-Local Unicast (RFC 4291)"},
		{"fc00::/7", "Unique Local Address (RFC 4193)"},
		{"2001:db8::/32", "Documentation (RFC 3849)"},
		{"ff00::/8", "Multicast (RFC 4291)"},
	}
	out := make([]specialNet, 0, len(defs))
	for _, d := range defs {
		_, ipnet, err := net.ParseCIDR(d.cidr)
		if err == nil {
			out = append(out, specialNet{net: ipnet, name: d.name})
		}
	}
	return out
}()

// reverseDNSName формирует имя для обратного DNS-запроса к Team Cymru (IPv4 или IPv6).
func reverseDNSName(ip net.IP) (string, error) {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", v4[3], v4[2], v4[1], v4[0]), nil
	}
	v6 := ip.To16()
	if v6 == nil {
		return "", errors.New("некорректный IP-адрес")
	}

	// Для IPv6 каждый полубайт (nibble) разворачивается в обратном порядке:
	// b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com
	var nibbles [64]byte
	idx := 0
	for i := 15; i >= 0; i-- {
		b := v6[i]
		low := b & 0x0f
		high := (b >> 4) & 0x0f
		nibbles[idx] = hexChar(low)
		idx++
		nibbles[idx] = '.'
		idx++
		nibbles[idx] = hexChar(high)
		idx++
		nibbles[idx] = '.'
		idx++
	}
	return string(nibbles[:idx]) + "origin6.asn.cymru.com", nil
}

func hexChar(b byte) byte {
	if b < 10 {
		return '0' + b
	}
	return 'a' + (b - 10)
}

// lookupASN выполняет поиск информации об AS с немедленным кэшированием и пропорциональными таймаутами.
func lookupASN(ip net.IP, totalTimeout time.Duration, onProgress func(string)) ASNInfo {
	ipStr := ip.String()

	// 1. Проверяем локальные / служебные сети
	if onProgress != nil {
		onProgress("проверка локальных сетей (RFC 1918/ULA/Loopback)...")
	}
	for _, sp := range specialNetworks {
		if sp.net.Contains(ip) {
			if onProgress != nil {
				onProgress("локальная сеть: " + sp.name)
			}
			return ASNInfo{
				IP:      ipStr,
				Prefix:  sp.net.String(),
				ASN:     "",
				ASName:  sp.name,
				Source:  "local-range",
				IsLocal: true,
			}
		}
	}

	// 2. Проверяем кэш префиксов: при попадании возвращаем результат НЕМЕДЛЕННО!
	if onProgress != nil {
		onProgress("проверка кэша префиксов...")
	}
	if cached, found := globalCache.Find(ip); found {
		if onProgress != nil {
			onProgress(fmt.Sprintf("найдено в кэше: %s (%s)", cached.ASN, cached.Prefix))
		}
		return cached
	}

	// Пропорциональное распределение пользовательского таймаута:
	// 45% DNS, 40% HTTPS RIPEstat, 15% WHOIS (каждый не менее 1с)
	dnsTimeout := time.Duration(float64(totalTimeout) * 0.45)
	if dnsTimeout < 1200*time.Millisecond {
		dnsTimeout = 1200 * time.Millisecond
	}

	httpTimeout := time.Duration(float64(totalTimeout) * 0.40)
	if httpTimeout < 1500*time.Millisecond {
		httpTimeout = 1500 * time.Millisecond
	}

	whoisTimeout := time.Duration(float64(totalTimeout) * 0.15)
	if whoisTimeout < 1000*time.Millisecond {
		whoisTimeout = 1000 * time.Millisecond
	}

	// 3. Основной способ: быстрый DNS-запрос к Team Cymru
	if onProgress != nil {
		onProgress("запрос к Team Cymru DNS TXT...")
	}
	dnsCtx, dnsCancel := context.WithTimeout(context.Background(), dnsTimeout)
	info, err := lookupCymruDNS(dnsCtx, ip)
	dnsCancel()
	if err == nil && info.ASN != "" {
		globalCache.Add(info)
		if onProgress != nil {
			onProgress(fmt.Sprintf("найдено в Cymru DNS: %s (%s)", info.ASN, info.Prefix))
		}
		return info
	}

	// 4. Резервный способ 1: HTTPS REST API RIPEstat
	if onProgress != nil {
		onProgress("резерв: запрос к HTTPS API RIPEstat...")
	}
	httpCtx, httpCancel := context.WithTimeout(context.Background(), httpTimeout)
	info, err = lookupRIPEStat(httpCtx, ip)
	httpCancel()
	if err == nil && info.ASN != "" {
		globalCache.Add(info)
		if onProgress != nil {
			onProgress(fmt.Sprintf("найдено в RIPEstat: %s (%s)", info.ASN, info.Prefix))
		}
		return info
	}

	// 5. Резервный способ 2: Team Cymru WHOIS (порт 43)
	if onProgress != nil {
		onProgress("резерв: запрос WHOIS cymru:43...")
	}
	whoisCtx, whoisCancel := context.WithTimeout(context.Background(), whoisTimeout)
	info, err = lookupCymruWhois(whoisCtx, ip)
	whoisCancel()
	if err == nil && info.ASN != "" {
		globalCache.Add(info)
		if onProgress != nil {
			onProgress(fmt.Sprintf("найдено в WHOIS: %s (%s)", info.ASN, info.Prefix))
		}
		return info
	}

	if onProgress != nil {
		onProgress("маршрутная информация не найдена")
	}
	return ASNInfo{
		IP:      ipStr,
		Prefix:  "",
		ASN:     "",
		ASName:  "",
		Source:  "",
		IsLocal: false,
	}
}

// lookupCymruDNS определяет BGP-префикс и ASN через DNS TXT-записи origin.asn.cymru.com / origin6.asn.cymru.com.
func lookupCymruDNS(ctx context.Context, ip net.IP) (ASNInfo, error) {
	reversed, err := reverseDNSName(ip)
	if err != nil {
		return ASNInfo{}, err
	}

	resolver := &net.Resolver{PreferGo: false}
	txts, err := resolver.LookupTXT(ctx, reversed)
	if err != nil || len(txts) == 0 {
		if err == nil {
			err = errors.New("empty TXT response from cymru")
		}
		return ASNInfo{}, fmt.Errorf("cymru origin lookup failed: %w", err)
	}

	bestMask := -1
	var bestASN, bestPrefix string

	for _, txt := range txts {
		// Формат: "13335 | 104.16.0.0/13 | US | arin | 2014-03-28"
		parts := strings.Split(txt, "|")
		if len(parts) < 2 {
			continue
		}
		asnField := strings.TrimSpace(parts[0])
		prefixField := strings.TrimSpace(parts[1])

		asnTokens := strings.Fields(asnField)
		if len(asnTokens) == 0 {
			continue
		}
		asnNum := strings.TrimPrefix(strings.ToUpper(asnTokens[0]), "AS")

		maskLen := 0
		if slashIdx := strings.IndexByte(prefixField, '/'); slashIdx != -1 {
			if m, err := strconv.Atoi(prefixField[slashIdx+1:]); err == nil {
				maskLen = m
			}
		}

		if maskLen > bestMask {
			bestMask = maskLen
			bestASN = asnNum
			bestPrefix = prefixField
		}
	}

	if bestASN == "" {
		return ASNInfo{}, errors.New("empty ASN in cymru TXT")
	}

	asName := ""
	asQuery := fmt.Sprintf("AS%s.asn.cymru.com", bestASN)
	if asTxts, err := resolver.LookupTXT(ctx, asQuery); err == nil && len(asTxts) > 0 {
		// Формат: "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
		parts := strings.Split(asTxts[0], "|")
		if len(parts) >= 5 {
			name := strings.TrimSpace(parts[4])
			if name != "" {
				asName = name
			}
		}
	}

	return ASNInfo{
		IP:     ip.String(),
		Prefix: bestPrefix,
		ASN:    "AS" + bestASN,
		ASName: asName,
		Source: "cymru-dns",
	}, nil
}

// lookupRIPEStat запрашивает данные префикса и AS через HTTPS API RIPEstat.
func lookupRIPEStat(ctx context.Context, ip net.IP) (ASNInfo, error) {
	endpoint := fmt.Sprintf("https://stat.ripe.net/data/prefix-overview/data.json?resource=%s", url.QueryEscape(ip.String()))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ASNInfo{}, err
	}
	req.Header.Set("User-Agent", AppUserAgent)

	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return ASNInfo{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ASNInfo{}, fmt.Errorf("ripestat status %d", resp.StatusCode)
	}

	var payload struct {
		Data struct {
			Resource string `json:"resource"`
			ASNs     []struct {
				ASN    int    `json:"asn"`
				Holder string `json:"holder"`
			} `json:"asns"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return ASNInfo{}, err
	}
	if payload.Data.Resource == "" || len(payload.Data.ASNs) == 0 {
		return ASNInfo{}, errors.New("no ASN data in ripestat")
	}

	first := payload.Data.ASNs[0]
	holder := strings.TrimSpace(first.Holder)

	return ASNInfo{
		IP:     ip.String(),
		Prefix: payload.Data.Resource,
		ASN:    fmt.Sprintf("AS%d", first.ASN),
		ASName: holder,
		Source: "ripestat",
	}, nil
}

// lookupCymruWhois запрашивает whois.cymru.com:43 с валидацией совпадения IP в ответе.
func lookupCymruWhois(ctx context.Context, ip net.IP) (ASNInfo, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", "whois.cymru.com:43")
	if err != nil {
		return ASNInfo{}, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	targetIP := ip.String()
	query := fmt.Sprintf(" -v %s\r\n", targetIP)
	if _, err := io.WriteString(conn, query); err != nil {
		return ASNInfo{}, err
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	headerSkipped := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if !headerSkipped && strings.HasPrefix(strings.ToUpper(line), "AS") && strings.Contains(line, "BGP Prefix") {
			headerSkipped = true
			continue
		}
		// Формат: AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name
		parts := strings.Split(line, "|")
		if len(parts) >= 7 {
			respIP := strings.TrimSpace(parts[1])
			if respIP != targetIP && net.ParseIP(respIP).String() != targetIP {
				continue
			}

			asn := strings.TrimSpace(parts[0])
			prefix := strings.TrimSpace(parts[2])
			asName := strings.TrimSpace(parts[6])
			if asn != "" && asn != "NA" {
				if !strings.HasPrefix(strings.ToUpper(asn), "AS") {
					asn = "AS" + asn
				}
				return ASNInfo{
					IP:     targetIP,
					Prefix: prefix,
					ASN:    asn,
					ASName: asName,
					Source: "cymru-whois",
				}, nil
			}
		}
	}
	return ASNInfo{}, errors.New("cymru whois returned no data")
}
