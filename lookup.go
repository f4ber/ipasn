package main

import (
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
	IP         string `json:"ip"`
	Prefix     string `json:"prefix,omitempty"`
	IPv4Prefix string `json:"ipv4_prefix,omitempty"` // Обратная совместимость с v1.0.1
	ASN        string `json:"as_number,omitempty"`
	ASName     string `json:"as_name,omitempty"`
	Source     string `json:"source,omitempty"`
	IsLocal    bool   `json:"is_local,omitempty"`
}

// newASNInfo создает ASNInfo и дублирует Prefix в IPv4Prefix для обратной совместимости с v1.0.1.
func newASNInfo(ip, prefix, asn, asName, source string, isLocal bool) ASNInfo {
	info := ASNInfo{
		IP:      ip,
		Prefix:  prefix,
		ASN:     asn,
		ASName:  asName,
		Source:  source,
		IsLocal: isLocal,
	}
	if prefix != "" {
		info.IPv4Prefix = prefix
	}
	return info
}

// LookupResult хранит итоговый результат для одного введенного домена или URL.
type LookupResult struct {
	Input   string    `json:"input"`
	Domain  string    `json:"domain"`
	Records []ASNInfo `json:"records,omitempty"`
	Error   string    `json:"error,omitempty"`
}

var sharedHTTPTransport = &http.Transport{
	Proxy:               http.ProxyFromEnvironment,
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
		{"192.88.99.0/24", "6to4 Relay Anycast (RFC 3068 / RFC 7526)"},
		{"198.18.0.0/15", "Benchmarking (RFC 2544)"},
		{"224.0.0.0/4", "Multicast (RFC 5771)"},
		{"240.0.0.0/4", "Reserved for Future Use (RFC 1112)"},
		// IPv6
		{"::1/128", "Loopback (RFC 4291)"},
		{"::/128", "Unspecified (RFC 4291)"},
		{"fe80::/10", "Link-Local Unicast (RFC 4291)"},
		{"fc00::/7", "Unique Local Address (RFC 4193)"},
		{"2001:db8::/32", "Documentation (RFC 3849)"},
		{"2002::/16", "6to4 Relay Anycast (RFC 3056 / RFC 7526)"},
		{"64:ff9b::/96", "IPv4-IPv6 Translation (RFC 6052)"},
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

// isSpecial проверяет, относится ли IP к специальным, локальным или служебным диапазонам.
func isSpecial(ip net.IP) (bool, string, string) {
	isV4 := ip.To4() != nil
	for _, sn := range specialNetworks {
		isNetV4 := sn.net.IP.To4() != nil
		if isV4 != isNetV4 {
			continue
		}
		if sn.net.Contains(ip) {
			return true, sn.name, sn.net.String()
		}
	}
	return false, "", ""
}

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
	// 2001:db8::1 -> 1.0.0.0...8.b.d.0.1.0.0.2.origin6.asn.cymru.com
	var b strings.Builder
	b.Grow(64 + len("origin6.asn.cymru.com"))
	for i := 15; i >= 0; i-- {
		lowNibble := v6[i] & 0x0F
		highNibble := (v6[i] >> 4) & 0x0F
		fmt.Fprintf(&b, "%x.%x.", lowNibble, highNibble)
	}
	b.WriteString("origin6.asn.cymru.com")
	return b.String(), nil
}

// lookupASN выполняет поиск ASN и префикса с учетом переданного контекста и флага отключения кэша.
func lookupASN(ctx context.Context, ip net.IP, totalTimeout time.Duration, disableCache bool, onProgress func(string)) ASNInfo {
	if err := ctx.Err(); err != nil {
		return newASNInfo(ip.String(), "", "", "", "", false)
	}

	ipStr := ip.String()

	// 1. Проверяем локальные / служебные сети
	if onProgress != nil {
		onProgress("проверка локальных сетей (RFC 1918/ULA/Loopback)...")
	}
	if ok, name, cidr := isSpecial(ip); ok {
		if onProgress != nil {
			onProgress("локальная сеть: " + name)
		}
		return newASNInfo(ipStr, cidr, "", name, "local-range", true)
	}

	// 2. Проверяем кэш префиксов: при попадании возвращаем результат НЕМЕДЛЕННО!
	if !disableCache {
		if onProgress != nil {
			onProgress("проверка кэша префиксов...")
		}
		if cached, found := globalCache.Find(ip); found {
			if onProgress != nil {
				onProgress(fmt.Sprintf("найдено в кэше: %s (%s)", cached.ASN, cached.Prefix))
			}
			return cached
		}
	}

	// Оставшееся время до дедлайна контекста
	remaining := totalTimeout
	if d, ok := ctx.Deadline(); ok {
		if left := time.Until(d); left < remaining {
			remaining = left
		}
	}
	if remaining <= 0 {
		return newASNInfo(ipStr, "", "", "", "", false)
	}

	// Пропорциональное распределение времени: 50% DNS, 35% HTTPS RIPEstat, 15% WHOIS
	dnsTimeout := time.Duration(float64(remaining) * 0.50)
	httpTimeout := time.Duration(float64(remaining) * 0.35)
	whoisTimeout := remaining - dnsTimeout - httpTimeout
	if whoisTimeout <= 0 {
		whoisTimeout = remaining
	}

	// 3. Основной способ: быстрый DNS-запрос к Team Cymru
	if onProgress != nil {
		onProgress("запрос к Team Cymru DNS TXT...")
	}
	dnsCtx, dnsCancel := context.WithTimeout(ctx, dnsTimeout)
	info, err := lookupCymruDNS(dnsCtx, ip)
	dnsCancel()
	if err == nil && info.ASN != "" {
		if !disableCache {
			globalCache.Add(info)
		}
		if onProgress != nil {
			onProgress(fmt.Sprintf("найдено в Cymru DNS: %s (%s)", info.ASN, info.Prefix))
		}
		return info
	}

	// 4. Резервный способ 1: HTTPS REST API RIPEstat
	if onProgress != nil {
		onProgress("резерв: запрос к HTTPS API RIPEstat...")
	}
	httpCtx, httpCancel := context.WithTimeout(ctx, httpTimeout)
	info, err = lookupRIPEStat(httpCtx, ip)
	httpCancel()
	if err == nil && info.ASN != "" {
		if !disableCache {
			globalCache.Add(info)
		}
		if onProgress != nil {
			onProgress(fmt.Sprintf("найдено в RIPEstat: %s (%s)", info.ASN, info.Prefix))
		}
		return info
	}

	// 5. Резервный способ 2: Team Cymru WHOIS (порт 43)
	if onProgress != nil {
		onProgress("резерв: запрос WHOIS cymru:43...")
	}
	whoisCtx, whoisCancel := context.WithTimeout(ctx, whoisTimeout)
	info, err = lookupCymruWhois(whoisCtx, ip)
	whoisCancel()
	if err == nil && info.ASN != "" {
		if !disableCache {
			globalCache.Add(info)
		}
		if onProgress != nil {
			onProgress(fmt.Sprintf("найдено в WHOIS: %s (%s)", info.ASN, info.Prefix))
		}
		return info
	}

	if onProgress != nil {
		onProgress("маршрутная информация не найдена")
	}
	return newASNInfo(ipStr, "", "", "", "", false)
}

// parseCymruTXT парсит TXT-записи от origin.asn.cymru.com или origin6.asn.cymru.com.
func parseCymruTXT(txts []string) (asnStr, prefixStr, primaryASN string, err error) {
	if len(txts) == 0 {
		return "", "", "", errors.New("empty TXT response from cymru")
	}

	bestMask := -1
	var bestASN string
	var bestPrefix string
	var bestPrimary string

	for _, txt := range txts {
		// Формат: "13335 | 104.16.0.0/13 | US | arin | 2014-03-28"
		// Для MOAS (Multiple Origin AS): "15169 13335 | 104.16.0.0/13 | ..."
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

		var formattedASNs []string
		var firstNum string
		for _, tok := range asnTokens {
			num := strings.TrimPrefix(strings.ToUpper(tok), "AS")
			if num != "" && num != "NA" {
				if firstNum == "" {
					firstNum = num
				}
				formattedASNs = append(formattedASNs, "AS"+num)
			}
		}

		if len(formattedASNs) == 0 {
			continue
		}

		maskLen := 0
		if slashIdx := strings.IndexByte(prefixField, '/'); slashIdx != -1 {
			if m, err := strconv.Atoi(prefixField[slashIdx+1:]); err == nil {
				maskLen = m
			}
		}

		if maskLen > bestMask {
			bestMask = maskLen
			bestASN = strings.Join(formattedASNs, ", ")
			bestPrimary = firstNum
			bestPrefix = prefixField
		}
	}

	if bestASN == "" {
		return "", "", "", errors.New("empty or invalid ASN in cymru TXT")
	}

	return bestASN, bestPrefix, bestPrimary, nil
}

// parseCymruASName парсит TXT-запись от AS<num>.asn.cymru.com.
func parseCymruASName(txt string) string {
	// Формат: "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
	parts := strings.Split(txt, "|")
	if len(parts) >= 5 {
		return strings.TrimSpace(parts[4])
	}
	return ""
}

// lookupCymruDNS определяет BGP-префикс и ASN через DNS TXT-записи.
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

	asnStr, prefixStr, primaryASN, err := parseCymruTXT(txts)
	if err != nil {
		return ASNInfo{}, err
	}

	asName := ""
	if primaryASN != "" {
		asQuery := fmt.Sprintf("AS%s.asn.cymru.com", primaryASN)
		if asTxts, err := resolver.LookupTXT(ctx, asQuery); err == nil && len(asTxts) > 0 {
			asName = parseCymruASName(asTxts[0])
		}
	}

	return newASNInfo(ip.String(), prefixStr, asnStr, asName, "cymru-dns", false), nil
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
		return ASNInfo{}, fmt.Errorf("ripestat http status: %d", resp.StatusCode)
	}

	var data struct {
		Status string `json:"status"`
		Data   struct {
			Resource string `json:"resource"`
			ASNs     []struct {
				ASN    any    `json:"asn"`
				Holder string `json:"holder"`
				Name   string `json:"name"`
			} `json:"asns"`
			Block struct {
				Resource string `json:"resource"`
				Name     string `json:"name"`
			} `json:"block"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return ASNInfo{}, fmt.Errorf("failed to decode ripestat json: %w", err)
	}

	if data.Status != "ok" || len(data.Data.ASNs) == 0 {
		return ASNInfo{}, errors.New("no routing data in ripestat")
	}

	asItem := data.Data.ASNs[0]
	var asnStr string
	switch v := asItem.ASN.(type) {
	case float64:
		asnStr = fmt.Sprintf("AS%d", int64(v))
	case string:
		if strings.HasPrefix(strings.ToUpper(v), "AS") {
			asnStr = v
		} else {
			asnStr = "AS" + v
		}
	default:
		asnStr = fmt.Sprintf("AS%v", v)
	}

	asName := strings.TrimSpace(asItem.Name)
	if asName == "" {
		asName = strings.TrimSpace(asItem.Holder)
	}

	prefix := data.Data.Resource
	if prefix == "" {
		prefix = data.Data.Block.Resource
	}

	return newASNInfo(ip.String(), prefix, asnStr, asName, "ripestat", false), nil
}

// parseCymruWHOIS парсит ответ WHOIS cymru:43 для заданного целевого IP.
func parseCymruWHOIS(response string, targetIP net.IP) (ASNInfo, error) {
	targetIPStr := targetIP.String()
	lines := strings.Split(response, "\n")
	headerSkipped := false

	for _, line := range lines {
		line = strings.TrimSpace(line)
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
			parsedRespIP := net.ParseIP(respIP)
			if respIP != targetIPStr && (parsedRespIP == nil || !parsedRespIP.Equal(targetIP)) {
				continue
			}

			asnField := strings.TrimSpace(parts[0])
			prefix := strings.TrimSpace(parts[2])
			asName := strings.TrimSpace(parts[6])

			asnTokens := strings.Fields(asnField)
			var formattedASNs []string
			for _, tok := range asnTokens {
				num := strings.TrimPrefix(strings.ToUpper(tok), "AS")
				if num != "" && num != "NA" {
					formattedASNs = append(formattedASNs, "AS"+num)
				}
			}

			if len(formattedASNs) > 0 {
				return newASNInfo(targetIPStr, prefix, strings.Join(formattedASNs, ", "), asName, "cymru-whois", false), nil
			}
		}
	}
	return ASNInfo{}, errors.New("no matching record found in cymru WHOIS response")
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

	reader := io.LimitReader(conn, 1024*1024)
	bodyBytes, err := io.ReadAll(reader)
	if err != nil && len(bodyBytes) == 0 {
		return ASNInfo{}, err
	}

	return parseCymruWHOIS(string(bodyBytes), ip)
}
