package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ASNInfo хранит информацию о маршрутизации IPv4-адреса.
type ASNInfo struct {
	IP     string `json:"ip"`
	Prefix string `json:"ipv4_prefix"`
	ASN    string `json:"as_number"`
	ASName string `json:"as_name"`
	Source string `json:"source,omitempty"`
}

// LookupResult хранит итоговый результат для одного введенного значения.
type LookupResult struct {
	Input   string    `json:"input"`
	Domain  string    `json:"domain"`
	Records []ASNInfo `json:"records,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// CachedPrefix хранит уже определенный BGP-префикс для быстрого повторного использования.
type CachedPrefix struct {
	Net     *net.IPNet
	Info    ASNInfo
	MaskLen int
}

var (
	prefixCacheLock sync.RWMutex
	prefixCache     []CachedPrefix
)

func addPrefixToCache(info ASNInfo) {
	if info.Prefix == "" || info.Prefix == "не определен" || info.ASN == "" || info.ASN == "не определен" {
		return
	}
	_, ipnet, err := net.ParseCIDR(info.Prefix)
	if err != nil {
		return
	}
	maskLen, _ := ipnet.Mask.Size()

	prefixCacheLock.Lock()
	defer prefixCacheLock.Unlock()

	for _, cp := range prefixCache {
		if cp.Net.String() == ipnet.String() {
			return
		}
	}
	prefixCache = append(prefixCache, CachedPrefix{
		Net:     ipnet,
		Info:    info,
		MaskLen: maskLen,
	})
}

func findCoveringPrefix(ip net.IP) (ASNInfo, bool) {
	prefixCacheLock.RLock()
	defer prefixCacheLock.RUnlock()

	bestMask := -1
	var best CachedPrefix
	found := false

	for _, cp := range prefixCache {
		if cp.Net.Contains(ip) {
			if cp.MaskLen > bestMask {
				bestMask = cp.MaskLen
				best = cp
				found = true
			}
		}
	}

	if found {
		info := best.Info
		info.IP = ip.String()
		info.Source = "prefix-cache (" + best.Net.String() + ")"
		return info, true
	}
	return ASNInfo{}, false
}

// ColorScheme содержит ANSI-цвета оформления.
type ColorScheme struct {
	Reset   string
	Dim     string
	Gray    string
	Red     string
	Green   string
	Yellow  string
	Cyan    string
	Magenta string
	White   string
	Bold    string
}

func initColors(enabled bool) ColorScheme {
	if !enabled {
		return ColorScheme{}
	}
	return ColorScheme{
		Reset:   "\033[0m",
		Dim:     "\033[2m",
		Gray:    "\033[90m",
		Red:     "\033[1;31m",
		Green:   "\033[1;32m",
		Yellow:  "\033[1;33m",
		Cyan:    "\033[1;36m",
		Magenta: "\033[1;35m",
		White:   "\033[1;37m",
		Bold:    "\033[1m",
	}
}

// enableWindowsVT включает поддержку виртуального терминала (ANSI-цветов) в консоли Windows.
func enableWindowsVT() {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	setConsoleMode := kernel32.NewProc("SetConsoleMode")
	getConsoleMode := kernel32.NewProc("GetConsoleMode")

	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stderr.Fd()} {
		var mode uint32
		r, _, _ := getConsoleMode.Call(fd, uintptr(unsafe.Pointer(&mode)))
		if r != 0 {
			const enableVirtualTerminalProcessing = 0x0004
			setConsoleMode.Call(fd, uintptr(mode|enableVirtualTerminalProcessing))
		}
	}
}

func isTerminal(f *os.File) bool {
	stat, err := f.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

// ProgressTracker отвечает за динамический прогресс-бар и лог текущего действия.
type ProgressTracker struct {
	enabled bool
	colors  ColorScheme
	mu      sync.Mutex
	lastLen int
}

func (p *ProgressTracker) Update(current, total int, message string) {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	pct := 0
	if total > 0 {
		pct = (current * 100) / total
		if pct > 100 {
			pct = 100
		}
	}

	barWidth := 14
	filled := 0
	if total > 0 {
		filled = (current * barWidth) / total
		if filled > barWidth {
			filled = barWidth
		}
	}

	c := p.colors
	bar := c.Green + strings.Repeat("█", filled) + c.Gray + strings.Repeat("░", barWidth-filled) + c.Reset
	pctStr := fmt.Sprintf("%s%3d%%%s", c.Yellow, pct, c.Reset)

	rawLine := fmt.Sprintf("[%s] %3d%% | %s", strings.Repeat("█", filled)+strings.Repeat("░", barWidth-filled), pct, message)
	rawRunes := []rune(rawLine)
	if len(rawRunes) > 85 {
		message = string([]rune(message)[:len([]rune(message))-(len(rawRunes)-82)]) + "..."
		rawLine = fmt.Sprintf("[%s] %3d%% | %s", strings.Repeat("█", filled)+strings.Repeat("░", barWidth-filled), pct, message)
		rawRunes = []rune(rawLine)
	}

	displayLine := fmt.Sprintf("%s[%s%s] %s %s|%s %s%s%s", c.Gray, c.Reset, bar, pctStr, c.Gray, c.Reset, c.Cyan, message, c.Reset)

	pad := ""
	if len(rawRunes) < p.lastLen {
		pad = strings.Repeat(" ", p.lastLen-len(rawRunes))
	}
	p.lastLen = len(rawRunes)

	fmt.Fprintf(os.Stderr, "\r%s%s", displayLine, pad)
}

func (p *ProgressTracker) Clear() {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lastLen > 0 {
		fmt.Fprintf(os.Stderr, "\r%s\r", strings.Repeat(" ", p.lastLen+15))
		p.lastLen = 0
	}
}

func main() {
	var (
		jsonOut    bool
		firstOnly  bool
		noProgress bool
		noColor    bool
		timeout    time.Duration
	)

	flag.BoolVar(&jsonOut, "json", false, "Вывод результата в формате JSON")
	flag.BoolVar(&firstOnly, "first", false, "Показывать только первый найденный IPv4-адрес")
	flag.BoolVar(&noProgress, "no-progress", false, "Отключить прогресс-бар и лог действий")
	flag.BoolVar(&noColor, "no-color", false, "Отключить цветовое выделение вывода")
	flag.DurationVar(&timeout, "timeout", 10*time.Second, "Таймаут на запросы (например, 5s, 10s)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Использование:\n")
		fmt.Fprintf(os.Stderr, "  ipasn [флаги] <домен или URL> [домен2 ...]\n\n")
		fmt.Fprintf(os.Stderr, "Если аргументы не переданы, утилита запустится в интерактивном режиме.\n\n")
		fmt.Fprintf(os.Stderr, "Примеры:\n")
		fmt.Fprintf(os.Stderr, "  ipasn ya.ru\n")
		fmt.Fprintf(os.Stderr, "  ipasn https://habr.com/ru/articles/\n")
		fmt.Fprintf(os.Stderr, "  ipasn -first meduza.io\n")
		fmt.Fprintf(os.Stderr, "  ipasn -json google.com cloudflare.com\n\n")
		fmt.Fprintf(os.Stderr, "Флаги:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	enableWindowsVT()

	// Цвета включены, если не задан флаг -no-color, переменная NO_COLOR и вывод в терминал
	colorsEnabled := !noColor && os.Getenv("NO_COLOR") == "" && !jsonOut
	if !isTerminal(os.Stdout) && !jsonOut {
		// При перенаправлении в файл отключаем цвет
		colorsEnabled = false
	}
	colors := initColors(colorsEnabled)

	tracker := &ProgressTracker{
		enabled: !noProgress && isTerminal(os.Stderr),
		colors:  initColors(!noColor && os.Getenv("NO_COLOR") == ""),
	}

	args := flag.Args()
	if len(args) > 0 {
		results := make([]LookupResult, 0, len(args))
		hasErr := false
		for i, raw := range args {
			targetPrefix := ""
			if len(args) > 1 {
				targetPrefix = fmt.Sprintf("[%d/%d] ", i+1, len(args))
			}
			res := processTarget(raw, firstOnly, timeout, tracker, targetPrefix)
			tracker.Clear()
			if res.Error != "" {
				hasErr = true
			}
			if jsonOut {
				results = append(results, res)
			} else {
				if i > 0 {
					fmt.Println(colors.Gray + strings.Repeat("-", 60) + colors.Reset)
				}
				printResult(res, colors)
			}
		}
		if jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			_ = enc.Encode(results)
		}
		if hasErr {
			os.Exit(1)
		}
		return
	}

	// Интерактивный режим
	stat, _ := os.Stdin.Stat()
	isInteractive := (stat.Mode() & os.ModeCharDevice) != 0

	scanner := bufio.NewScanner(os.Stdin)
	if isInteractive {
		fmt.Printf("%sУтилита определения IP, IPv4-префикса и AS по домену или URL%s\n", colors.Bold, colors.Reset)
		fmt.Printf("%sДля выхода нажмите Enter на пустой строке или Ctrl+C.%s\n\n", colors.Gray, colors.Reset)
	}

	var pipedResults []LookupResult
	for {
		if isInteractive {
			fmt.Printf("%sВведите домен или URL: %s", colors.Yellow, colors.Reset)
		}
		if !scanner.Scan() {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			if isInteractive {
				break
			}
			continue
		}
		if isInteractive && (strings.EqualFold(line, "exit") || strings.EqualFold(line, "quit")) {
			break
		}

		res := processTarget(line, firstOnly, timeout, tracker, "")
		tracker.Clear()
		if jsonOut && !isInteractive {
			pipedResults = append(pipedResults, res)
		} else if jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			_ = enc.Encode(res)
		} else {
			printResult(res, colors)
			if isInteractive {
				fmt.Println()
			}
		}
	}

	if jsonOut && !isInteractive {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(pipedResults)
	}
}

func printResult(res LookupResult, c ColorScheme) {
	if res.Error != "" {
		if res.Domain != "" {
			fmt.Fprintf(os.Stderr, "%sДомен:       %s%s%s\n", c.Gray, c.Cyan, res.Domain, c.Reset)
		}
		fmt.Fprintf(os.Stderr, "%sОшибка:      %s%s%s\n", c.Red, c.Bold, res.Error, c.Reset)
		return
	}

	fmt.Printf("%sДомен:       %s%s%s\n", c.Gray, c.Cyan, res.Domain, c.Reset)
	for idx, rec := range res.Records {
		indent := ""
		if len(res.Records) > 1 {
			indent = "  "
			fmt.Printf("%s  [%d]%s\n", c.Gray, idx+1, c.Reset)
		}
		fmt.Printf("%s%sIP:          %s%s%s\n", indent, c.Gray, c.Green, rec.IP, c.Reset)
		fmt.Printf("%s%sIPv4 Prefix: %s%s%s\n", indent, c.Gray, c.Yellow, rec.Prefix, c.Reset)
		fmt.Printf("%s%sAS Number:   %s%s%s\n", indent, c.Gray, c.Magenta, rec.ASN, c.Reset)
		fmt.Printf("%s%sAS Name:     %s%s%s\n", indent, c.Gray, c.White, rec.ASName, c.Reset)
	}
}

func processTarget(raw string, firstOnly bool, timeout time.Duration, tracker *ProgressTracker, prefixLabel string) LookupResult {
	res := LookupResult{Input: raw}

	tracker.Update(5, 100, prefixLabel+"Извлечение домена...")
	domain, err := extractDomain(raw)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Domain = domain

	tracker.Update(15, 100, prefixLabel+fmt.Sprintf("Локальный DNS-резолв для %s...", domain))

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	ips, err := resolveLocalIPv4(ctx, domain)
	if err != nil {
		res.Error = fmt.Sprintf("не удалось разрешить домен через локальный DNS: %v", err)
		return res
	}
	if len(ips) == 0 {
		res.Error = "локальный DNS не вернул ни одного IPv4-адреса (A-записи)"
		return res
	}
	if firstOnly && len(ips) > 1 {
		ips = ips[:1]
	}

	totalIPs := len(ips)
	for i, ip := range ips {
		basePct := 20 + int(float64(i)/float64(totalIPs)*75.0)
		nextBasePct := 20 + int(float64(i+1)/float64(totalIPs)*75.0)

		ipLabel := fmt.Sprintf("%s(%d/%d: %s) ", prefixLabel, i+1, totalIPs, ip.String())
		info := lookupASNWithProgress(ip, timeout, tracker, ipLabel, basePct, nextBasePct)
		res.Records = append(res.Records, info)
	}

	tracker.Update(100, 100, prefixLabel+"Готово.")
	return res
}

func extractDomain(input string) (string, error) {
	s := strings.TrimSpace(input)
	s = strings.Trim(s, `"'`)
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("пустой ввод")
	}

	var host string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("некорректный URL: %w", err)
		}
		host = u.Hostname()
	} else if strings.HasPrefix(s, "//") {
		u, err := url.Parse("http:" + s)
		if err != nil {
			return "", fmt.Errorf("некорректный URL: %w", err)
		}
		host = u.Hostname()
	} else {
		u, err := url.Parse("http://" + s)
		if err == nil && u.Hostname() != "" {
			host = u.Hostname()
		} else {
			host = s
		}
	}

	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(host, ".")
	host = strings.ToLower(host)

	if host == "" {
		return "", errors.New("не удалось выделить домен из введенной строки")
	}
	if strings.ContainsAny(host, " \t\r\n/\\?#@") {
		return "", fmt.Errorf("некорректное доменное имя: %q", host)
	}

	return host, nil
}

func resolveLocalIPv4(ctx context.Context, domain string) ([]net.IP, error) {
	if parsed := net.ParseIP(domain); parsed != nil {
		v4 := parsed.To4()
		if v4 == nil {
			return nil, errors.New("указан IPv6-адрес, поддерживается IPv4")
		}
		return []net.IP{v4}, nil
	}

	resolver := &net.Resolver{PreferGo: false}
	ips, err := resolver.LookupIP(ctx, "ip4", domain)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool, len(ips))
	unique := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		key := v4.String()
		if !seen[key] {
			seen[key] = true
			unique = append(unique, v4)
		}
	}
	return unique, nil
}

var specialNetworks = func() []struct {
	net  *net.IPNet
	name string
} {
	defs := []struct {
		cidr string
		name string
	}{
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
	}
	out := make([]struct {
		net  *net.IPNet
		name string
	}, 0, len(defs))
	for _, d := range defs {
		_, ipnet, err := net.ParseCIDR(d.cidr)
		if err == nil {
			out = append(out, struct {
				net  *net.IPNet
				name string
			}{net: ipnet, name: d.name})
		}
	}
	return out
}()

func lookupASNWithProgress(ip net.IP, totalTimeout time.Duration, tracker *ProgressTracker, label string, startPct, endPct int) ASNInfo {
	v4 := ip.To4()
	ipStr := v4.String()

	tracker.Update(startPct, 100, label+"проверка локальных сетей (RFC 1918/Loopback)...")
	for _, sp := range specialNetworks {
		if sp.net.Contains(v4) {
			tracker.Update(endPct, 100, label+"локальная сеть: "+sp.name)
			return ASNInfo{
				IP:     ipStr,
				Prefix: sp.net.String(),
				ASN:    "N/A",
				ASName: sp.name,
				Source: "local-range",
			}
		}
	}

	tracker.Update(startPct+(endPct-startPct)/5, 100, label+"проверка кэша префиксов...")
	cachedInfo, hasCached := findCoveringPrefix(v4)

	dnsStep := startPct + (endPct-startPct)*2/5
	tracker.Update(dnsStep, 100, label+"запрос к Team Cymru DNS TXT...")

	dnsTimeout := 3 * time.Second
	if totalTimeout < dnsTimeout {
		dnsTimeout = totalTimeout
	}
	dnsCtx, dnsCancel := context.WithTimeout(context.Background(), dnsTimeout)
	info, err := lookupCymruDNS(dnsCtx, v4)
	dnsCancel()
	if err == nil && info.ASN != "" {
		addPrefixToCache(info)
		tracker.Update(endPct, 100, label+fmt.Sprintf("найдено в Cymru DNS: %s (%s)", info.ASN, info.Prefix))
		return info
	}

	httpStep := startPct + (endPct-startPct)*3/5
	tracker.Update(httpStep, 100, label+"резерв: запрос к HTTPS API RIPEstat...")

	httpTimeout := 4 * time.Second
	if totalTimeout < httpTimeout {
		httpTimeout = totalTimeout
	}
	httpCtx, httpCancel := context.WithTimeout(context.Background(), httpTimeout)
	info, err = lookupRIPEStat(httpCtx, v4)
	httpCancel()
	if err == nil && info.ASN != "" {
		addPrefixToCache(info)
		tracker.Update(endPct, 100, label+fmt.Sprintf("найдено в RIPEstat: %s (%s)", info.ASN, info.Prefix))
		return info
	}

	if hasCached {
		tracker.Update(endPct, 100, label+fmt.Sprintf("покрыт префиксом из кэша: %s (%s)", cachedInfo.ASN, cachedInfo.Prefix))
		return cachedInfo
	}

	whoisStep := startPct + (endPct-startPct)*4/5
	tracker.Update(whoisStep, 100, label+"резерв: запрос WHOIS cymru:43...")

	whoisTimeout := 2 * time.Second
	if totalTimeout < whoisTimeout {
		whoisTimeout = totalTimeout
	}
	whoisCtx, whoisCancel := context.WithTimeout(context.Background(), whoisTimeout)
	info, err = lookupCymruWhois(whoisCtx, v4)
	whoisCancel()
	if err == nil && info.ASN != "" {
		addPrefixToCache(info)
		tracker.Update(endPct, 100, label+fmt.Sprintf("найдено в WHOIS: %s (%s)", info.ASN, info.Prefix))
		return info
	}

	tracker.Update(endPct, 100, label+"информация о префиксе и AS не найдена")
	return ASNInfo{
		IP:     ipStr,
		Prefix: "не определен",
		ASN:    "не определен",
		ASName: "не определено",
	}
}

func lookupCymruDNS(ctx context.Context, v4 net.IP) (ASNInfo, error) {
	reversed := fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", v4[3], v4[2], v4[1], v4[0])
	resolver := &net.Resolver{PreferGo: false}

	txts, err := resolver.LookupTXT(ctx, reversed)
	if err != nil || len(txts) == 0 {
		return ASNInfo{}, fmt.Errorf("cymru origin lookup failed: %w", err)
	}

	bestMask := -1
	var bestASN, bestPrefix string

	for _, txt := range txts {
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

	asName := "неизвестно"
	asQuery := fmt.Sprintf("AS%s.asn.cymru.com", bestASN)
	if asTxts, err := resolver.LookupTXT(ctx, asQuery); err == nil && len(asTxts) > 0 {
		parts := strings.Split(asTxts[0], "|")
		if len(parts) >= 5 {
			name := strings.TrimSpace(parts[4])
			if name != "" {
				asName = name
			}
		}
	}

	return ASNInfo{
		IP:     v4.String(),
		Prefix: bestPrefix,
		ASN:    "AS" + bestASN,
		ASName: asName,
		Source: "cymru-dns",
	}, nil
}

func lookupRIPEStat(ctx context.Context, v4 net.IP) (ASNInfo, error) {
	endpoint := fmt.Sprintf("https://stat.ripe.net/data/prefix-overview/data.json?resource=%s", url.QueryEscape(v4.String()))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ASNInfo{}, err
	}
	req.Header.Set("User-Agent", "ipasn-cli/1.3")

	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Do(req)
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
	if holder == "" {
		holder = "неизвестно"
	}

	return ASNInfo{
		IP:     v4.String(),
		Prefix: payload.Data.Resource,
		ASN:    fmt.Sprintf("AS%d", first.ASN),
		ASName: holder,
		Source: "ripestat",
	}, nil
}

func lookupCymruWhois(ctx context.Context, v4 net.IP) (ASNInfo, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", "whois.cymru.com:43")
	if err != nil {
		return ASNInfo{}, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	query := fmt.Sprintf(" -v %s\r\n", v4.String())
	if _, err := io.WriteString(conn, query); err != nil {
		return ASNInfo{}, err
	}

	scanner := bufio.NewScanner(conn)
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
		parts := strings.Split(line, "|")
		if len(parts) >= 7 {
			asn := strings.TrimSpace(parts[0])
			prefix := strings.TrimSpace(parts[2])
			asName := strings.TrimSpace(parts[6])
			if asn != "" && asn != "NA" {
				if !strings.HasPrefix(strings.ToUpper(asn), "AS") {
					asn = "AS" + asn
				}
				return ASNInfo{
					IP:     v4.String(),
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
