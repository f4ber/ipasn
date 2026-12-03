package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

func main() {
	var (
		jsonOut     bool
		firstOnly   bool
		noProgress  bool
		noColor     bool
		showVersion bool
		ipv4Only    bool
		ipv6Only    bool
		concurrency int
		timeout     time.Duration
	)

	flag.BoolVar(&jsonOut, "json", false, "Вывод результата в формате JSON")
	flag.BoolVar(&firstOnly, "first", false, "Показывать только первый найденный IP-адрес для каждого домена")
	flag.BoolVar(&noProgress, "no-progress", false, "Отключить прогресс-бар и лог действий")
	flag.BoolVar(&noColor, "no-color", false, "Отключить цветовое выделение вывода")
	flag.BoolVar(&ipv4Only, "4", false, "Разрешать только IPv4-адреса")
	flag.BoolVar(&ipv6Only, "6", false, "Разрешать только IPv6-адреса")
	flag.IntVar(&concurrency, "concurrency", 8, "Количество параллельных потоков обработки")
	flag.DurationVar(&timeout, "timeout", 10*time.Second, "Таймаут на сетевые запросы (например, 5s, 15s)")
	flag.BoolVar(&showVersion, "version", false, "Показать версию утилиты")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "ipasn v%s — Определение IP, BGP-префикса и AS по домену или URL\n\n", Version)
		fmt.Fprintf(os.Stderr, "Использование:\n")
		fmt.Fprintf(os.Stderr, "  ipasn [флаги] <домен или URL> [домен2 ...]\n\n")
		fmt.Fprintf(os.Stderr, "Примеры:\n")
		fmt.Fprintf(os.Stderr, "  ipasn ya.ru\n")
		fmt.Fprintf(os.Stderr, "  ipasn https://habr.com/ru/articles/\n")
		fmt.Fprintf(os.Stderr, "  ipasn -first meduza.io\n")
		fmt.Fprintf(os.Stderr, "  ipasn -6 google.com\n")
		fmt.Fprintf(os.Stderr, "  ipasn -json ya.ru cloudflare.com\n\n")
		fmt.Fprintf(os.Stderr, "Флаги:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if showVersion {
		fmt.Printf("ipasn version %s\n", Version)
		return
	}

	if concurrency < 1 {
		concurrency = 1
	}

	enableWindowsVT()

	colorsEnabled := !noColor && os.Getenv("NO_COLOR") == "" && !jsonOut
	if !isTerminal(os.Stdout) && !jsonOut {
		colorsEnabled = false
	}
	colors := initColors(colorsEnabled)

	tracker := &ProgressTracker{
		enabled: !noProgress && isTerminal(os.Stderr),
	}

	args := flag.Args()
	if len(args) > 0 {
		results := processTargetsConcurrently(args, firstOnly, ipv4Only, ipv6Only, timeout, concurrency, tracker)
		tracker.Clear()

		hasErr := false
		if jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			_ = enc.Encode(results)
		} else {
			for i, res := range results {
				if i > 0 {
					fmt.Println(strings.Repeat("-", 60))
				}
				printResult(res, colors)
				if res.Error != "" {
					hasErr = true
				}
			}
		}

		if hasErr {
			os.Exit(1)
		}
		return
	}

	// Интерактивный режим или чтение из pipe/stdin
	stat, _ := os.Stdin.Stat()
	isInteractive := (stat.Mode() & os.ModeCharDevice) != 0

	scanner := bufio.NewScanner(os.Stdin)
	if isInteractive {
		fmt.Printf("ipasn v%s — Определение IP, префикса и AS по домену или URL\n", Version)
		fmt.Println("Для выхода нажмите Enter на пустой строке или Ctrl+C.")
		fmt.Println()
	}

	var pipedResults []LookupResult
	for {
		if isInteractive {
			fmt.Print("Введите домен или URL: ")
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

		res := processSingleTarget(line, firstOnly, ipv4Only, ipv6Only, timeout, tracker, "")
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

// processTargetsConcurrently обрабатывает список целей параллельно с сохранением порядка следования.
func processTargetsConcurrently(targets []string, firstOnly, ipv4Only, ipv6Only bool, timeout time.Duration, concurrency int, tracker *ProgressTracker) []LookupResult {
	results := make([]LookupResult, len(targets))

	if len(targets) <= 1 {
		results[0] = processSingleTarget(targets[0], firstOnly, ipv4Only, ipv6Only, timeout, tracker, "")
		return results
	}

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, raw := range targets {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			label := fmt.Sprintf("[%d/%d] ", idx+1, len(targets))
			res := processSingleTarget(target, firstOnly, ipv4Only, ipv6Only, timeout, tracker, label)
			results[idx] = res
		}(i, raw)
	}

	wg.Wait()
	return results
}

func processSingleTarget(raw string, firstOnly, ipv4Only, ipv6Only bool, timeout time.Duration, tracker *ProgressTracker, prefixLabel string) LookupResult {
	res := LookupResult{Input: raw}

	if tracker != nil {
		tracker.Update(5, 100, prefixLabel+"Извлечение домена...")
	}
	domain, err := extractDomain(raw)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Domain = domain

	if tracker != nil {
		tracker.Update(15, 100, prefixLabel+fmt.Sprintf("Локальный DNS-резолв для %s...", domain))
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	ips, err := resolveLocalIPs(ctx, domain, ipv4Only, ipv6Only)
	if err != nil {
		res.Error = fmt.Sprintf("не удалось разрешить домен через локальный DNS: %v", err)
		return res
	}
	if len(ips) == 0 {
		res.Error = "локальный DNS не вернул ни одного подходящего IP-адреса"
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
		info := lookupASN(ip, timeout, func(status string) {
			if tracker != nil {
				midPct := basePct + (nextBasePct-basePct)/2
				tracker.Update(midPct, 100, ipLabel+status)
			}
		})
		res.Records = append(res.Records, info)
	}

	if tracker != nil {
		tracker.Update(100, 100, prefixLabel+"Готово.")
	}
	return res
}

// extractDomain извлекает имя хоста или IP из доменного имени или URL любого формата.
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
		// Если это голый IPv6-адрес (например ::1 или 2001:db8::1)
		if parsed := net.ParseIP(s); parsed != nil {
			return parsed.String(), nil
		}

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

	// Удаление квадратных скобок для IPv6 хостов [::1]
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")

	if host == "" {
		return "", errors.New("не удалось выделить домен из введенной строки")
	}
	if strings.ContainsAny(host, " \t\r\n/\\?#@") {
		return "", fmt.Errorf("некорректное доменное имя: %q", host)
	}

	return host, nil
}

// resolveLocalIPs разрешает имя через системный локальный DNS ОС с поддержкой IPv4 и IPv6.
func resolveLocalIPs(ctx context.Context, domain string, ipv4Only, ipv6Only bool) ([]net.IP, error) {
	if parsed := net.ParseIP(domain); parsed != nil {
		isV4 := parsed.To4() != nil
		if ipv4Only && !isV4 {
			return nil, errors.New("указан IPv6, но включен флаг только IPv4 (-4)")
		}
		if ipv6Only && isV4 {
			return nil, errors.New("указан IPv4, но включен флаг только IPv6 (-6)")
		}
		return []net.IP{parsed}, nil
	}

	network := "ip"
	if ipv4Only {
		network = "ip4"
	} else if ipv6Only {
		network = "ip6"
	}

	resolver := &net.Resolver{PreferGo: false}
	ips, err := resolver.LookupIP(ctx, network, domain)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool, len(ips))
	unique := make([]net.IP, 0, len(ips))

	// Сначала собираем IPv4, затем IPv6 (если не задан фильтр)
	for _, ip := range ips {
		key := ip.String()
		if !seen[key] {
			seen[key] = true
			unique = append(unique, ip)
		}
	}
	return unique, nil
}
