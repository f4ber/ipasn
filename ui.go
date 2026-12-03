package main

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

// isTerminal проверяет, подключен ли файловый дескриптор к терминалу.
func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	stat, err := f.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

// ColorScheme содержит ANSI-цвета только для доменов и IP-адресов.
type ColorScheme struct {
	Reset  string
	Domain string
	IP     string
}

func initColors(enabled bool) ColorScheme {
	if !enabled {
		return ColorScheme{}
	}
	return ColorScheme{
		Reset:  "\033[0m",
		Domain: "\033[1;36m", // Яркий бирюзовый (Bold Cyan)
		IP:     "\033[1;32m", // Яркий зеленый (Bold Green)
	}
}

// ProgressTracker отвечает за динамический прогресс-бар и лог текущего действия.
type ProgressTracker struct {
	enabled bool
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

	bar := strings.Repeat("█", filled) + strings.Repeat("░", barWidth-filled)
	rawLine := fmt.Sprintf("[%s] %3d%% | %s", bar, pct, message)
	rawRunes := []rune(rawLine)
	if len(rawRunes) > 85 {
		message = string([]rune(message)[:len([]rune(message))-(len(rawRunes)-82)]) + "..."
		rawLine = fmt.Sprintf("[%s] %3d%% | %s", bar, pct, message)
		rawRunes = []rune(rawLine)
	}

	pad := ""
	if len(rawRunes) < p.lastLen {
		pad = strings.Repeat(" ", p.lastLen-len(rawRunes))
	}
	p.lastLen = len(rawRunes)

	fmt.Fprintf(os.Stderr, "\r%s%s", rawLine, pad)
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

// printResult форматирует результат в терминал с аккуратной подсветкой только доменов и IP.
func printResult(res LookupResult, c ColorScheme) {
	if res.Error != "" {
		if res.Domain != "" {
			fmt.Fprintf(os.Stderr, "Домен:       %s%s%s\n", c.Domain, res.Domain, c.Reset)
		}
		fmt.Fprintf(os.Stderr, "Ошибка:      %s\n", res.Error)
		return
	}

	fmt.Printf("Домен:       %s%s%s\n", c.Domain, res.Domain, c.Reset)
	for idx, rec := range res.Records {
		indent := ""
		if len(res.Records) > 1 {
			indent = "  "
			fmt.Printf("  [%d]\n", idx+1)
		}

		prefixVal := rec.Prefix
		if prefixVal == "" {
			prefixVal = "[не определен]"
		}

		asnVal := rec.ASN
		if asnVal == "" {
			if rec.IsLocal {
				asnVal = "N/A"
			} else {
				asnVal = "[не определен]"
			}
		}

		asNameVal := rec.ASName
		if asNameVal == "" {
			asNameVal = "[не определено]"
		}

		fmt.Printf("%sIP:          %s%s%s\n", indent, c.IP, rec.IP, c.Reset)
		fmt.Printf("%sIPv4/IPv6:   %s\n", indent, prefixVal)
		fmt.Printf("%sAS Number:   %s\n", indent, asnVal)
		fmt.Printf("%sAS Name:     %s\n", indent, asNameVal)
	}
}
