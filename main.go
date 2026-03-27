package main

import (
	"codeberg.org/miekg/dns/dnsutil"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
)

// CheckResult содержит результаты проверки для одного DNSBL сервиса
type CheckResult struct {
	Service string `json:"service"`
	Listed  bool   `json:"listed"`
	Result  string `json:"result,omitempty"`
	Error   string `json:"error,omitempty"`
}

// IPCheckResult содержит полный результат проверки IP адреса
type IPCheckResult struct {
	IP      string        `json:"ip"`
	Checked time.Time     `json:"checked"`
	Results []CheckResult `json:"results"`
	Summary SummaryStat   `json:"summary"`
}

// SummaryStat содержит статистику проверки
type SummaryStat struct {
	TotalChecked int `json:"total_checked"`
	Listed       int `json:"listed"`
	Clean        int `json:"clean"`
	Errors       int `json:"errors"`
}

// DNSBL сервисы для проверки
var dnsblServices = map[string]string{
	"Spamhaus ZEN":      "zen.spamhaus.org",
	"Spamhaus PBL":      "pbl.spamhaus.org",
	"Spamhaus CSS":      "css.spamhaus.org",
	"Barracuda":         "b.barracudacentral.org",
	"SORBS":             "dnsbl.sorbs.net",
	"Project Honey Pot": "dnsbl.httpbl.org",
	"OpenPhish":         "phishing.mailspike.org",
}

// ReverseIP разворачивает IP адрес для DNSBL запроса
func reverseIP(ip string) (string, error) {
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return "", fmt.Errorf("invalid IP address: %s", ip)
	}

	if parsedIP.To4() != nil {
		// IPv4
		octets := [4]int{}
		_, err := fmt.Sscanf(ip, "%d.%d.%d.%d", &octets[0], &octets[1], &octets[2], &octets[3])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d.%d.%d.%d", octets[3], octets[2], octets[1], octets[0]), nil
	}

	return "", fmt.Errorf("IPv6 not fully supported in this version")
}

// CheckIPInDNSBL проверяет IP в одном DNSBL сервисе
func checkIPInDNSBL(ctx context.Context, reversedIP, service, dnsServer string) CheckResult {
	result := CheckResult{
		Service: service,
		Listed:  false,
	}

	query := reversedIP + "." + service

	c := &dns.Client{}
	m := &dns.Msg{}

	dnsutil.SetQuestion(m, dnsutil.Fqdn(query), dns.TypeA)

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	resp, _, err := c.Exchange(ctx, m, "udp", dnsServer)
	if err != nil {
		result.Error = err.Error()
		return result
	}

	// DNSBL работает так:
	// - NXDOMAIN (RcodeNameError): IP НЕ в списке
	// - NOERROR (RcodeSuccess) + Answer: IP В СПИСКЕ
	// - Другие ошибки: проблема с запросом

	if resp.Rcode == dns.RcodeNameError {
		// Явно не в списке
		result.Listed = false
		return result
	}

	if resp.Rcode != dns.RcodeSuccess {
		// Неправильный ответ от сервера
		result.Error = fmt.Sprintf("DNS error: %s", dns.RcodeToString[resp.Rcode])
		return result
	}

	// NOERROR с записями = IP в списке
	if len(resp.Answer) > 0 {
		result.Listed = true
		for _, ans := range resp.Answer {
			if a, ok := ans.(*dns.A); ok {
				result.Result = a.A.String()
				break
			}
		}
	}

	return result
}

// CheckIP проверяет IP адрес во всех сервисах
func checkIP(ctx context.Context, ipAddress, dnsServer string) (*IPCheckResult, error) {
	// Валидация IP
	if net.ParseIP(ipAddress) == nil {
		return nil, fmt.Errorf("invalid IP address: %s", ipAddress)
	}

	// Развернуть IP
	reversedIP, err := reverseIP(ipAddress)
	if err != nil {
		return nil, err
	}

	result := &IPCheckResult{
		IP:      ipAddress,
		Checked: time.Now(),
		Results: make([]CheckResult, 0),
		Summary: SummaryStat{
			TotalChecked: len(dnsblServices),
		},
	}

	// Запускаем проверки параллельно
	var wg sync.WaitGroup
	resultsChan := make(chan CheckResult, len(dnsblServices))

	for service, dnsbl := range dnsblServices {
		wg.Add(1)
		go func(svc, dnsblHost string) {
			defer wg.Done()
			checkResult := checkIPInDNSBL(ctx, reversedIP, dnsblHost, dnsServer)
			checkResult.Service = svc
			resultsChan <- checkResult
		}(service, dnsbl)
	}

	// Ждем завершения всех проверок
	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	// Собираем результаты
	for checkResult := range resultsChan {
		result.Results = append(result.Results, checkResult)
		if checkResult.Error != "" {
			result.Summary.Errors++
		} else if checkResult.Listed {
			result.Summary.Listed++
		} else {
			result.Summary.Clean++
		}
	}

	return result, nil
}

func main() {
	dnsServerFlag := flag.String("dns", "8.8.8.8:53", "DNS server address (default: 8.8.8.8:53)")
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: %s [options] <IP address>\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Options:\n")
		fmt.Fprintf(os.Stderr, "  -dns string\n")
		fmt.Fprintf(os.Stderr, "    \tDNS server address (default \"8.8.8.8:53\")\n")
		fmt.Fprintf(os.Stderr, "Example: %s -dns 1.1.1.1:53 192.168.1.1\n", os.Args[0])
		os.Exit(1)
	}

	ipAddress := args[0]

	ctx := context.Background()

	result, err := checkIP(ctx, ipAddress, *dnsServerFlag)
	if err != nil {
		log.Fatalf("Error: %v\n", err)
	}

	// Выводим результат в JSON формате
	jsonData, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		log.Fatalf("Error marshaling JSON: %v\n", err)
	}

	fmt.Println(string(jsonData))
}
