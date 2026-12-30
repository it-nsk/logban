// This file loads the IPv4 addresses and networks exempt from WAF checks.
package waf

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

func LoadAllowlist(path string) ([]netip.Prefix, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var prefixes []netip.Prefix
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		value, _, _ := strings.Cut(scanner.Text(), "#")
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			ip, ipErr := netip.ParseAddr(value)
			if ipErr != nil || !ip.Is4() {
				return nil, fmt.Errorf("%s:%d: expected an IPv4 address or prefix", path, line)
			}
			prefix = netip.PrefixFrom(ip, 32)
		}
		if !prefix.Addr().Is4() {
			return nil, fmt.Errorf("%s:%d: expected an IPv4 prefix", path, line)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, scanner.Err()
}
