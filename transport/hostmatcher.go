package transport

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

type HostMatcher struct {
	suffixes []string
}

func NewHostMatcherFromFile(filepath string) (*HostMatcher, error) {
	f, err := os.Open(filepath)
	if err != nil {
		return nil, fmt.Errorf("could not open file: %w", err)
	}
	defer f.Close()

	suffixes := make([]string, 0)

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}

		slog.Debug("add suffix", "suffix", line)
		suffixes = append(suffixes, line)
	}

	matcher := &HostMatcher{suffixes}
	return matcher, nil
}

func (m *HostMatcher) Matches(host string) bool {
	for _, suf := range m.suffixes {
		if strings.HasSuffix(host, suf) {
			slog.Debug("host matches suffix", "host", host, "suffix", suf)
			return true
		}
	}
	return false
}
