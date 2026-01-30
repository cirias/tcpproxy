package transport

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
)

type HostMatcher struct {
	suffixes []string
	filepath string
	mu       sync.RWMutex
}

func NewHostMatcherFromFile(filepath string) (*HostMatcher, error) {
	suffixes, err := loadSuffixes(filepath)
	if err != nil {
		return nil, err
	}

	matcher := &HostMatcher{
		suffixes: suffixes,
		filepath: filepath,
	}
	return matcher, nil
}

func (m *HostMatcher) Reload() error {
	log.Printf("reloading host matcher from %s", m.filepath)
	newSuffixes, err := loadSuffixes(m.filepath)
	if err != nil {
		return fmt.Errorf("failed to reload host matcher: %w", err)
	}

	m.mu.Lock()
	m.suffixes = newSuffixes
	m.mu.Unlock()

	log.Printf("host matcher reloaded successfully with %d suffixes", len(newSuffixes))
	return nil
}

func (m *HostMatcher) Matches(host string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, suf := range m.suffixes {
		if strings.HasSuffix(host, suf) {
			log.Printf("host %s matches suffix %s", host, suf)
			return true
		}
	}
	return false
}

func loadSuffixes(filepath string) ([]string, error) {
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

		log.Printf("add suffix: %s", line)
		suffixes = append(suffixes, line)
	}
	return suffixes, nil
}
