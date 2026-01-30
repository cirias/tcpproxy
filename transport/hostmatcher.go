package transport

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
)

type node struct {
	children map[string]*node
	isEnd    bool
}

func newNode() *node {
	return &node{
		children: make(map[string]*node),
	}
}

type HostMatcher struct {
	root     *node
	filepath string
	mu       sync.RWMutex
}

func buildTrie(hosts []string) *node {
	root := &node{}
	for _, s := range hosts {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, ".")
		if s == "" {
			continue
		}
		parts := strings.Split(s, ".")
		current := root
		// Process from TLD up
		for i := len(parts) - 1; i >= 0; i-- {
			part := parts[i]
			if part == "" {
				continue
			}
			if current.children == nil {
				current.children = make(map[string]*node)
			}
			if current.children[part] == nil {
				current.children[part] = &node{}
			}
			current = current.children[part]
		}
		current.isEnd = true
	}
	return root
}

func NewHostMatcherFromFile(filepath string) (*HostMatcher, error) {
	hosts, err := loadSuffixes(filepath)
	if err != nil {
		return nil, err
	}

	matcher := &HostMatcher{
		root:     buildTrie(hosts),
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

	newRoot := buildTrie(newSuffixes)

	m.mu.Lock()
	m.root = newRoot
	m.mu.Unlock()

	log.Printf("host matcher reloaded successfully with %d suffixes", len(newSuffixes))
	return nil
}

func (m *HostMatcher) Matches(host string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	host = strings.TrimSuffix(host, ".")
	parts := strings.Split(host, ".")

	current := m.root
	for i := len(parts) - 1; i >= 0; i-- {
		part := parts[i]
		child, ok := current.children[part]
		if !ok {
			return false
		}
		if child.isEnd {
			log.Printf("host %s matches a suffix rule", host)
			return true
		}
		current = child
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
