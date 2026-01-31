package transport

import (
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

func TestHostMatcher_Matches(t *testing.T) {
	testCases := []struct {
		name     string
		suffixes []string
		host     string
		want     bool
	}{
		{
			name:     "exact match",
			suffixes: []string{"example.com"},
			host:     "example.com",
			want:     true,
		},
		{
			name:     "subdomain match with dot prefix",
			suffixes: []string{".example.com"},
			host:     "sub.example.com",
			want:     true,
		},
		{
			name:     "subdomain match without dot prefix",
			suffixes: []string{"example.com"},
			host:     "sub.example.com",
			want:     true,
		},
		{
			name:     "no match",
			suffixes: []string{".google.com"},
			host:     "sub.example.com",
			want:     false,
		},
		{
			name:     "partial match is not a suffix match",
			suffixes: []string{"example"},
			host:     "example.com",
			want:     false,
		},
		{
			name:     "multiple suffixes, first matches",
			suffixes: []string{".example.com", ".google.com"},
			host:     "sub.example.com",
			want:     true,
		},
		{
			name:     "multiple suffixes, second matches",
			suffixes: []string{".google.com", ".example.com"},
			host:     "sub.example.com",
			want:     true,
		},
		{
			name:     "empty host",
			suffixes: []string{".example.com"},
			host:     "",
			want:     false,
		},
		{
			name:     "empty suffixes",
			suffixes: []string{},
			host:     "example.com",
			want:     false,
		},
		{
			name:     "mismatch where host is shorter",
			suffixes: []string{".example.com"},
			host:     "example.co",
			want:     false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			root, _ := addTrieEntries(&node{}, tc.suffixes, struct{}{})
			m := &HostMatcher{root: root}
			if got := m.Matches(tc.host); got != tc.want {
				t.Errorf("HostMatcher.Matches(%q) = %v, want %v", tc.host, got, tc.want)
			}
		})
	}
}

func TestNewHostMatcherFromFile(t *testing.T) {
	t.Run("valid file", func(t *testing.T) {
		content := `
# This is a comment
.example.com

  .google.com
localhost
`
		tmpfile := filepath.Join(t.TempDir(), "hosts.txt")
		if err := os.WriteFile(tmpfile, []byte(content), 0644); err != nil {
			t.Fatalf("Failed to write temp file: %v", err)
		}

		matcher, err := NewHostMatcherFromFile(tmpfile)
		if err != nil {
			t.Fatalf("NewHostMatcherFromFile() error = %v, wantErr %v", err, false)
		}

		wantRoot := &node{
			children: map[string]*node{
				"localhost": &node{value: struct{}{}},
				"com": &node{
					children: map[string]*node{
						"example": &node{value: struct{}{}},
						"google":  &node{value: struct{}{}},
					},
				},
			},
		}
		if !reflect.DeepEqual(matcher.root, wantRoot) {
			t.Errorf("NewHostMatcherFromFile() got root = %v, want %v", matcher.root, wantRoot)
		}
	})

	t.Run("file not found", func(t *testing.T) {
		_, err := NewHostMatcherFromFile("nonexistent-file.txt")
		if err == nil {
			t.Errorf("NewHostMatcherFromFile() error = nil, want an error for non-existent file")
		}
	})
}

func TestHostMatcher_Reload(t *testing.T) {
	tmpDir := t.TempDir()
	configFile := filepath.Join(tmpDir, "hosts.conf")

	// Initial config
	initialContent := ".example.com\n.google.com"
	if err := os.WriteFile(configFile, []byte(initialContent), 0644); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	matcher, err := NewHostMatcherFromFile(configFile)
	if err != nil {
		t.Fatalf("failed to create matcher: %v", err)
	}

	if !matcher.Matches("test.example.com") {
		t.Error("expected match for test.example.com")
	}

	// Update config
	newContent := ".yahoo.com\n.bing.com"
	if err := os.WriteFile(configFile, []byte(newContent), 0644); err != nil {
		t.Fatalf("failed to update config file: %v", err)
	}

	// Reload
	if err := matcher.Reload(); err != nil {
		t.Fatalf("failed to reload matcher: %v", err)
	}

	// Verify new rules
	if matcher.Matches("test.example.com") {
		t.Error("expected no match for test.example.com after reload")
	}
	if !matcher.Matches("test.yahoo.com") {
		t.Error("expected match for test.yahoo.com after reload")
	}
}

func TestHostMatcher_Reload_Failure(t *testing.T) {
	tmpDir := t.TempDir()
	configFile := filepath.Join(tmpDir, "hosts.conf")

	if err := os.WriteFile(configFile, []byte(".example.com"), 0644); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	matcher, err := NewHostMatcherFromFile(configFile)
	if err != nil {
		t.Fatalf("failed to create matcher: %v", err)
	}

	// Remove file to cause reload failure
	if err := os.Remove(configFile); err != nil {
		t.Fatalf("failed to remove config file: %v", err)
	}

	// Reload should fail
	if err := matcher.Reload(); err == nil {
		t.Error("expected error during reload with missing file, got nil")
	}

	// Old config should still work
	if !matcher.Matches("test.example.com") {
		t.Error("expected match for test.example.com to persist after failed reload")
	}
}

func TestHostMatcher_Concurrency(t *testing.T) {
	tmpDir := t.TempDir()
	configFile := filepath.Join(tmpDir, "hosts.conf")

	if err := os.WriteFile(configFile, []byte(".example.com"), 0644); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	matcher, err := NewHostMatcherFromFile(configFile)
	if err != nil {
		t.Fatalf("failed to create matcher: %v", err)
	}

	var wg sync.WaitGroup
	done := make(chan struct{})

	// Readers
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					matcher.Matches("test.example.com")
					matcher.Matches("test.yahoo.com")
				}
			}
		}()
	}

	// Writer (Reloader)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			content := ".example.com"
			if i%2 == 0 {
				content = ".yahoo.com"
			}
			_ = os.WriteFile(configFile, []byte(content), 0644)
			_ = matcher.Reload()
		}
		close(done)
	}()

	wg.Wait()
}
