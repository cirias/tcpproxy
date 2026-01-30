package config

import (
	"os"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	// Create a temporary valid config file
	validConfig := `
mode: client
secret: mysecret
tun:
  name: tun0
  ip: 10.0.0.1/24
client:
  remote_addr: 1.2.3.4:443
  server_name: example.com
  tun_virtual_ip: 10.0.0.2
  tun_proxy_port: 8080
`
	tmpFile, err := os.CreateTemp("", "config_test_*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString(validConfig); err != nil {
		t.Fatal(err)
	}
	tmpFile.Close()

	cfg, err := LoadConfig(tmpFile.Name())
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	if cfg.Mode != "client" {
		t.Errorf("Expected mode 'client', got '%s'", cfg.Mode)
	}
	if cfg.Client.RemoteAddr != "1.2.3.4:443" {
		t.Errorf("Expected remote_addr '1.2.3.4:443', got '%s'", cfg.Client.RemoteAddr)
	}
    if cfg.TUN.MTU != 1420 {
        t.Errorf("Expected default MTU 1420, got %d", cfg.TUN.MTU)
    }
}

func TestLoadConfigInvalid(t *testing.T) {
    invalidConfig := `
mode: client
# secret missing
client:
  remote_addr: 1.2.3.4:443
`
    tmpFile, err := os.CreateTemp("", "config_invalid_*.yaml")
    if err != nil {
        t.Fatal(err)
    }
    defer os.Remove(tmpFile.Name())
    
    if _, err := tmpFile.WriteString(invalidConfig); err != nil {
        t.Fatal(err)
    }
    tmpFile.Close()

    _, err = LoadConfig(tmpFile.Name())
    if err == nil {
        t.Error("Expected error for invalid config, got nil")
    }
}
