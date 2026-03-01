package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Mode    string        `yaml:"mode"`
	Secret  string        `yaml:"secret"`
	Timeout string        `yaml:"timeout"` // Duration as string
	CACert  string        `yaml:"cacert,omitempty"`
	Logging LoggingConfig `yaml:"logging"`
	TUN     TUNConfig     `yaml:"tun"`
	Client  ClientConfig  `yaml:"client,omitempty"`
	Server  ServerConfig  `yaml:"server,omitempty"`
}

type LoggingConfig struct {
	Level    string `yaml:"level"`    // "debug", "info", "warn", "error"
	Encoding string `yaml:"encoding"` // "json", "console"
}

type TUNConfig struct {
	Name string `yaml:"name"`
	IP   string `yaml:"ip"`
	MTU  int    `yaml:"mtu,omitempty"`
}

type ClientConfig struct {
	RemoteAddr   string `yaml:"remote_addr"`
	ServerName   string `yaml:"server_name"`
	TunVirtualIP string `yaml:"tun_virtual_ip"`
	TunProxyPort int    `yaml:"tun_proxy_port"`
	SNIHosts     string `yaml:"sni_hosts,omitempty"`
}

type ServerConfig struct {
	LocalAddr string `yaml:"local_addr"`
	FallAddr  string `yaml:"fallback_addr,omitempty"`
	Cert      string `yaml:"cert"`
	Key       string `yaml:"key"`
	IPv6Hosts string `yaml:"ipv6_hosts,omitempty"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	// Set defaults
	if cfg.Logging.Level == "" {
		cfg.Logging.Level = "info"
	}
	if cfg.Logging.Encoding == "" {
		cfg.Logging.Encoding = "console"
	}
	if cfg.TUN.MTU == 0 {
		cfg.TUN.MTU = 1420
	}
	if cfg.Timeout == "" {
		cfg.Timeout = "1h"
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (c *Config) Validate() error {
	if c.Mode != "client" && c.Mode != "server" {
		return fmt.Errorf("mode must be 'client' or 'server'")
	}
	if c.Secret == "" {
		return fmt.Errorf("secret is required")
	}

	if c.Mode == "client" {
		if c.Client.RemoteAddr == "" {
			return fmt.Errorf("client.remote_addr is required in client mode")
		}
		// Add more client validations as needed
	}

	if c.Mode == "server" {
		if c.Server.LocalAddr == "" {
			return fmt.Errorf("server.local_addr is required in server mode")
		}
		if c.Server.Cert == "" {
			return fmt.Errorf("server.cert is required in server mode")
		}
		if c.Server.Key == "" {
			return fmt.Errorf("server.key is required in server mode")
		}
	}

	return nil
}

func (c *Config) GetTimeout() time.Duration {
	d, _ := time.ParseDuration(c.Timeout)
	return d
}
