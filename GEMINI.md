# tcpproxy

A Go-based TCP proxy tool designed to establish a secure tunnel between a client and a server using a TUN device and TLS. It allows for transparent network traffic redirection through a secure channel.

## Project Overview

- **Language:** Go (1.24+)
- **Core Functionality:** Intercepts traffic via a TUN interface, encapsulates it in TLS, and forwards it to a remote server.
- **Architecture:**
    - **Client Mode:** Creates a TUN device, intercepts traffic destined for specific subnets, and forwards it over a TLS connection to the server.
    - **Server Mode:** Listens for TLS connections and forwards traffic to the local network or internet via its own TUN device/network stack.
    - **Configuration:** Recently refactored from command-line flags to a YAML-based configuration system.

## Key Files & Directories

- **`cmd/tproxyt/main.go`**: The main entry point for the application. Handles flag parsing (specifically `-config` and `-foreground`) and initializes the client or server based on the configuration.
- **`config/`**: Contains the configuration struct definitions (`Config`, `TUNConfig`, etc.) and the YAML loading logic.
- **`transport/`**: Contains the core networking logic, including TUN device handling, TCP/TLS tunneling, and connection redirection.
- **`openspec/`**: Contains design specifications and change management artifacts (OpenSpec). This project uses the OpenSpec workflow for managing architectural changes (e.g., `refactor-flags-to-config`).
- **`Makefile`**: Automation for building, testing, and Docker image creation.
- **`docker/`**: Dockerfile and scripts for containerized deployment and testing.

## Building and Running

### Build
To compile the binary for Linux (amd64 and armv7):
```bash
make build
```
This produces the `tproxyt` binary in the project root.

### Run
The application requires a configuration file.

**Client Mode:**
```bash
./tproxyt -config config_client_example.yaml
```

**Server Mode:**
```bash
./tproxyt -config config_server_example.yaml
```

**Note:** The `-foreground` flag can be used to prevent the process from daemonizing (default behavior is to daemonize unless `foreground` is true).

### Testing
Unit tests can be run via Go's test tool, but network tests involving TUN devices often require privileges. The project includes a Docker-based test runner:
```bash
make test_tun_docker
```
This builds a Docker image and runs the tests with `NET_ADMIN` capabilities.

## Configuration

Configuration is managed via a YAML file passed with the `-config` flag. See `config/config.go` for the struct definitions or the example YAML files in the root directory.

**Example Structure:**
```yaml
mode: client
secret: "shared-secret"
tun:
  name: tun0
  ip: 10.0.0.1/24
client:
  remote_addr: 1.2.3.4:443
  server_name: example.com
```

## Development Conventions

- **Change Management:** This project uses OpenSpec for managing larger changes. Check the `openspec/` directory for active designs and tasks.
- **Code Style:** Standard Go idioms.
- **Dependencies:** Managed via `go.mod`. Core dependencies include `golang.org/x/net`, `golang.zx2c4.com/wireguard` (for TUN), and `gopkg.in/yaml.v3`.
