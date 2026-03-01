# tcpproxy

A Go-based TCP proxy tool that establishes a secure tunnel between a client and a server using a TUN device and TLS.

## Build

```bash
make build
```

## Usage

You must configure `tproxyt` using a YAML configuration file.

### Running with Configuration File

```bash
./tproxyt -config config.yaml
```

**Client Example (`config.yaml`):**
```yaml
mode: client
secret: mysecretpassword
tun:
  name: tun0
  ip: 10.0.0.1/24
  mtu: 1420
client:
  remote_addr: 1.2.3.4:443
  server_name: example.com
  tun_virtual_ip: 10.0.0.2
  tun_proxy_port: 8080
```

**Server Example (`config.yaml`):**
```yaml
mode: server
secret: mysecretpassword
tun:
  name: tun1
  ip: 10.0.0.254/24
server:
  local_addr: 0.0.0.0:443
  cert: ./ssl/server.crt
  key: ./ssl/server.key
```

### Process Management

- `-foreground`: Run process in foreground (default false).

```bash
./tproxyt -config config.yaml -foreground
```