# MikroTik Signal Meter

Zero-dependency Python web dashboard for live Wi-Fi signal alignment and monitoring on MikroTik RouterOS devices via the RouterOS API (`8728` / `8729` TLS).

## Features

- Live RSSI gauge, chain bars (`CH0`, `CH1`, `TX`), SNR, CCQ, TX/RX rates, and time-series chart
- Acoustic alignment beep (pitch scales with signal strength)
- Nearby AP scanner (`/interface/wireless/scan` & `/interface/wifi/scan`)
- Works across RouterOS configurations:
  - Legacy `wireless` (`/interface/wireless`) and RouterOS v7 `wifi` / `wifiwave2` (`/interface/wifi`)
  - Station mode and AP mode (automatic `registration-table` fallback when monitor has no RSSI)
  - Live interface switcher in the UI for multi-radio routers
  - Plaintext API (`8728`) and API-SSL (`8729`, with optional `--tls-insecure` for self-signed certs)
  - RouterOS 6.43+ login and legacy `<6.43` MD5 challenge-response login
- Measurement export to **CSV** (spreadsheet-safe) and **JSON** (with summary stats and last AP scan)

## Requirements

- Python 3.10+ (standard library only, no `pip install` needed)
- RouterOS API service enabled on your MikroTik (`/ip service enable api` or `api-ssl`)

## Quick Start

### 1. Zero-config launch (configure in UI)

```bash
python3 app.py
```

Open `http://127.0.0.1:8765` in your browser — the connection settings dialog opens automatically (or click **Nastavení** anytime to change router IP, credentials, interface, stack, or TLS, and optionally save to `config.json`).

### 2. Using `config.json`

```bash
cp config.example.json config.json
# edit config.json with your router IP and credentials (or leave password empty if none)
python3 app.py
```

### 3. Using CLI flags or environment variables

```bash
python3 app.py --host 192.168.88.1 --user admin --password ""
# or TLS (api-ssl on port 8729)
python3 app.py --host 192.168.88.1 --user admin --tls --tls-insecure
# or env vars
MT_HOST=192.168.88.1 MT_USER=admin MT_PASS="" python3 app.py
```

Open `http://127.0.0.1:8765` in your browser.

## Configuration Reference

Precedence: **CLI flags > Environment variables > `config.json` > Defaults**.

| Config key | Env var | CLI flag | Default | Description |
| --- | --- | --- | --- | --- |
| `host` | `MT_HOST` | `--host` | *(required)* | MikroTik IP or hostname |
| `api_port` | `MT_API_PORT` | `--api-port` | `8728` (`8729` with TLS) | RouterOS API port |
| `user` | `MT_USER` | `--user` | `admin` | RouterOS username |
| `password` | `MT_PASS` | `--password` | `""` | RouterOS password |
| `iface` | `MT_IFACE` | `--iface` | `auto` | Interface name or `auto` |
| `backend` | `MT_BACKEND` | `--backend` | `auto` | `auto`, `wireless`, or `wifi` |
| `tls` | `MT_TLS` | `--tls` | `false` | Enable RouterOS API-SSL |
| `tls_verify` | `MT_TLS_VERIFY` | `--tls-insecure` | `true` | Verify TLS certificate |
| `http_host` | `MT_HTTP_HOST` | `--http-host` | `127.0.0.1` | Local HTTP bind address |
| `http_port` | `MT_HTTP_PORT` | `--http-port` | `8765` | Local HTTP port |
| `scan_duration` | `MT_SCAN_DURATION` | `--scan-duration` | `2` | AP scan duration (seconds) |
| `timeout` | `MT_TIMEOUT` | `--timeout` | `5.0` | Socket timeout (seconds) |

## Tests

```bash
python3 -m unittest -v test_app.py
```
