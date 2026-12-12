# Proton VPN WireGuard Generator

Generate WireGuard configs for the ProtonVPN servers your account can use: signs in, optionally tests which servers you can reach (ICMP, TCP and a real WireGuard UDP handshake), scores them and registers one certificate per server.

## Install

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
./scripts/fetch_proton_libs.sh
```

## Use

```bash
proton-wg --config          # settings menu
proton-wg                   
```

### Proxy

Used for Proton API calls only; the ping and WireGuard tests always connect directly. Order: `--proxy URL`, the
proxy saved with `--config`, then the system wide `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY` variables.

## Tests

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e ".[dev]"
./scripts/fetch_proton_libs.sh
python -m pytest
```
