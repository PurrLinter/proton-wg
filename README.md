# Proton VPN WireGuard downloader

Creates WireGuard configs for the ProtonVPN servers your account can use (or only the free ones): signs in,
optionally tests which servers you can reach (ICMP, TCP and a real WireGuard UDP handshake), scores them and registers
one certificate per server.

## Install

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
./scripts/fetch_proton_libs.sh
```

## Use

```bash
proton-wg --help
proton-wg --bestscore -i 8 -l -d ./configs
proton-wg -d ./configs
```

Username and password are asked at sign in (or given with `-u` / `-p`). A proxy is only used with `--proxy URL` in case proton api in blocked in your network and will only be used for the api calls.
After the first sign in the session token (never
the password) is saved in Proton's keyring and in `~/.config/proton-wg/login.json`. to log-out you may use `proton-wg --forget`

## Tests

Install the project with its dev dependencies and fetch Proton's libraries (see Install), then run pytest:

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e ".[dev]"
./scripts/fetch_proton_libs.sh
python -m pytest
```
