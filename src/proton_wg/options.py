"""All settings of one run, collected from the command line."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Options:
    """The command line after parsing and validation. Defaults here must match the ones in cli.py (a test checks it).

    Some values are filled in or corrected while running (servers, port, udp_ping, no_logout), which is why
    the class is not frozen.
    """

    # account and connection
    username: str | None = None
    password: str | None = None
    proxy: str | None = None
    verbose: int = 0
    session: bool = False
    no_logout: bool = False
    remember: bool = True
    forget: bool = False

    # output and server list file
    no_certs: bool = False
    config: bool = False
    dir: str = "configs"
    prefix: str = ""
    port_files: bool = False
    list_file: str | None = None
    from_list: str | None = None

    # terminal output
    plain: bool = False
    no_color: bool = False

    # server type and interrupted jobs
    servers: str | None = None
    resume: bool | None = None

    # server selection
    country_codes: list[str] | None = None
    server_types: tuple = ("normal",)
    entry_country_codes: list[str] | None = None
    exit_country_codes: list[str] | None = None
    feature: list[str] | None = None
    threshold: int = 100
    unique_entry_ips: bool = False
    low_load: bool = False
    limit: int = 15  # default keeps clear of rate limits; -1 = no limit
    limit_is_default: bool = True
    random: int = -1

    # reachability check
    ping: bool = True
    ping_method: str = "either"
    ping_ports: str = "auto"
    ping_timeout: float = 2.0
    udp_ping: bool = True
    low_ping: bool = False
    best_score: bool = False

    # rate limiting and expiry
    cooldown: str = "auto"
    revoke_all: bool = False
    revoke_cooldown: float | None = None
    force: bool = False
    renew_days: int = 7
    replace_lost: bool = False  # revoke a certificate whose config is lost and issue a new one
    prune: bool | None = None  # None = ask at the end (in a terminal)
    cert_limit: int | None = None
    expire_hours: int = 24 * 365

    # WireGuard config options
    port: int | None = None
    endpoint_ports: str = "auto"
    netshield_level: int | str = 0
    safe_mode: bool = False
    moderate_nat: bool = False
    port_forwarding: bool = False
    accelerator: bool = True

    # derived while parsing (see cli.py)
    features: set = field(default_factory = set)  # ServerFeatureEnum values from --feature
    cooldown_base: float = 5.0  # starting wait between certificate requests, seconds
    revoke_base: float = 3.0  # starting wait between revoke requests, seconds
    list_path: str = "configs/.proton-servers.json"  # the list file written on every run
    session_is_shared: bool = False
    proxy_source: str = ""  # where the proxy came from (flag, saved settings, environment)
    proxy_warnings: list = field(default_factory = list)
