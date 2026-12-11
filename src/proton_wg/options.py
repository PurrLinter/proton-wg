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
    list_only: bool = False
    dir: str = "."
    prefix: str = ""
    port_files: bool = False
    list_file: str | None = None
    ignore_list: bool = False

    # terminal output
    plain: bool = False
    no_color: bool = False

    # server type and interrupted jobs
    servers: str | None = None
    resume: bool | None = None

    # server selection
    entry_country_codes: list[str] | None = None
    exit_country_codes: list[str] | None = None
    feature: list[str] | None = None
    threshold: int = 100
    unique_entry_ips: bool = False
    low_load: bool = False
    limit: int = -1
    random: int = -1

    # reachability check
    ping: bool = True
    reping: bool = False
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
    list_path: str = "proton-servers.txt"  # the list file in use
