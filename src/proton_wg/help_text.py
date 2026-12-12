"""Long help text shown at the end of --help."""

from __future__ import annotations

HELP_EPILOG = """\
screen:
  In a terminal the whole run is shown in a box that fills the window (log, progress bar, questions) and follows
  the window size. Questions are answered with the arrow keys and Enter. When the run ends the box closes and the
  complete log stays on your screen. With --plain, in a pipe or in a very small window the output is plain lines.

typical workflow:
  1. look first, nothing is created (ping is on by default; servers are scored and sorted, best first):
       %(prog)s --country NL SE --no-certs
  2. generate configs for the best 15 servers (the default limit) into ./configs:
       %(prog)s --country NL SE
     Running it again only creates what is missing, and renews certificates that expire within 7 days
     (--renew-days). At the end it offers to revoke and delete configs that are not in the current list.
  3. want more or other servers?  -i 40 | -i all | --type tor secure-core | -f p2p | --country US

default limit:
  Only the best 15 servers are used (-i N to change, -i all for no limit). It is set to avoid Proton's rate limits and
  long cooldowns. Servers are sorted by score, so you always get the best ones and rarely need more.

settings and proxy:
  --config opens a menu (a tick means on, a cross off; settings with several values open a list to choose from) for NetShield, Moderate NAT, NAT-PMP, non-standard ports and
  VPN Accelerator, and for the everyday defaults: how many servers (-i), server type, countries, maximum load,
  reachability tests, output folder, file name prefix, one file per port, renew days, what to do with configs that are
  not in the list, replacing lost certificates, certificate limit, keeping the login, and a proxy. Everything is
  saved in ~/.config/proton-wg/config.json (owner-only) and used by every run. A command line flag overrides the saved
  value for one run.
  The proxy is taken from --proxy, else the one saved with --config, else the system wide HTTPS_PROXY / ALL_PROXY /
  HTTP_PROXY variables (never from a .env file or from the code). It is used for Proton API calls only: the ping and
  WireGuard tests always connect directly. If the proxy does not answer you get a message saying so.

file names:
  RANK-COUNTRY-NUMBER.conf, ie 03-NL-55.conf (free servers: 03-NL-55-F.conf): the number in front is the place of the
  server in the scored list (01 = best). Every run renames the configs it keeps to their new rank. A config whose
  server is no longer in the list gets xx instead of a number (xx-NL-55.conf), so you can see it is not ranked any
  more; it gets a rank again if the server comes back. A free server is marked with a single -F to keep names short
  (wg-quick limits interface names to 15 characters).

lost configs:
  Proton shows a private key only once, when the certificate is made, so the config of a certificate that exists on
  your account but not in the folder cannot be rebuilt. By default such servers are skipped (no duplicate). With
  --replace-lost (or the setting in --config) the old certificate is revoked and a new one issued in its place.

sign in:
  Username and password are asked at sign in unless given with -u / -p (flags end up in your shell history, so the
  prompt is the safer choice). The login (session token only, never your password) is kept by Proton's own
  libraries in their own store (~/.config/Proton, the place proton-core chooses), the same one the Proton VPN app
  uses, so a login made there is found here and the other way round. This tool keeps no login file of its own.
  --forget removes it (that also signs the Proton app out), --no-remember uses a private session that is never
  stored and is signed out at the end.

certificate limit:
  Before generating, the number of certificates already on your account is compared with the limit of your plan.
  Servers that already have a valid certificate are not counted. If the limit would be exceeded you are asked
  whether to revoke old certificates to make room. The limit values are an assumption (Proton does not publish
  them); correct them with --cert-limit N. Proton's own refusal is handled as well.

notes:
  * --servers all|free picks which servers are used. Default: 'all' (every server your plan can use) for paid
    plans, 'free' for free accounts (detected from your account). Config files are named COUNTRY-SERVERNUMBER,
    with -F added for free servers, ie NL-55-F.conf (free) or NL-961.conf (paid)
  * a generation run that did not finish (Ctrl+C, rate limit, error, crash) is remembered in .proton-job.json
    inside --dir. The next run offers to continue it where it stopped, without selecting servers or testing
    pings again. Use --resume to continue without being asked, --no-resume to discard it and start over
  * every run writes the selected servers to the hidden JSON file <dir>/.proton-servers.json (easy to parse in any
    language), sorted by score, best first (unless --lowload or --lowping is given).
    Generation follows that order. --from-list FILE uses such a file (with rows deleted) as the selection
  * --country takes exit countries (two letters). --type picks server types: normal (default), secure-core, tor,
    p2p, streaming, ipv6, all
  * three kinds of ping: ICMP and TCP are tested up front (and saved in the list file). UDP, the one WireGuard really
    uses, can only be tested AFTER a key is registered, because a WireGuard server ignores everything except
    a handshake from a key it knows. So during generation, each new key is used to send a real WireGuard
    handshake to every WireGuard UDP port (443, 88, 1224, 51820, 500, 4500) of its server. Ports that answer
    are verified end to end. Turn it off with --no-udpping
  * each config has ONE active Endpoint (WireGuard allows only one per peer): the UDP port with the lowest
    latency. The other answering ports are written into the same file as commented '# Endpoint =' lines (same
    key, no extra certificates). Use --portfiles for one file per port instead. If no UDP port answers, the
    ports that answered the TCP test are used as a fallback (only a hint), else the --port default
  * score adds up every answering port, scaled down by its latency (UDP port 20 points, TCP port 10, ICMP 5;
    a port at 100 ms keeps about 70 percent of its points, at 250 ms half). --bestscore sorts by it. Scores in the list
    file have no UDP part yet, the score in each generated config does
  * a new certificate is only created for servers that have none: a config made by this tool in --dir whose
    certificate is valid for more than --renew-days days counts as covered. Nearly expired ones are replaced in
    place. A valid certificate that exists on the account without a config here is not duplicated (the private
    key only lives in the config file). --force creates new ones anyway
  * --revokeall revokes ALL persistent certificates on the account first (asks for confirmation in a terminal).
    Proton may refuse this for scripts: then nothing is generated, and you can delete them on the website
  * each config registers a certificate with your account (valid 365 days by default)
"""
