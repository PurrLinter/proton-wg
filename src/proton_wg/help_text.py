"""Long help text shown at the end of --help."""

from __future__ import annotations

HELP_EPILOG = """\
typical workflow:
  1. find servers you can reach and save them to proton-servers.txt (ping is on by default):
       %(prog)s -y http://proxyhost:8080 --bestscore -i 8 -l -d ./configs
  2. (optional) edit ./configs/proton-servers.txt and delete the servers you do not want
  3. generate configs for ONLY the servers in that file (adaptive wait between certificate requests: starts at 5 seconds, grows after each rate limit):
       %(prog)s -y http://proxyhost:8080 -d ./configs

credentials and proxy:
  Username and password are asked at sign in unless given with -u / -p (flags end up in your shell history, so the
  prompt is the safer choice). No proxy is used unless one is given with --proxy (system proxy variables such as
  HTTPS_PROXY are ignored).
  A login is saved after the first sign in (the session token only, never your password), so later runs do not
  ask again (kept in Proton's keyring and in ~/.config/proton-wg/login.json, mode 600).
  --forget logs out, deletes it and exits (it does not generate anything), --no-remember never uses or keeps one.

notes:
  * --servers all|free picks which servers are used. Default: 'all' (every server your plan can use) for paid
    plans, 'free' for free accounts (detected from your account). Config files are named COUNTRY-SERVERNUMBER,
    with -FREE added for free servers, ie NL-55-FREE.conf (free) or NL-961.conf (paid)
  * a generation run that did not finish (Ctrl+C, rate limit, error, crash) is remembered in .proton-job.json
    inside --dir. The next run offers to continue it where it stopped, without selecting servers or testing
    pings again. Use --resume to continue without being asked, --no-resume to discard it and start over
  * the list file written by -l is sorted by score, best first (unless --lowload or --lowping is given), and
    generation follows the order of the list file
  * three kinds of ping: ICMP and TCP are tested up front (and saved by -l). UDP, the one WireGuard really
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
  * a new config is only created when its entry IP + server key + ports are not already covered by a .conf
    file in --dir. Use --force to skip that check (ie when an old certificate has expired)
  * --revokeall revokes ALL persistent certificates on the account first (asks for confirmation in a terminal).
    Proton may refuse this for scripts: then nothing is generated, and you can delete them on the website
  * a leftover proton-servers.txt in --dir restricts later runs; use --ignorelist to bypass it. The ping results
    saved in it by -l are reused (no second test); use --reping to test again
  * old list files without saved ping results are tested live as before
  * each config registers a certificate with your account (valid 365 days by default)
"""
