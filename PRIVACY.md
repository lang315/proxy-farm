# Privacy policy

Last updated: 2026-12-29. Applies to the Proxy Farm desktop app (macOS and Windows); the
`pfarm` command-line program is covered in [its own section](#pfarm-command-line).

## Summary

- Proxy Farm **collects nothing**. There is no telemetry, no analytics, no crash
  reporting and no account with us.
- Everything the app stores stays on your computer. Passwords and keys are encrypted with
  your operating system's key store.
- The app talks only to your VPN provider and to the services listed below, for the
  reasons given.

## What stays on your computer

All files live in the app's data folder (Electron's `userData` folder):

| OS | Folder |
|---|---|
| macOS | `~/Library/Application Support/Proxy Farm/` |
| Windows | `%APPDATA%\Proxy Farm\` |

| File | Contents |
|---|---|
| `state.json` | Settings, ports (location, port number, pinned server), account metadata such as the label you see in the app (for example a ZoogVPN email address or the HMA device id), server health notes. For HMA it also keeps the non-secret parts of the device the app registered (a fingerprint derived from this machine, the tenant and container ids, the device id and the OpenVPN CA certificate), plus a masked hint of the license key — never the key itself. **Not encrypted, but holds no passwords or keys.** |
| `secrets/*.bin` | One encrypted file per secret: provider passwords, the Surfshark and NordLynx private keys, the **Surfshark account renewal token**, imported config files, the HMA device credentials, **HMA license key** and its token-renewal (refresh) token, the proxy password and the webhook key. |
| `cache/surfshark-clusters.json`, `cache/surfshark-pools.json` | Surfshark's public server list and the server IPs found through DNS. |
| `cache/nordvpn-servers.json` | NordVPN's public server list (server IPs, load and WireGuard public keys). |
| `cache/expressvpn-pools.json` | The server IPs found through DNS for ExpressVPN's location names. |
| `cache/hma-geos.json`, `cache/hma-se-catalog.json` | HMA's public location list and the gateway IPs discovered for each location. |
| `pids.json` | Process ids of running sing-box processes, so a crash does not leave them behind. |
| `state.json.v1.bak`, `state.json.corrupt-*` | Backups made only when an old or unreadable state file is replaced. |

Electron also keeps its usual browser-engine files there (for example local storage for
the theme choice).

**Secrets.** Secrets are encrypted with Electron `safeStorage`: the macOS Keychain on
macOS, DPAPI on Windows. If encryption is not available, secrets are kept in memory for
that session only and are never written to disk in plain text; the app shows a warning.

**HMA.** You add HMA by entering your HMA license (activation) key. Proxy Farm registers
its **own** device with HMA's backend (the Avast/NLOK SecureLine "se-platform" service
the HMA app itself uses) — it does not read or change the HMA app's files or device. From
the license key it looks up your subscription, registers a device identified by a
fingerprint derived from this machine, and fetches that device's OpenVPN credentials and
CA certificate. It then asks the backend which gateways serve a location (the same
"discover" call the HMA app makes on connect), so locations and exit IPs stay fresh and
rotate like the real app. The device's username and password, **your license key** and the
token-renewal (refresh) token are kept in the encrypted secret store; only the non-secret
device identity (fingerprint, tenant/container/device ids, CA, when its credentials were
last fetched) and a masked hint of the license key are in `state.json`
(see the table above), so the app can renew the device and its short-lived token without
asking you again. These requests go directly from your computer, so HMA/Avast sees your
real IP and your license key, exactly as its own app does.

**Tunnel configs.** sing-box configs, keys and certificates are passed to sing-box on
standard input and never written to disk.

**Logs.** Per-port logs are kept in memory only (a fixed-size buffer per port) and are
gone when the app quits. Usernames, passwords, keys, the HMA device id and long hex
tokens are redacted before a line is stored.

## Network connections

The app makes these connections. Nothing else is contacted.

| Destination | When | Why | What it sees |
|---|---|---|---|
| Your VPN provider's servers | When a port starts | To build the tunnel | Your real IP and your credentials, as with the provider's own app |
| `https://my-win.avast.com/v1/query/get-exact-application-licenses` | Once, when you add an HMA license key | Look up the subscription behind your HMA license key | Your real IP and the license key |
| `https://api.se-platform.com/…` (`aladdin`, `passage`, `discovery/geos`, `discovery/discover`, `elysium`) | When HMA is used: registering the device, renewing its token (~12 h), re-fetching its credentials (every 7 days, like the HMA app), listing locations (at most every 12 h), and discovering gateways for one location at a time — on add / Change IP / opening its server list, and every 10 minutes for locations with an active port | Register Proxy Farm's HMA device, fetch its connection credentials, and get fresh gateway IPs — the same backend the HMA app uses | Your real IP, the license key, and the device identity |
| `https://api.surfshark.com/v1/auth/login`, `/v1/auth/renew` | When you add a Surfshark account by email/password, and to renew the token afterwards | Sign in and keep a valid session; only the renewal token is kept, the password is used once and discarded | Your real IP, your email and password (once), over Surfshark's mutual-TLS API |
| `https://api.surfshark.com/v1/account/users/public-keys`, `/public-keys/validate` | When a Surfshark account signs in, and to re-register the key before it expires / after a failed handshake | Register Proxy Farm's own WireGuard public key with your account (Surfshark keys are account-bound and expire) | Your real IP, your WireGuard public key, over mutual-TLS |
| `https://api.surfshark.com/v4/server/clusters/all` | When Surfshark is used; at most every 12 hours | Surfshark's public server list | Your real IP |
| Your system DNS resolver and `https://dns.google/resolve` | When Surfshark is used; at most every 12 hours | Find the servers behind each Surfshark location name | Your real IP (Google, for DoH) and the Surfshark hostnames you use |
| `https://api.nordvpn.com/v1/servers` | When NordVPN is used; at most every 12 hours; no account or token is sent | NordVPN's public server list | Your real IP |
| `https://api.nordvpn.com/v1/users/services/credentials` | Once, when you add a NordVPN account with an access token | Exchange the token for your NordLynx private key; the token is then discarded, never stored | Your real IP and the access token |
| Your system DNS resolver and `https://dns.google/resolve` | When ExpressVPN is used; at most every 12 hours. ExpressVPN itself gets no request: its server list is bundled with the app | Find the servers behind each ExpressVPN location name (`*.expressnetw.com`) | Your real IP (Google, for DoH) and the ExpressVPN hostnames |
| Your system DNS resolver | Before a port connects to a server given by hostname (ZoogVPN, config files) | Resolve the server address | The VPN server hostnames |
| `1.1.1.1` (Cloudflare DNS over HTTPS) | While a port is used | DNS for traffic you send through the proxy | The tunnel's exit IP, not yours |
| `https://www.gstatic.com/generate_204` | Every 30 s per running port | Check the tunnel works | The tunnel's exit IP, not yours |
| `https://api.ipify.org`, `https://ifconfig.co/json`, `https://ipinfo.io/json` | After each port start, on Change IP and when you test a port; tried in that order until one answers with a country | Learn the exit IP and its country | The tunnel's exit IP, not yours |
| `https://speed.cloudflare.com/__down` | Only when you run a speed test | Measure download speed | The tunnel's exit IP, not yours |
| GitHub Releases of `lang315/proxy-farm` | On start and once a day if "Check for updates automatically" is on (default), or when you click "Check for updates" | Check for and download updates | Your real IP and the app version |

The connectivity, exit-IP and speed checks go **through the tunnel**, so those services
see the VPN exit IP, not your own. The Surfshark list and DNS lookups go directly from
your computer, so they reveal that you use Surfshark and which locations. Likewise the
NordVPN server list and the token exchange go directly from your computer, so NordVPN
sees your real IP when you use them. The ExpressVPN DNS lookups go directly too, so your
DNS resolver and Google see which ExpressVPN locations the app looks up (all of them,
not only the ones you use). The HMA (Avast/NLOK se-platform) calls go directly from your
computer too, so HMA/Avast sees your real IP and your license key when you use HMA.

The optional rotate webhook is a local listener you turn on yourself. It does not
contact anything.

## Updates

Update checks use electron-updater against this repository's GitHub Releases. Turning
off "Check for updates automatically" in Settings stops the automatic checks. Updates are
installed only when you choose.

## Deleting your data

1. Quit Proxy Farm (from the tray icon: *Quit Proxy Farm*).
2. Delete the data folder:
   - macOS: `~/Library/Application Support/Proxy Farm/`
   - Windows: `%APPDATA%\Proxy Farm\`
3. Uninstall the app: on macOS, move Proxy Farm from Applications to the Trash; on
   Windows, use *Settings → Apps*. Deleting the data folder in step 2 removes the HMA
   license key, device identity and discovered gateways with it. The HMA device Proxy Farm
   registered stays on your HMA account's device list until you remove it there.

On macOS, `safeStorage` also keeps one encryption key in your login keychain (an entry
named after the app, such as "Proxy Farm Safe Storage"). You can delete it in Keychain
Access.

## Third parties

Your VPN provider, HMA/Avast (NLOK), GitHub, Google, Cloudflare, ipify, ifconfig.co and
ipinfo.io have their own privacy policies, which apply to the connections above. Proxy Farm
does not share any data with them beyond what those connections carry.

## pfarm (command line)

`pfarm` is a separate program for Linux and macOS. It shares no data with the desktop app
and collects nothing either.

**What stays on your computer.** Files are in its state directory, readable only by your
user: `~/.local/state/pfarm/` on Linux (or under `$XDG_STATE_HOME`),
`~/Library/Application Support/pfarm/` on macOS, or `PFARM_STATE_DIR`.

| File | Contents |
|---|---|
| `state.json` | A random fingerprint that identifies this installation to HMA, and, while signed in, the registered Device: tenant, container and device ids, the OpenVPN CA certificate, when the credentials were fetched and, if HMA refused to renew the sign-in, why and when to try again. Also your Ports (Port number, Location, Server, whether the Port was ever online on it, on or off), the known Servers of each Location you have used, with when each was last listed, last worked and refused the credentials, and for NordVPN its WireGuard public key, and how many recent connection attempts count towards the limit. For each NordLynx key that you have tried: whether it has ever worked, how many attempts without a tunnel it has made if not, and the first 16 hex digits of its SHA-256 hash, which tell it from another key and do not give it away. These stay after signing out or signing in with another key, so that neither starts the count over. |
| `locations.json` | HMA's public location list and when it was fetched. |
| `nordvpn-servers.json` | NordVPN's public server list (cities, server IPs, load and WireGuard public keys) and when it was fetched. |
| `secrets.json` | Your HMA license key, the Device password, the token-renewal (refresh) token, your NordLynx private key if you signed in to NordVPN, and the random password of your proxies. The NordVPN access token is not stored. |
| `processes.json` | The process id, executable path and start time of each running sing-box, so that a crash does not leave them behind. |
| `sing-box/` | The downloaded sing-box program. |
| `lock`, `pfarm.sock` | Hold no data: they keep a second `pfarm serve` out and connect the other commands to the running one. |

**Secrets are not encrypted.** `secrets.json` is protected only by its file permissions
(`0600`). Root, anyone who can act as your user, and anyone holding a backup or disk image
that includes it can read it. Keys, passwords, tokens and Device ids are redacted from
`pfarm`'s logs and error messages. sing-box configs hold these secrets too; they are passed to
sing-box on standard input and never written to disk. sing-box's own log, which names the
sites you visit, is not stored or shown, except for the line that explains a fatal error.
`pfarm export` prints the proxy password to your terminal, as part of each proxy URL.

**Network connections.**

| Destination | When | Why | What it sees |
|---|---|---|---|
| `https://my-win.avast.com/v1/query/get-exact-application-licenses` | On `pfarm login` | Look up the subscription behind your license key | Your real IP, the license key and the fingerprint |
| `https://api.se-platform.com/aladdin/v1/authorization/associate-license` | On `pfarm login`, and when HMA refuses the renewal below | Register this installation as its own HMA Device, or get new tokens for it | Your real IP, the license key and the fingerprint |
| `https://api.se-platform.com/elysium/v1/renew` | Before a `credentials` or `discover` call (below), when `pfarm serve` has no valid access token: about twice a day while a Port is on, after a restart, and when HMA rejects the token. After HMA refused to renew the sign-in, also on `pfarm rotate` and `pfarm start` | Renew the sign-in | Your real IP, the Device id and its refresh token |
| `https://api.se-platform.com/passage/v6/devices/…/credentials` | On `pfarm login`; when the credentials are 7 days old and no Port is on; when VPN Servers refuse them, at most every 6 hours, or every 10 minutes while HMA does not answer; when HMA has registered a new Device; when the answer to an earlier call got lost; and on `pfarm rotate` and `pfarm start` after HMA refused this call | Fetch the Device's VPN password and CA certificate | Your real IP, the Device id and its access token |
| `https://api.se-platform.com/discovery/v12/geos` | On `pfarm locations`, `pfarm add` and `pfarm rotate --same-country`, when the stored list is more than 12 hours old or missing; no key or token is sent | Fetch HMA's public location list | Your real IP |
| `https://api.se-platform.com/discovery/v9/discover` | On `pfarm add`, for the chosen Location only; on `pfarm start`, for a Port that needs another Server; on `pfarm rotate`, when no other Server is free, and with `--same-country` then also for up to 3 other Locations of the country; and every 10 minutes for each Location in which a Port is switched on, less often while HMA does not answer or refuses the sign-in | Get the Location's current Servers | Your real IP, the Device's access token and the Location |
| `https://api.nordvpn.com/v1/servers` | While signed in to NordVPN, on `pfarm locations`, on `pfarm add` of a NordVPN Location or of a name that HMA does not have, on `pfarm start` and `pfarm rotate` of a NordVPN Port that needs another Server, and every 10 minutes while a NordVPN Port is switched on, but only when the stored list is more than 12 hours old or missing. If NordVPN does not answer, an old list is used for another hour before it is asked again; no key or token is sent | Fetch NordVPN's public server list | Your real IP |
| `https://api.nordvpn.com/v1/users/services/credentials` | On `pfarm login nordvpn` with an access token; not with a NordLynx key | Exchange the token for your NordLynx private key | Your real IP and the access token |
| `https://api.nordvpn.com/v1/users/services` | Right after it | Refuse an account whose NordVPN subscription has ended | Your real IP and the access token |
| HMA's VPN Servers | When a Port starts, while it is online, and when it reconnects after a failure | Build the tunnel | Your real IP, the Device id and its password |
| NordVPN's VPN Servers (UDP port 51820) | When a NordVPN Port starts, while it is online, and when it reconnects after a failure. A NordLynx key that has never worked makes at most 3 attempts, and then one for each `pfarm start`, `pfarm rotate` or `pfarm login nordvpn` | Build the tunnel (WireGuard) | Your real IP and the public key that belongs to your NordLynx private key, which itself is not sent |
| `https://api.ipify.org`, then `https://ifconfig.co/json`, then `https://ipinfo.io/json` | After each time a Port connects, and every 30 minutes while it is online, in this order until one answers | Learn the Port's Exit IP | The Exit IP, not yours: the request goes through the tunnel |
| `https://www.gstatic.com/generate_204` (Google) | Every 30 seconds while a Port is online, after it connects when none of the Exit IP services answered, and about every second while a NordVPN Port connects | Check that the tunnel works | The Exit IP, not yours |
| `https://1.1.1.1` (Cloudflare DNS over HTTPS) | While a Port is used, and for the two rows above | Resolve the names requested through the proxy | The Exit IP, not yours, and those names |
| `https://github.com/SagerNet/sing-box/releases/download/v1.14.2/…`, which redirects to GitHub's download servers (`*.githubusercontent.com`) | On the first `pfarm serve`, and again only if the stored copy is gone or no longer matches its checksum. Never with `pfarm serve --sing-box <path>` | Download the official sing-box release, checked against a SHA-256 built into `pfarm` and kept in the state directory | Your real IP and the platform of the archive |

**Incoming connections.** The proxies listen on `127.0.0.1` unless you start
`pfarm serve --listen 0.0.0.0`; then other machines that can reach yours can use them with
the proxy password, which SOCKS5/HTTP sends unencrypted.

As the desktop app does, `pfarm` identifies itself to HMA's services as the HMA Windows
app. NordVPN gets no such name, only the standard `User-Agent` of programs written in Go.

**Signing out and deleting.** `pfarm logout hma` or `pfarm logout nordvpn` stops the Ports
of that provider and deletes its secrets (for HMA also the Device details); without a name it
means the only one you are signed in to. It keeps the list of Ports and the fingerprint so that
signing in to HMA again reuses the same Device. The last sign-out deletes `secrets.json`. To
remove everything, stop `pfarm serve` and delete the state directory; the next login then
uses another Device slot. Neither releases the slot at HMA.

## Changes and contact

Changes to this policy are recorded in this file's git history. Questions:
[GitHub Discussions](https://github.com/lang315/proxy-farm/discussions).
