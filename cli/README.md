# pfarm

`pfarm` is Proxy Farm on the command line, for a Linux server, an SSH session or a
script. It turns an HMA or NordVPN subscription, or both, into local proxy **Ports**: each
Port speaks SOCKS5 and HTTP, has its own tunnel to one VPN Server, and so has its own exit IP.
It is separate from the desktop app and shares no data with it.

`pfarm` is **new**. Its automated tests run against local stand-ins for HMA, NordVPN and
sing-box, so expect rough edges with the real service and on real servers. Please
[report them](https://github.com/lang315/proxy-farm/issues).

## Requirements

- Linux or macOS, amd64 or arm64.
- **Alpine and other musl-based systems are not supported**: the official sing-box
  builds need glibc.
- An HMA license (activation) key, or a NordVPN subscription.
- Go 1.27 or later, to build it.
- Access to GitHub on the first start, to download sing-box (or see `--sing-box` below).

## Install from source

```bash
git clone https://github.com/lang315/proxy-farm
cd proxy-farm/cli
go build -o pfarm ./cmd/pfarm
sudo install pfarm /usr/local/bin/
```

To build on your own computer for a server:
`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o pfarm ./cmd/pfarm`.

## Start and sign in

`pfarm serve` is the process that holds the Ports. It runs in the foreground and logs
to standard error. Every other command talks to it, so run them in a second shell, as
the same user.

```bash
pfarm serve
```

The first start downloads sing-box 1.14.2 from its official GitHub release, checks it
against a checksum built into `pfarm`, and keeps it in the state directory. Without
access to GitHub, use a copy you already have (1.14.2, with gVisor, WireGuard and
OpenVPN): `pfarm serve --sing-box /path/to/sing-box`.

```bash
pfarm login                       # asks for the license key without showing it
pfarm login < /path/to/key-file   # or reads it from standard input
```

The key is never a command argument, so it stays out of your shell history and the
process list.

**Each installation uses one Device slot of your HMA license.** An installation is a
state directory: signing in again with the same one reuses its Device, but **if you
delete the state directory, the next sign-in uses another slot**. `pfarm` cannot
release a slot.

You sign in once. `pfarm serve` then renews the sign-in by itself, also after a restart:
the token about twice a day, and the Device password when it is 7 days old and every Port
is off, or when Servers refuse it. If you remove the Device from your HMA license, `pfarm`
registers again and its Ports reconnect.

### NordVPN

You can also sign in to NordVPN, beside HMA or on its own. Its Ports then run beside HMA's
in the same `pfarm serve`.

```bash
pfarm login nordvpn                        # asks without showing it
pfarm login nordvpn < /path/to/token-file  # or reads it from standard input
```

It takes an access token of your Nord Account (NordVPN, Advanced settings, Get access
token), which is 64 hex digits, or your NordLynx private key, 44 characters of base64.
A token is used once, to ask NordVPN for the key and whether the subscription is still
running, and is not stored. Only the key is, and it does not expire, so there is nothing
to renew. A key is stored as it is, without any call to NordVPN. A sign-in that fails
leaves the one before it in place. Plain `pfarm login`, which is for HMA, refuses both the
token and the key and sends them nowhere.

```bash
pfarm logout nordvpn   # or: pfarm logout hma
```

This stops the Ports of that one and deletes its sign-in; the other goes on as before,
with the same proxy password. Without a name, `pfarm logout` signs out of the only one you
are signed in to, and with two it asks you to name one. `pfarm login` without a name is
HMA.

### If the NordLynx key does not work

NordVPN's Servers do not answer a key that they do not accept, so a wrong key looks just like
a network problem. Knocking on and on without an answer can get an account suspended.
**So a key that has never worked is stopped after 3 attempts without a tunnel**, counted over
all NordVPN Ports together. Until then at most 3 attempts are under way at a time; the other
Ports wait as `queued`, and go on by themselves once the first tunnel works.

`pfarm ls` then shows every NordVPN Port as `failed`, and nothing is tried again by itself,
not after a restart either. Check that

- the key or token was the right one and has not been revoked in your Nord Account,
- the subscription is still running,
- your network lets WireGuard through (UDP port 51820).

Then allow **one** more attempt with `pfarm start <port number>` (with `all` it is one too),
`pfarm rotate <port number>` or `pfarm login nordvpn`. If it works, the other Ports follow
by themselves. `pfarm add` does not allow one, nor does a command that starts no Port, for
example because no Server is free. While the last allowed attempt is under way, `rotate`
refuses to move a NordVPN Port, because that could end the attempt. Another key starts with
3 attempts of its own, and each key keeps its count when you change between them.

Every attempt counts for which sing-box was started: also one that you stop, one that
`pfarm serve` ends in the middle of, and one during a network outage, because `pfarm` cannot
tell that from a bad key. **A key that has worked once is never stopped**; its Ports retry like
HMA's.

### Renewal

If HMA refuses to renew the sign-in, for example because the subscription has ended,
`pfarm ls` says so. Ports that are online stay online as long as HMA lets them. `pfarm`
itself asks again only every 6 hours; `pfarm start all` tries at once, and so does
`pfarm login` once you have a valid license.

## Locations

`pfarm locations` lists the Locations of every Provider you are signed in to, by country and
city, so that what both sell in a country stands together. Those of NordVPN are named
`nordvpn:`, then the country code and the city without accents, such as
`nordvpn:vn-ho-chi-minh-city`; the others are HMA's. A filter works on both.

```bash
pfarm locations vn   # by country code, or the start of a country or city name
```

`(virtual)` behind a city means that its Servers stand in another country and only appear to
be there (`"virtual": true` with `--json`). For NordVPN, `SERVERS` is the number of its
Servers that take connections; for HMA see below. Each list is kept for 12 hours. While a
Provider does not answer, its old list is shown with a warning, for NordVPN for an hour
before it is asked again. If there is no old list, you
get a warning and the other Provider's Locations only.

## Add Ports

```bash
pfarm locations us             # by country code, or the start of a country or city name
pfarm add us-ny-new-york       # one Port
pfarm add us-ny-new-york -n 3  # three more, each on its own Server
pfarm ls                       # state, Location, exit IP, next attempt, last error
pfarm export                   # socks5://pfarm:PASSWORD@127.0.0.1:31001
```

Port numbers start at 31001, skip numbers that are in use, and stay with their Port.
At most 12 Ports can be switched on; change that with `pfarm serve --max-ports <n>`. **Of
NordVPN at most 6**, whatever `--max-ports` says: more are not known to be safe with one key.
`add` waits until each Port is online or has failed once, and exits with code 1 if fewer
are online than you asked for.

**HMA names only a few Servers of a Location at a time**, often two, and sometimes others
when it is asked again. Two Ports never share a Server, so if `add` finds no free one, use
another Location or try again later. The `SERVERS` column of `pfarm locations` shows how many
`pfarm` knows, and `?` where it has not asked HMA yet, which it does when you add a Port
there. While a Port is on, it asks again every 10 minutes, so the number can grow. For
NordVPN, `pfarm` uses the 100 least loaded Servers of a Location, from the list it fetches
every 12 hours at most.

Use a Port as SOCKS5 or HTTP. With curl, write `socks5h://`, so that host names are
looked up through the tunnel and not on your own network:

```bash
curl -x socks5h://pfarm:PASSWORD@127.0.0.1:31001 https://api.ipify.org
curl -x http://pfarm:PASSWORD@127.0.0.1:31001 https://api.ipify.org
```

A Port that fails or loses its connection lets no traffic through and reconnects by
itself: after about 30 seconds, then 1, 2, 4 minutes and so on, up to 30 minutes.
`pfarm ls` shows it as `retrying`, with the reason and the next attempt. To try at once,
run `pfarm start <port number>`. `rate-limited` means that the Port waits because too many
connection attempts in a short time could get your account suspended: after a quiet
minute 6 attempts are free, and one more every 10 seconds, so up to 11 in the first minute
and 6 a minute after that, for all Ports of both Providers together. An attempt ends after 90
seconds without a connection, with NordVPN after 30.

It first tries the same Server, so that the exit IP stays the same (NordVPN may give
another one for each connection, which is normal). It moves to another
Server of the same Location, never to another Location, when its own

- does not answer: two attempts in a row, or one if the Port was never online on it. That
  Server is left out for 2 hours. This counts only while another Port of the same Provider
  is online, which shows that your network and the Provider work, or if no other Port of
  that Provider is trying to connect.
- refuses the credentials (HMA only; NordVPN's do not answer then). That Server is left out
  for 7 days, or until `pfarm` gets new credentials. If the Device password may be the
  reason, `pfarm` gets a new one first, at most every 6 hours, and does not hold it against
  the Server.
- gives it the exit IP that another Port already has.

When several Ports of one Provider lose their connection within 15 seconds, the network or
the Provider is the likely cause, so all Ports of that Provider stay where they are until 2
minutes have passed without another failure. While none of them is online they also stay,
however long the outage lasts, and come back on the same Servers. The price: if all Ports of
a Provider are down because their Servers really are dead, each keeps trying its own Server
until one of them is online or you run `pfarm rotate <port number>`. A Provider's only Port
has nothing to compare with, so a long network outage can move it.

An outage of one Provider moves no Port of the other. They do share the limit on
connection attempts, and at most 3 Ports connect at a time, so a Port may wait up to a few
minutes for its turn while many Ports of the other Provider get no answer, above all right
after `pfarm serve` starts.

If no other Server is free, a Port whose Server does not answer keeps trying it. If every
free Server refuses the credentials, `ls` shows the Port as `failed`: it makes no attempts,
but looks for a usable Server at least every 30 minutes. While a Port of HMA is on, `pfarm`
asks HMA every 10 minutes for new Servers in its Location.

```bash
pfarm stop 31001    # switch off; the Port keeps its number
pfarm start 31001   # switch on again
pfarm rm 31001      # remove
pfarm stop all      # start, stop and rm accept "all"
```

`ls`, `locations`, `add`, `start`, `export` and `rotate` take `--json`. `start --json`
prints a list of Ports and `add --json` prints `{"ports": [...]}`. A Port that is not
online has a `problem`, and `short` says why `add` added fewer than you asked for. The exit
code and the messages on standard error stay the same.

## Restarts

Stopping `pfarm serve` stops every Port but switches none off. The next `serve`, also
after a reboot or a crash, starts the Ports that were on again, with the same Port
number and, unless a Port has to move, the same Server, and leaves the others stopped.
They start a few seconds apart and count against the same limit on connection attempts as
before the restart, so with many Ports, or after many restarts, some stay `queued` or
`rate-limited` for a while.

A Port that cannot start says why in `pfarm ls`. If another program has its number, it
keeps retrying and comes back once the number is free. It is `failed` and waits for
`pfarm start` if you are signed out or if `--max-ports` is now lower than the number of
Ports that are on (the lowest numbers start), or if the NordLynx key was
[stopped](#if-the-nordlynx-key-does-not-work).

If `serve` was killed, its sing-box processes may still run; the next `serve` stops
them. It only ever stops a process that it has on record with the same process id,
executable and start time. A second Ctrl-C (or SIGTERM) while `serve` is stopping kills
sing-box at once. Closing the terminal stops `serve` too, unless you started it with `nohup`.

## Change IP, also from cron

```bash
pfarm rotate 31001
```

`rotate` moves a Port to another Server of the same Location, going round all of them in
turn. It returns once the new exit IP is confirmed and prints the old and the new one;
`--json` prints them as `oldExitIp` and `exitIp`. The Port keeps its number. It takes one
Port at a time, not `all`, and the Port must be switched on.

If there is no other free Server, `pfarm` looks for new ones once. If there is still
none, or if HMA has refused to renew the sign-in and still does, the Port keeps its
connection and the command fails. The command also exits with
code 1, saying why, if the Port does not come up on its new Server (it then keeps
retrying by itself and may move on; see `pfarm ls`), or if the new exit IP is the old one
or either of them could not be looked up. A rotation counts against the same limit on
connection attempts as everything else; while it waits for that, it says so. The old
connection is dropped before that wait, so if you rotate several Ports from cron, spread
their times over different minutes.

While `pfarm` knows two Servers of a Location, a single Port goes back and forth between two
exit IPs. To go on elsewhere when no other Server is free:

```bash
pfarm rotate 31001 --same-country
```

The Port then moves to the next Location of the same country that has a free Server, and
stays there; `ls` shows where it is. It never leaves the country or its Provider. `pfarm`
tries at most 3 other Locations each time, and if none has a free Server, the Port keeps its
connection and the command fails.

To change the IP every 30 minutes, add this with `crontab -e`, as the user that runs
`pfarm serve`:

```cron
*/30 * * * * /usr/local/bin/pfarm rotate 31001 >> "$HOME/pfarm-rotate.log" 2>&1
```

Cron has almost no environment: if you set `PFARM_STATE_DIR` or `XDG_STATE_HOME` for
`serve`, set it in the crontab too.

## What differs between HMA and NordVPN

Every command works the same on the Ports of both, and a Port never changes its Provider.

| | HMA | NordVPN |
|---|---|---|
| Location names | `us-ny-new-york` | `nordvpn:us-new-york` |
| Ports switched on | up to `--max-ports` | the same, but never more than 6 |
| Servers of a Location | the few that HMA names, asked again every 10 minutes | the 100 least loaded ones, from a list that is fetched every 12 hours at most |
| Exit IP | belongs to the Server: the same after a reconnect | belongs to the connection: another one after a reconnect is normal, and two Servers may give the same one |
| An attempt ends without a connection after | 90 seconds | 30 seconds |
| Wrong credentials | the Server refuses them, `pfarm` gets new ones by itself | the Server is silent; a key that has never worked is [stopped after 3 attempts](#if-the-nordlynx-key-does-not-work) |
| Sign-in | renewed by `pfarm serve` | does not expire |

So `pfarm rotate` on a NordVPN Port always moves it to another Server, but can still fail
with `its Exit IP is still ...`. It does not try a second time by itself, so run it again.
After a stopped key it allows one attempt, as `pfarm start` does. If two Ports get the same
exit IP, the later one moves on.

If a Server disappears from NordVPN's list, the Port that has it goes on using it, and also
reconnects to it after a restart.

## Use the proxies from other machines

By default the Ports listen on `127.0.0.1`: only this machine can use them.

**SOCKS5 and HTTP proxies send the proxy password in clear text.** Anyone on the path
can read it. The safest way to use a remote server is an SSH tunnel, which needs no
change to `pfarm`. On your own computer:

```bash
ssh -N -L 31001:127.0.0.1:31001 user@your-server
```

Then use `127.0.0.1:31001` there.

To open the Ports to other machines instead:

```bash
pfarm serve --listen 0.0.0.0
```

Only `127.0.0.1` and `0.0.0.0` (every IPv4 address of the machine) are accepted. The
proxy password is always required and cannot be turned off. **Limit who can reach the
Ports with a firewall rule**, for example with ufw, if it is on and denies incoming
connections by default:

```bash
sudo ufw allow from 203.0.113.10 to any port 31001:31012 proto tcp
```

On macOS, the firewall may block incoming connections until you allow sing-box.

With `--listen 0.0.0.0`, `pfarm export` prints the first address of a network
interface. Behind NAT, or with several networks, that may not be the one your other
machines use; name it yourself:

```bash
pfarm export --host proxy.example.com
```

The commands themselves (a Unix socket in the state directory) and sing-box's control
API stay local whatever you choose.

## Where your data is

| System | State directory |
|---|---|
| Linux | `~/.local/state/pfarm/`, or `$XDG_STATE_HOME/pfarm/` |
| macOS | `~/Library/Application Support/pfarm/` |

`PFARM_STATE_DIR` chooses another one. It holds your Ports, the Servers they can use, your Device
and whether your NordLynx key has worked (`state.json`), your secrets (`secrets.json`), the sing-box processes that are running
(`processes.json`), the Location lists (`locations.json` of HMA, `nordvpn-servers.json` of
NordVPN; both public and safe to delete) and sing-box.

**The secrets are not encrypted.** `secrets.json` holds your license key, the Device
password, a sign-in token, your NordLynx private key and the proxy password, protected only by file permissions
(`0600`). Root, anyone who can act as your user, and anyone with a backup or disk image
that includes it can read them.

`pfarm logout` stops the Ports of the Provider you sign out of and deletes its secrets.
It keeps the list of Ports and, for HMA, the Device identity, so that the next `login`
reuses the same slot. The last sign-out deletes `secrets.json`; the proxy password is new
after that.

A newer `pfarm` brings `state.json` up to date when `serve` starts. An older one then
refuses the file and leaves it as it is.

[PRIVACY.md](../PRIVACY.md#pfarm-command-line) lists every service `pfarm` contacts.

## Run it as a service

These are examples to adapt.

**Linux (systemd)**, in `~/.config/systemd/user/pfarm.service`:

```ini
[Service]
ExecStart=/usr/local/bin/pfarm serve
# The Ports come back after each restart; systemctl stop still stops it.
Restart=always

[Install]
WantedBy=default.target
```

```bash
systemctl --user enable --now pfarm
sudo loginctl enable-linger "$USER"   # keep it running after you log out
journalctl --user -u pfarm            # its log
```

**macOS (launchd)**, in `~/Library/LaunchAgents/pfarm.plist`, with your own user name
in the path:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>pfarm</string>
  <key>ProgramArguments</key>
  <array><string>/usr/local/bin/pfarm</string><string>serve</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/Users/YOU/Library/Logs/pfarm.log</string>
</dict>
</plist>
```

```bash
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/pfarm.plist
```

`KeepAlive` starts `serve` again whenever it ends; to stop it, use
`launchctl bootout gui/$(id -u)/pfarm`.

`pfarm help` lists every command and option.
