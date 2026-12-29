# Proxy Farm

Proxy Farm turns one VPN subscription into many local proxies, each with its own exit IP. The desktop app and the `pfarm` CLI share this language.

## Language

### Proxies

**Port**:
One local SOCKS5/HTTP proxy together with the VPN tunnel behind it, pinned to one **Server**. It is the thing a user adds, starts, stops and removes.
_Avoid_: Proxy, tunnel, slot, instance

**Port number**:
The TCP number a **Port** listens on, such as 31001. In the CLI it is also how a user names the **Port**.
_Avoid_: Port (when only the number is meant)

**Exit IP**:
The public address that websites see for traffic sent through a **Port**. With HMA it belongs to the **Server**; NordVPN gives one to each connection, so it may change when a **Port** reconnects.
_Avoid_: Proxy IP, public IP

**Change IP**:
Moving a **Port** to another **Server** of the same **Location** so that it gets a new **Exit IP**. The CLI command is `rotate`; only when the user asks for it may the **Port** go to another **Location** of the same country. It never goes to another **Provider**.
_Avoid_: Reconnect, refresh

### VPN side

**Provider**:
A VPN service whose subscription Proxy Farm can use, such as HMA or NordVPN.
_Avoid_: Vendor, VPN

**License**:
The HMA subscription, identified by its license key, which allows a limited number of **Devices**.
_Avoid_: Wallet key, activation code, subscription

**Device**:
One registration under a **License**, with its own tunnel credentials. The desktop app, the CLI and the HMA app are each a separate **Device**.
_Avoid_: Machine, client

**NordLynx key**:
The private key with which a NordVPN subscription builds its tunnels, the same for all its **Ports**. It is **proven** once a tunnel with it has worked.
_Avoid_: Token, WireGuard key (that is also what each **Server** has)

**Location**:
A place a **Provider** sells, usually a city, served by a **Server pool**.
_Avoid_: Target, region, country

**Virtual location**:
A **Location** whose **Servers** stand in another country than the one it is sold as.
_Avoid_: Fake location

**Server**:
One VPN endpoint of a **Location** that a **Port** connects to. Two **Ports** never share a **Server**.
_Avoid_: Gateway, node, host

**Server pool**:
All the **Servers** currently known for one **Location**.
_Avoid_: Server list, catalog

### Server health

**Refused server**:
A **Server** that rejected this **Device**'s credentials, although other **Servers** may accept them.
_Avoid_: Banned, blocked

**Dead server**:
A **Server** that does not answer, set aside for a while before it is tried again.
_Avoid_: Offline, down

**Key lockout**:
The stop of every **Port** that uses a WireGuard key which was never proven, after 3 attempts without a tunnel, counted over those **Ports** together. Only the user can allow another attempt. In `pfarm` that key is always a **NordLynx key**; in the desktop app it can also be that of a Surfshark account or an imported WireGuard file.
_Avoid_: Ban, suspension (what it prevents)

**Failover**:
Moving a **Port** to another **Server** of the same **Location** because its own is dead or refused. Unlike **Change IP**, no user asked for it.
_Avoid_: Rotation, switch

**Incident**:
Several **Ports** of one **Provider** dropping at almost the same time, which points at the network or the **Provider** and so marks none of its **Servers** as dead. In `pfarm` the **Ports** of another **Provider** are never concerned; in the desktop app, **Ports** of two **Providers** dropping together are one **Incident** of the whole computer.
_Avoid_: Outage, mass failure
