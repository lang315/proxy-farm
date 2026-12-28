# The Go CLI runs sing-box as a subprocess

The `pfarm` CLI runs one unmodified sing-box process per port, as the desktop app does, even though sing-box is also written in Go and could be imported as a library. sing-box is GPL-3.0-or-later and this repo is MIT: linking it in would put the distributed CLI binary under GPL terms. Separate processes also keep one port's crash from taking down the others.

## Considered Options

- **Embed sing-box as a Go library**: a single binary and less memory with many ports, rejected for the license and for the loss of isolation.

## Consequences

- The CLI has to obtain a pinned, checksum-verified sing-box binary and clean up processes left behind by a crash.
- Memory grows with every port. The design spec measured about 15 MB per HMA port.
