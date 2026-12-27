# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Proxy Farm is an Electron desktop app (macOS, Windows) that turns one VPN subscription into many local SOCKS5/HTTP proxy ports. Each port is its own unmodified sing-box 1.14.2 child process pinned to one VPN server.

## Repo map

- `app/` is the product. Almost all work happens here.
- `cli/` is `pfarm`, the headless CLI for Linux and macOS, a separate Go module that shares no code or data with `app/`.
- `site/` is the Astro marketing site, deployed to Cloudflare Workers. See `site/README.md`.
- `manager/`, `node/`, `tools/`, `run.sh`, `docker-compose.yml` are the v1 Docker edition. It is no longer developed; do not change it unless asked.
- `docs/superpowers/specs/2026-10-07-desktop-app-design.md` is the design spec. Code comments cite it as `spec §N`; read the cited section before changing that code.
- `DESIGN.md` and `PRODUCT.md` hold the UI design system and product positioning. Read them before UI work.

This repo (`origin`, `lang315/proxy-farm`) is a fork developed independently of `upstream` (`huuhoa143/proxy-farm`).

- **Never open a pull request against, or push to, `upstream`.** Pull requests go to `main` on the fork.
- In a fresh clone `gh` can default to upstream, so always name the fork: `gh pr create -R lang315/proxy-farm --base main`.
- The update feed, in-app links and release scripts point at the fork. Two things still belong to upstream's owner: `SIGN_IDENTITY` in the macOS release scripts (their Apple certificate), and the domain, demo video and LingoReup branding in `site/`. Do not release for macOS or deploy the site until the user supplies their own.

## Commands

Run everything from `app/`. Requires pnpm and Node 22 (≥ 22.22.2) or 24 (≥ 24.15.0). On Node 26 the renderer tests fail with `Cannot read properties of undefined (reading 'setItem')`: switch Node (`nvm use 24`), do not fix the tests.

`singbox-path.test.ts` needs the real binary: in a fresh clone run `node scripts/prebuild-singbox.mjs` once before `pnpm test`.

```bash
pnpm install
pnpm start                 # download the pinned sing-box (sha256-checked), then run the app
pnpm dev                   # run the app without the download step
pnpm test                  # vitest unit tests: hermetic, no network
pnpm exec vitest run src/main/health/backoff.test.ts   # one file
pnpm exec vitest run -t "name of the test"             # one test by name
pnpm exec tsc --noEmit     # type check; there is no separate lint step
pnpm package && pnpm test:e2e   # Playwright against the packaged app, local WireGuard peers
pnpm make                  # installers for the current platform
```

- Set `PROXYFARM_USER_DATA_DIR=/some/empty/dir` to run with a throwaway data folder instead of the real one.
- `pnpm e2e:hma` and `pnpm scan:zoog-servers` hit live provider servers. They are maintainer jobs: never run them unless the user asks.
- There is no CI. Releases are built on the maintainer's machine with `app/scripts/local-release.sh` (macOS) and `local-release.ps1` (Windows). Do not run them unless asked.
- Vitest runs `src/renderer/**` tests in jsdom and everything else in node (`app/vitest.config.ts`).

### pfarm (`cli/`)

Run from `cli/`. Requires Go 1.27.

```bash
go build ./cmd/pfarm       # build the binary
go test -race ./...        # unit and end-to-end tests: hermetic, no network
go vet ./... && gofmt -l . # gofmt must print nothing
```

## Architecture

```
renderer (React) ── contextBridge IPC only ──► main process ── spawn, config on stdin ──► one sing-box per port
```

- **`src/shared/contracts.ts` is the hub.** It holds every type shared by main, preload and renderer: `Provider`, `Target`, `EndpointSpec`, `PortState`, `Settings`, `ProxyFarmApi`, and the `IPC` channel list.
- **`src/main/index.ts` only calls `runApp()`.** All wiring is in the composition root `src/main/bootstrap/main-app.ts`; its header comment gives the required start-up order. Modules take their dependencies as arguments, so tests inject fakes.
- **IPC surface.** To add a method the UI can call, edit four files: `contracts.ts` (`ProxyFarmApi` and `IPC.invoke`), `preload/api.ts`, `main/bootstrap/facade.ts`, and the in-memory fake in `renderer/api.ts`. `main/ipc/index.ts` registers every `IPC.invoke` name by itself. The renderer reaches main only through `getProxyFarmApi()`; with no `window.proxyFarm` (jsdom, dev server) it gets the fake. There is no local HTTP API for the UI.
- **Providers** (`src/main/providers/<id>/`) implement `Provider`: `check` validates input with no network, `targets` lists locations and their server pools, `bind` is pure and returns the sing-box endpoint for one server. `ENABLED_PROVIDERS` in `contracts.ts` gates which providers the UI shows (currently `hma`, `surfshark`, `nordvpn`); the backend still knows all six. CONTRIBUTING.md has the full "Adding a provider" checklist.
- **Engine** (`src/main/engine/`): `render-config.ts` turns an endpoint into sing-box JSON, and `invariants.ts` (`assertConfigInvariants`) rejects any config that breaks spec §6.1. `supervisor.ts` owns the child processes; `pid-registry.ts` lets start-up kill orphans left by a crash.
- **Controller** (`src/main/controller/`): `port-manager.ts` drives add, start, stop and Change IP; `start-queue.ts` staggers starts; `server-health.ts` tracks which servers are ok, refused or dead.
- **Health** (`src/main/health/`): sing-box never exits on auth failure or a dead server, so the port state machine decides from log signals, the `/delay` probe and the exit-IP probe, with back-off from 30 s to 30 min.
- **Store** (`src/main/store/`): `state.json` is schema-versioned and written atomically; secrets live separately, encrypted with Electron `safeStorage`.

## Rules that are easy to break

- **Never write a rendered sing-box config, credential, key or CA to disk.** They go to sing-box on stdin and are inlined in the config (no `*_path` keys).
- **The only route out of a port is its tunnel**: `route.final = "block"`, DNS over DoH through the endpoint, no TUN. Do not loosen `invariants.ts` to make a config pass.
- **Unit tests must not touch the network or real provider servers.** Inject network access (see `PoolNet` in `providers/surfshark/pool.ts`, or the probe functions in `controller/engine-adapter.ts`) and use recorded fixtures.
- **Never write code or tests that hammer provider servers**: no tight retry loops, no mass parallel connects, no repeated logins, and do not bypass the back-off or the start queue. Mass failed WireGuard handshakes got a Surfshark account suspended.
- **Every UI string goes in both `src/renderer/i18n/en.json` and `vi.json`.** A unit test checks key parity.
- **Only URLs listed in `src/shared/links.ts` open in the browser.** Add new external links there.
- **Document every new network endpoint in `PRIVACY.md`.**
- **Changing the shape of `state.json` needs a `SCHEMA_VERSION` bump and a migration** in `src/main/store/state.ts`. A file with an unknown version is backed up and replaced with defaults, so the user loses their accounts and ports from the app.
- Exit-IP behavior differs by provider (`EXIT_IP_MODELS` in `contracts.ts`). For `session` providers (NordVPN, config file) a new exit IP after a reconnect is normal, never an error.

## Commits and pull requests

- Recent history uses conventional commits with a scope: `feat(nordvpn): …`, `fix(ports): …`, `docs(changelog): …`. Subject is imperative, at most 72 characters; the body explains why.
- Before a PR, run `pnpm test` and `pnpm exec tsc --noEmit` and fill in `.github/PULL_REQUEST_TEMPLATE.md`. UI changes need a screenshot.

## Agent skills

### Issue tracker

Issues live in GitHub Issues on the fork `lang315/proxy-farm`, never upstream; always pass `-R lang315/proxy-farm`. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
