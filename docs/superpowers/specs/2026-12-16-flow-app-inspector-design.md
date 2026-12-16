# Flow and app inspector

Date: 2026-12-16 · Status: approved

## Intent

Clicking a row in Live Flows or Apps shows everything netsec knows about that
process and the remote host, so a strange-looking row (an "Unknown" process,
an odd port, an unexpected host) can be judged at a glance.

## Goals

- Right-side inspector in Live Flows and Apps, toggled from the toolbar, same
  pattern as Alerts.
- **Flow selected:** Process (name, PID, path, bundle, signature details,
  parent process, user, start time, command line; or a plain explanation when
  the process is Unknown), Connection (protocol, direction, local and remote
  endpoints, interface, first/last seen, duration, bytes and packets each way,
  state), Remote host (name and how it was learned, address kind, usual
  service for the port, reverse DNS, other flows to this host), TLS (SNI,
  version, ALPN, JA4), alerts tied to the flow, and the existing actions
  (copy, show in Finder, block, alert rule) as buttons.
- **App selected:** identity and signature, process details, totals, a
  throughput chart for this app only, hosts it is talking to now (grouped
  by host, with bytes; clicking one opens that flow in Live Flows), and its alerts.
- The daemon (root, sees all processes) adds parent PID and name, user,
  start time and command line to the process data as optional fields, so
  older apps and daemons keep working.

## Non-goals

- No online lookups (owner, ASN, country). Nothing about the user's traffic
  leaves the Mac without the user asking: the only query that can leave is
  the reverse DNS lookup of a public address, and only after the user presses
  "Look Up". Online lookups can be added later as an explicit button.
- No DNS history per host (the DNS view is a later phase).

## Constraints

- Protocol stays v1: new fields are optional (`skip_serializing_if`), schema
  and fixtures regenerated with `make schema`.
- Process info is cached per PID in the daemon, so the extra fields cost one
  read per new process, not per flow.

## Approaches

1. **Daemon adds process fields; app adds the rest locally (chosen).**
   Command line and parent are only readable as root for system processes,
   so they come from the daemon; address kind, port service and reverse DNS
   are computed in the app.
2. App reads everything itself: no protocol change, but no command line or
   parent for root and system processes, which are often the interesting ones.
3. New on-demand `get_process` request: smaller flow messages, but a new
   request/reply pair and a lookup that fails once the process has exited.

## Calls left to the builder (stated as my calls)

- The command line is capped at 1 KiB. Common secret shapes are hidden
  with `•••` in the daemon before it reaches the socket: the value after an
  option whose name contains token, password, passwd, secret, key or auth,
  `name=value` and `name: value` arguments with such a name (for example
  `API_TOKEN=…` or `Authorization: Bearer …`), and the password in URL
  userinfo (`https://user:•••@host`). Other secret shapes may still show.
- Reverse DNS runs in the app through the system resolver, only for the
  selected flow, and is cached for the session. It runs automatically only
  for private, link-local, CGNAT and default-gateway addresses. For a public
  address the row shows a "Look Up" button (help: "Asks your DNS server for
  this address's name. The query leaves this Mac."), and the lookup runs only
  when it is pressed. Loopback, multicast, broadcast, unspecified and
  unreadable addresses get no reverse DNS row.
- Address kinds: loopback, private (RFC 1918 / ULA), link-local, multicast,
  broadcast, CGNAT, the default gateway when it matches, unspecified
  (0.0.0.0/8 and ::), public.
