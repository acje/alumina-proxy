# Alumina Proxy - Domain-level filtering for HTTPS egress

Specification target: v0.2.0 (unreleased).

## Overview

Alumina is a non-terminating forward proxy for HTTPS over TCP, admitting connections to a configured FQDN allowlist. Its priorities are integrity, bounded resources, low latency, least privilege, and a minimal feature set. It supports a single golden-path profile: a simple, known-good, cloud-platform-agnostic configuration, rather than general compatibility or automatic negotiation between proxy operating modes. Environments whose complexity or technical debt prevents adopting this profile should use a more capable alternative, such as GCP Secure Web Proxy. Application-protocol verification is not a goal.

The typical use case is a cloud-hosted server whose outbound integrations call a small set of approved third-party HTTPS services. Alumina is a niche alternative to a managed secure web proxy for this profile, not a feature-equivalent replacement. Clients explicitly use Alumina; deployment-enforced network isolation blocks alternate HTTPS egress even when clients ignore proxy settings. Together, these controls are analogous to positive locking: default-deny egress with explicit destination authorization, enforced independently of application cooperation. The analogy describes confinement, not a guarantee against misuse of approved endpoints. This pattern is independent of cloud provider or compute platform.

## Design philosophy — the exit gate

Alumina is deliberately narrow: it is the castle's **exit gate**, nothing more.
It does not guard the interior, wall off attackers, or police ingress — it
guards the single exit through which the workload reaches the outside world,
and it guards that exit with a fixed, opinionated design rather than a surface
of configuration choices. This narrowness is a permanent commitment, not
current state: scope never grows to ingress control, payload inspection, or
adjacent capabilities.

The trust model is not distrust of the system. The application and the operator
are trusted at rest; the operator holds full privilege over both application
and proxy configuration. Alumina exists because compromise is inevitable: when
an application is compromised, the proxy's task is to **identify** the
compromise and **protect against further exploitation** purely through egress —
the limit of its visibility and responsibility.

From that task follows the core promise: **no silent acceptance of adversarial
behavior**. In the idiomatic deployment the only client is the trusted-at-rest
application on a fixed golden path, so a correctly-configured, healthy workload
produces zero deviations. A tripwire firing is therefore a **high-value
signal**: it is highly unexpected and almost certainly caused by either
operator misconfiguration or adversarial activity. Every observable deviation
is handled according to its rule. A mandatory denial remains a denial
regardless of the configured action. The operator chooses `notify` or `block`
and, for the three [all-scope gates](#all-scope-gates), the threshold and window.
At the default threshold of one, the first eligible `block`/`all` decision
arms the all-scope latch until restart. A higher threshold delays that latch;
it does not suppress detection or relax mandatory denial. `tarpit` is reserved
and rejected at startup.

The fixed profile makes the proxy's invariants provable: a single boot owner
and a single serving owner, bounded buffers, no runtime-surface expansion, and
no post-boot first-party heap allocation or deallocation outside the
[authorized DoT seam](#zero-allocation-invariant-scope).

## Threat model

Alumina must resist attempts by a compromised application in the same VPC to alter its integrity, control, or destination enforcement. It restricts the egress it provides to reduce opportunities for data exfiltration and command and control (C2), not to provide comprehensive prevention.

DoS resistance is a design goal, but availability cannot be guaranteed within fixed resource limits. In the idiomatic deployment, the assumed availability blast radius is the HTTPS egress path of the VPC containing the compromised application. In typical deployments the unavailability of egress from a compromised VPC will not be the critical issue.

**Accepted limitation:** Alumina restricts CONNECT hostnames and DNS-derived network destinations, and requires matching SNI. It does not authenticate the upstream server or enforce the origin named inside encrypted application requests. An approved endpoint may expose attacker-controlled resources or permit access to other origins through domain fronting or connection coalescing. A compromised application may abuse these capabilities for data exfiltration or command and control, including by supplying its own credentials. These activities are outside Alumina's enforcement scope. Allowlisting a domain therefore accepts the risk of capabilities reachable through its admitted endpoints, not merely the application's intended use of that domain.

## Protocol contract

Alumina supports HTTPS over TCP to limit its protocol surface, not to verify that admitted tunnels carry HTTPS. Clients use explicit proxy configuration and plaintext HTTP/1.1 CONNECT with a configured `<fqdn>:<port>` target — an allowlisted FQDN and its allowed TCP port, 1 through 65535, e.g. `api.github.com:443` — followed by a TLS 1.3-only ClientHello with SNI. TLS 1.2 and earlier profiles, plain HTTP forwarding, HTTP/1.0 CONNECT, HTTP/2 CONNECT to the proxy, UDP/QUIC, and transparent interception are unsupported. HTTP versions inside the encrypted tunnel are opaque to Alumina.

Fail-closed behavior applies to unsupported or invalid input observable in CONNECT and ClientHello, and to internal failures. Once admitted, tunnel contents are relayed without application-protocol verification; Alumina cannot detect unsupported behavior hidden inside the encrypted stream.

```text
Read CONNECT -> Authorize hostname
-> Connect upstream, reading the current cache before each attempt
-> Send 200 -> Read and validate ClientHello
-> Forward buffered bytes -> Relay -> Drain/close
```

The [security invariants](#i-security--authorization-invariants) govern upstream connection establishment and release of buffered tunnel bytes. Before a successful CONNECT response begins, failures may receive an HTTP error response; once it begins, failures close the connection without injecting another HTTP response or a TLS alert. Only completion of a successful response permits ClientHello inspection; buffered tunnel bytes remain gated by authorization.

Open the upstream-to-client forwarding gate in the worker transition that accounts for successful local socket writes of all original wire bytes through the end of the validated ClientHello, before any subsequent upstream read. Write completion does not confirm remote receipt ([send(2)](https://man7.org/linux/man-pages/man2/send.2.html)). Do not infer arrival ordering for activity first observed after the gate opens.

CONNECT headers and ClientHello are parsed incrementally with separate byte limits and an absolute setup deadline. ClientHello may span TCP reads and TLS records; inspection preserves the original bytes for forwarding. Reject malformed framing and duplicate or ambiguous SNI.

### CONNECT request

Alumina's own configuration is strict; client input is accepted where variants have a single meaning and rejected where interpretation could differ.

- **Accept:** ASCII hostname case variants and one optional trailing dot on the
  CONNECT authority host. Compare that host after ASCII lowercasing and removal
  of at most one trailing dot; the result must still be a valid FQDN. Accept
  `Content-Length: 0`. Ignore all other headers, including `Host` and
  `Proxy-Authorization`.
- **Reject:** a destination port of `0`, a leading-zero or non-numeric port, a port above `65535`, or a `<fqdn>:<port>` pair whose hostname or port does not exactly match one allowlisted entry; nonzero `Content-Length`, any `Transfer-Encoding`, any line ending other than CRLF (including bare CR and bare LF), and obs-fold.
- **Head bound and canonical `Content-Length`:** A head may contain at most 16 header fields within the existing 8 KiB bound. If `Content-Length` is present, only the canonical value `0` is accepted; `00` is malformed.
- **Parse discriminants:** A request line that is not exactly three whitespace-separated tokens is `MalformedRequestLine`; a method other than `CONNECT` is `MethodNotConnect`; an HTTP version other than `HTTP/1.1` is `UnsupportedVersion`; a target that is not authority-form `host:port` — starting with `/`, `*`, or a `scheme://` prefix, or lacking a colon — is `TargetNotAuthorityForm`; and a head exceeding 16 header fields is `TooManyHeaderLines`.
- **One request per connection:** close after any error response.
- **Errors:** Policy violations, which indicate misconfiguration or compromise, receive an empty body: `400` malformed request, `403` hostname not allowlisted. Runtime conditions receive a fixed plain-text body stating the reason: `502` no resolved addresses or upstream connection failed, `503` no capacity, `504` setup deadline expired. Client input is never echoed. The response corpus exposes allowlist and operational state: `400` distinguishes malformed syntax from the `403` authorization denial, and `502`/`503`/`504` distinguish DNS/upstream failure, capacity exhaustion, and setup expiration. An unavailable cached binding can therefore be observed for an allowlisted target; `502` does not distinguish it from an upstream dial failure.

### TLS ClientHello profile

- **Version offer:** Require the `supported_versions` extension with TLS 1.3 (`0x0304`) as its only non-GREASE version. Reject missing extensions, TLS 1.2 fallback offers, and other non-GREASE versions. TLS 1.3-only is a golden-path profile requirement, not a security control: clients must be configured with TLS 1.3 as their minimum version. Require the TLS 1.3 ClientHello `legacy_version` value `0x0303` and the single null legacy compression method. Accept handshake record legacy versions `0x0301` and `0x0303` for the initial ClientHello; these compatibility fields do not enable a TLS 1.2 parsing path. Reject SSLv2 framing and non-handshake records before the initial ClientHello is complete. The first record contains at least the four-byte handshake header. Each plaintext record payload is at most 16 KiB; the declared handshake, including its four-byte header, is also at most 16 KiB. Neither bound replaces the 64 KiB buffered-wire limit. Enforce the separate caps: 64 distinct extensions tracked, 32 offered `supported_versions` entries retained, and 64 signature algorithms; an offered `signature_algorithms` list exceeding 64 entries is rejected as a TLS-profile failure, never truncating the JA4 fingerprint input.
- **Identity and framing:** Require exactly one `server_name` extension containing exactly one entry of type `host_name` (0), matching the approved CONNECT hostname. Compare the name case-insensitively after removing a single trailing dot; reject an empty, IP-literal, or otherwise invalid hostname. Validate enclosing lengths, vectors, and extension boundaries; reject duplicate extensions and malformed or ambiguous identity. Well-framed unknown extensions and GREASE values may be skipped by length; do not introduce cipher-suite or ALPN policy.
- **Declared handshake length:** In a valid initial handshake record, decide the ClientHello length bound as soon as its four-byte handshake header is available, even if the record payload is incomplete. If four plus the declared body length exceeds 16 KiB, immediately reject as a TLS-profile failure; do not wait for another byte or for the setup deadline. A total of exactly 16 KiB passes only this length check. No partial header or body authorizes forwarding.
- **ECH:** Reject the `encrypted_client_hello` (`0xfe0d`) extension and the `encrypted_server_name` (`0xffce`) codepoint, including ECH GREASE, regardless of outer SNI; `0xff01` (`renegotiation_info`) is not an ECH signal. Golden-path clients must not send ECH. Never strip or rewrite extensions.
- **Inspection scope:** Inspect only the initial ClientHello, preserving fragmentation and all buffered bytes. Later handshake messages, including a second ClientHello following a HelloRetryRequest, and encrypted application traffic are outside inspection. An offered version or group is not proof of what the endpoints negotiated.

#### Optional post-quantum key-exchange offer

When `require_pqc_offer` is true, the complete initial ClientHello must offer
a full TLS 1.3 handshake with **only** `X25519MLKEM768`
([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), group `0x11ec`):

- `supported_groups` contains exactly one group, `0x11ec`. `key_share`
  contains exactly one entry for that group with exactly 1216 key-exchange
  bytes (1184-byte ML-KEM-768 encapsulation key and 32-byte X25519 share).
  Both vector lengths and the entry length must fit exactly. No empty share,
  second entry, GREASE placeholder in these two lists, or trailing byte
  satisfies this deliberately narrow profile.
- Both `pre_shared_key` and TLS `early_data` must be absent. Advertising PSK
  modes without offering any PSK identity does not by itself offer resumption.
  The existing SNI, ECH, version, framing, and size checks still apply.
- Check this offer after existing framing, ECH and matching-SNI validation;
  it does not replace those failures or their attribution. Failure of the
  offer check is a mandatory `tls_profile` denial before any client tunnel bytes
  are written upstream or the ordinal's JA4 baseline is updated. An upstream TCP connect and
  the HTTP `200` may already have occurred; neither authorizes forwarding.
  Do not rewrite the offer, retry with a classical group, or log key shares.

This checks the **offer**, not the key material or the negotiated session.
Clients and servers must enforce the actual handshake and server authentication.
It is not a claim of post-quantum signatures, certificates, or end-to-end
protection against a compromised endpoint. The flag does not configure DoT.

## Configuration & DNS

Read and validate one TOML document at boot. Bound the read to detect input over
16 KiB (16384 bytes), including whitespace and comments, and reject it rather
than truncating it. Validate configuration and local prerequisites before DNS
queries or listener creation. There is no runtime policy update, environment or
command-line override, or OS resolver-file lookup.

Missing or unreadable configuration, invalid TOML, missing required keys,
unknown keys or tables, wrong types, out-of-range values, conflicting settings,
and unmet local prerequisites fail with exit 78 (`EX_CONFIG`), with the field
or source location where available. Conflicts include duplicate keys, invalid
table redefinitions, duplicate allowlist keys after normalization, divergent
bailiwicks for the same bare name, and forbidden combinations in the schema
below. Do not coerce types, discard invalid entries, or silently supply missing
required values. DNS and network failures are not configuration errors.

### Keyed configuration schema

| Placement | Required | Optional |
| --- | --- | --- |
| Document | `listen`, `resolver`, `startup_unresolved_allowance`, `[any_illegal]`, 1–32 keyed allowlist tables | `recursive_dnssec_policy`, `require_pqc_offer`; `[bad_handshake]`, `[illegal_fqdn]`, `[ja4]` |
| `[allowed_fqdn."<fqdn>:<port>"]` | `early_data`, `ja4`, `dns_assurance` | `cname_bailiwick` |

- `listen` is a string `address:port`, with a numeric IPv4 or bracketed IPv6
  address and a port from 1 through 65535. Wildcard addresses are allowed.
  A bind failure prevents startup.
- Each allowlist key is a lowercase ASCII DNS hostname (use A-labels for IDNs)
  with a canonical decimal port from 1 through 65535, without a leading zero.
  A one-label hostname is valid; a literal or a name made entirely of numeric
  labels is not.   Labels are 1–63 bytes of lowercase ASCII letters, digits, or interior
  hyphens, and the hostname is at most 253 bytes.
  Remove one trailing dot for key normalization; reject duplicate normalized
  `hostname:port` pairs. Assign zero-based ordinals in ascending table-key
  order, not document order. The same hostname on different ports has distinct
  ordinals and independently configured controls and assurance requirements.
  CONNECT and SNI compare canonical names case-insensitively. DNS queries use
  the absolute hostname, without the port or a search suffix. The ordinal,
  not the wire name, identifies the configured entry for admission and startup
  accounting.
- `startup_unresolved_allowance` is an integer from zero through the number of
  keyed entries minus one. Zero requires every entry to be usable; every valid
  allowance requires at least one usable entry. It never grants destination
  authorization.
- `require_pqc_offer` is a global TOML boolean, read once at boot. Omitted
  or `false` preserves the existing tunnel profile; `true` enables the
  [strict offer check](#optional-post-quantum-key-exchange-offer) for every
  ordinal. A non-boolean or per-entry spelling is a configuration error.
- `[any_illegal]` has exactly four keys: `connect_parse`, `host_not_allowlisted`,
  `tls_profile`, and `ech`. A control is an inline `{ action, scope }` table with
  exactly those two keys, except where the table below permits bare `"ignore"`.
  The only action strings are `"notify"` and `"block"`. Reject reserved
  `"tarpit"` with an explicit diagnostic; `flare_only` is not accepted.

| Control | `notify` scopes | `block` scopes | Bare `"ignore"` |
| --- | --- | --- | --- |
| Four `[any_illegal]` keys | `connection`, `all` | `connection`, `all` | No |
| Per-entry `early_data` | `connection`, `fqdn`, `all` | `connection` | Yes |
| Per-entry `ja4` | `connection`, `fqdn`, `all` | `connection`, `fqdn`, `all` | Yes |

`domain` is not a scope spelling. There is no positional `[actions]` table or
allowlist array. `"ignore"` suppresses the configured effect, not a mandatory
denial or the recording of a JA4 baseline.

Omit the three gate sections for the recommended `threshold = 1` and
`window_secs = 900` defaults. A present section requires both integer keys:
`threshold` in `1..=4294967295` and a positive whole-second `window_secs`
within TOML's signed 64-bit range.
An explicit invalid value is never replaced with the default. These windows
count tripwire facts; they do not configure DNS, setup, relay or shutdown
deadlines. Reject `[early_data]` with a
diagnostic naming the section: early data cannot select Block All.
See [All-scope gates](#all-scope-gates) for what each class counts.

`cname_bailiwick`, if present, is an array of bare DNS suffixes with at least two
labels, no port, wildcard, or IP literal. At most 32 suffix entries may be
declared across the configuration. Entries with the same normalized hostname
on different ports must have identical normalized suffix lists in the same
order: DNS bailiwick lookup uses the bare name, not the CONNECT port.
`dns_assurance` and `recursive_dnssec_policy` are specified under
[Qualified admission](#hardening-per-entry-dns-assurance-and-qualified-admission).

Both capacity limits apply: 32 maximum-length names need not fit. The compact
32-entry configuration with 100 ASCII bytes per key including `:port`, the
mandatory controls and assurance, a listener, and one resolver fits within
16 KiB with `block`/`connection` or `notify`/`connection`, including the tested
realistic DoT and strict-pin spellings. The serialized layout still counts.

### Resolver selection and transport

`resolver` is a required array of 1–5 entries, read once. Each IP is a numeric
unicast IPv4 or IPv6 address without a zone identifier. The first entry is the
primary, and neither failover nor probing can leave the declared set. No hosts
file, search suffix, general OS lookup, runtime rediscovery, UDP, or HTTPS
resolver transport is used. Plain and DoT entries cannot coexist in one array.
Resolver validation runs after the other configuration checks: absence yields
`MissingField`, an invalid count `ResolverCountOutOfRange`, and a malformed
entry `InvalidResolver` with its 1-based position (all exit 78).

| Entry | Dial | Trust |
| --- | --- | --- |
| `IP` | Plain TCP 53 | No cryptographic authentication; one stderr warning per bare-IP entry at boot |
| `IP#fqdn` | DoT over TCP 853 | CA-chain validation against an empty root store; always fails closed |
| `IP#fqdn#pin-sha256=<b64>` | DoT over TCP 853 | Strict SPKI SHA-256 pin, certificate name, and TLS signature verification; no CA-chain validation |

A resolver `fqdn` has lowercase ASCII labels of 1–63 bytes, consisting of
letters, digits, or interior hyphens, and is at most 253 bytes. Digit-leading
labels are valid; wildcard, non-ASCII, and empty labels (including a leading or
trailing dot) are not. A pin is exactly 32 digest bytes encoded as 43 base64
characters with optional single `=` padding, using the standard or URL-safe
alphabet with zero unused bits.

DoT negotiates TLS 1.3 only. For a strict pin, send the configured resolver
FQDN as SNI, check the certificate's name, compare the pinned digest, and
verify the TLS signature. A certificate outside its NotBefore/NotAfter window
does not fail pin validation solely for that reason; it records an `ep` fact.
No pin changes at runtime. A handshake or identity failure counts as a
connection failure and never falls back to cleartext.

The current DoT crypto provider supports only classical key exchange.
TLS 1.3, a valid pin, and `require_pqc_offer` do not make a resolver
connection post-quantum. There is no active hybrid DoT configuration key;
see the [provider intake](#hybrid-dot-provider-intake).

Use one reusable connection and one outstanding query. At each completed
nonblocking connect, assert that the socket peer matches the active resolver
endpoint; mismatch fails the exchange as a connect failure and records `rpm`.
A warm connection does not repeat that check. Resolver control sockets may
reach private, loopback, or link-local configured addresses without making
them eligible tunnel destinations.

### Resolver failover and failback

Each resolver has its own consecutive-failure state. A counted failure
advances the active resolver's state; the third consecutive failure marks it
degraded and on that same transition relocates to the next healthy resolver,
scanning forward with wrap and skipping degraded entries. If none is healthy,
stay on the last active resolver. A valid published outcome, including a
validated negative, clears the active resolver's failures. Record one `rd`
fact per entry to or recovery from degraded state, not per failure.

At the DNS owner handoff, drain pending transport observations from startup
DNS work and after each serving DNS advance that returns a result. Fold
crossings into `rd`, typed DNS anomalies into `bv`, `rpm`, `xttl` or `cc`, and
serving DoT-to-plain relocations into `dp`. Taking these pending counts resets
them to zero, so a second drain with no new observations adds nothing. Probe
relocations count separately as `pr`, not as `dp`.

A relocation closes the existing connection before repointing the transport.
Relocation to a backup arms a 900-second grace. The next eligible exchange
after grace probes the primary using the existing transport. A failed
primary attempt advances its health state and returns to the source backup;
it does not start another candidate search. Reset the success count only on
arming, failure or settlement, not at each subsequent primary exchange.
Discard the state at shutdown.

| Transition | Consecutive successes | Active resolver | Grace | Failback source |
| --- | --- | --- | --- | --- |
| Arm and move to primary | 0 | Primary | None | Source backup |
| First successful primary exchange | 1 | Primary | None | Source backup |
| Second successful primary exchange | 2 | Primary | None | Source backup |
| Third successful primary exchange (settle) | 0 | Primary | None | None |
| Failure during failback | 0 | Source backup | Rearmed for 900 seconds | None |
| Success on backup | Unchanged | Backup | Unchanged | None |

The worst-case exchange time for three failures on each of five resolvers is
`5 × 3 × 5 seconds = 75 seconds`. This is an exchange-budget calculation,
not a readiness guarantee or an extension to the absolute startup deadline.

### Serving-lifetime warm reuse

Keep an established DoT connection idle across startup and serving exchanges
when not closed by cancellation, failure, relocation, or shutdown. Remove
poll interest while idle. At the next exchange, reuse a connection with a
recorded last use less than eight seconds ago. At or beyond eight seconds,
or with no last use recorded, retire and redial when at least one second
remains in the exchange budget. If less remains, reuse the retained transport
and count any ensuing failure normally. On retirement, attempt TLS
`close_notify` if the handshake completed.

A peer EOS is an ordinary TCP EOF/FIN or an authenticated TLS
`close_notify`. Retained `DoT` and retained plain TCP share one peer-EOS
decision path and its single silent-retry budget; a retained plain TCP
connection does not inherit the `DoT` eight-second idle retirement or the
`DoT` allocation seam. After a peer EOS is observed on a retained startup or
serving transport, the exchange reaches a verdict — one silent retry or one
counted failure — on the owner's next turn, never by waiting for the original
deadline. A complete validated reply already assembled when the peer EOS is
observed publishes normally instead of taking a failure verdict.

| Peer-EOS condition | Observable outcome |
| --- | --- |
| Retained transport, no response octet yet, first peer EOS of the exchange, at least one second of residual deadline, ordinary startup or serving exchange | Close the old transport and restart the same exchange once on a fresh connection within the original deadline. Do not count the EOS or advance backoff or incident state. |
| Fresh transport | Close the transport and count exactly one ordinary receive failure immediately; no redial. |
| Less than one second of residual deadline | Close the transport and count exactly one ordinary receive failure immediately; no redial. |
| Second peer EOS of the same exchange | Close the transport and count exactly one ordinary receive failure immediately; no redial; the silent-retry budget is per exchange, spent by the first EOS and cleared for each new exchange, never per connection. |
| Any response octet already observed before a complete validated reply | Close the transport and count exactly one ordinary receive failure immediately; no redial. |
| Post-window sweep or corroboration probe | Close the transport and count exactly one failure immediately; no redial, and probe accounting is preserved with no ordinary incident or backoff advance. |

A reset, TLS fatal alert, protocol error, or timeout remains a counted
failure with no silent retry. Fresh DoT setup on a replacement connection uses
the [authorized allocation seam](#zero-allocation-invariant-scope).

### Startup readiness and diagnostics

Alumina is a bounded stub, not a recursive resolver or client-facing DNS
service. Resolve before opening the listener. Refresh independently of
requests; a request never triggers or waits for a lookup.

- **Startup deadline:** Startup proceeds in fixed order: privilege check, configuration read (allowlist and resolver set), storage initialization, DNS startup window, then listener opening. After local validation and storage initialization, set an absolute monotonic deadline 90 seconds ahead, before the first DNS connection attempt. It cannot be extended or supplemented by a network-readiness phase. Clip each exchange deadline to it, including TCP establishment and response processing. Check the clock before publication; only results fully validated and published strictly before the deadline count.
- **Startup readiness:** Count each allowlist ordinal once. It is usable only if its cache contains a binding admissible at the decision instant under its address, lifetime, and assurance requirements; otherwise it is unresolved. Two ports on one hostname can have different outcomes. Open the listener early only when all entries are usable, atomically rechecking cache and deadline. Otherwise, at the deadline evaluate the cache once: serve if the unresolved count is at most `startup_unresolved_allowance`, or exit with status 75 (EX_TEMPFAIL) for external restart. On expiry, cancel the outstanding exchange, close its transport, and invalidate obsolete work before background resolution resumes.
- **Degraded serving:** The allowance applies only at startup; subsequent availability follows the normal cache and DNS incident rules. Consistent with the [runtime surface](#architecture), Alumina exposes no readiness endpoint.
- **Startup diagnostics:** Attempt one global `startup_warning` on the first
  exchange failure. Suppress individual first-failure warnings and hourly
  summaries during the window, while retaining per-family incidents and latest
  reasons. The warning can include current reusable negative-proof family
  context (`none`, `a`, `aaaa`, or `both`); omit it if the lookup is unknown.
  Never include raw AD, origin, or qualification in this warning. At the
  decision, attempt the applicable [assurance observations](#dns-assurance-observations)
  and [startup result records](#startup-final-record-shape). Initialize
  reporting windows when serving begins. Do not replay suppressed warnings;
  retained incidents continue normally, and subsequent new incidents receive
  their normal warnings.

### Post-window probe sweep

Run at most one sweep after the startup decision permits serving. It is not
a readiness phase and does not delay listener opening. New sweep exchanges
share the [round-robin scheduling and start-rate guard](#cache-lifetime-refresh-and-connection-attempts)
with refresh. Two backup probes for ordinal 0, family A, cannot start in the
same whole second. The permitted pre-response peer-EOS restart of an ordinary
exchange is not a new scheduled exchange; it retains its original deadline
and is never available to a sweep probe. Skip a single-resolver set; defer
while failback is in flight.
Leave all resolvers already exercised during the startup window `not_probed`.
For each remaining resolver, on the idle transport, relocate temporarily and
run one ordinal-0 A exchange with the standard five-second deadline. Restore
the pre-sweep resolver after each probe and do not leave the probe connection
open. Count probe relocations in `pr`, not `dp`; restoring the original
resolver does not count as another probe relocation.

**Probe isolation:** A completed sweep exchange can set its verdict and
update the probed resolver's consecutive-failure state, including degradation
crossings, but cannot publish its name outcome. It must not change name cache,
proof, generations, freshness/retirement/stale-serving deadlines, refresh or
retry schedules, name incidents, or admission counters. A valid answer records
`ok` and clears the probed resolver's failures; a failed exchange records
`failed` with its reason and counts toward that resolver's degradation. The
sweep cannot trigger failover or arm or consume the failback grace.

After completion attempt one reserved `resolver_probe` record, separate from
`startup_final`. It carries a segment for each configured resolver: index,
address with FQDN/pin presence, verdict (`ok`, `failed`, `not_probed`), and
reason for failure. Shutdown aborts the sweep without a partial verdict record.

### DNS wire and provenance

- Issue only IN-class A/AAAA queries for the approved hostname with RD and AD
  set, CD clear, and no EDNS/OPT or DO. Retain the raw response AD bit as an
  immutable observation for each fully validated reply. AD alone authenticates
  neither the resolver nor the data. Perform no local recursion, local DNSSEC
  validation, or CNAME follow-up. Match the response flag, opcode, transaction
  ID, question name, type, and class to the outstanding query. Use the OS
  CSPRNG for transaction IDs. Close the transport on timeout, malformed or
  mismatched reply, truncation, or oversized message; publish nothing partial.

- **Wire parsing:** Require QDCOUNT 1, exact section counts with no trailing bytes, and RDLENGTH equal to the parsed RDATA (4 for A, 16 for AAAA). Follow compression pointers only to strictly earlier offsets, and only in owner names and CNAME/SOA names. Reject reserved label types, labels over 63 octets, and decoded names over 255 octets.
- Accept direct addresses or a complete rooted chain of at most eight CNAME
  links with no loops and one unambiguous target per chain owner. Candidates
  must be requested-type IN-class answer-section records at the queried or
  terminal name; supporting CNAMEs must also be in the answer section.
  Reject CNAME coexistence with requested-type address data at a chain owner.
  Ignore opposite-family address records for coexistence and terminal data,
  including NXDOMAIN contradiction checks. Unrelated records and addresses
  from authority/additional sections never supply candidates. A chain must
  end in requested-type address data or a validated negative; otherwise the
  exchange fails. Reject answer-section DNAME even with a synthesized CNAME;
  never perform DNAME substitution.
- A followed CNAME target must be equal to or a subdomain of the queried name
  or of that name's declared `cname_bailiwick` suffixes, matched at label
  boundaries. Otherwise fail with `BailiwickViolation` and record `bv`.
  No inferred parent zone or unrelated entry widens this boundary. Declaring
  a suffix explicitly trusts the DNS infrastructure within it; compromises
  there are not distinguishable by this rule. Fixed suffix storage exceeding
  its 32-slot bound fails at boot with typed `BailiwickSuffixOverflow`.
  CNAME targets locate addresses; they never authorize another CONNECT name
  or change the original CONNECT/SNI name.

- **Service discovery:** HTTPS/SVCB endpoint substitution is unsupported. These records must not change the CONNECT target, destination port, or transport. Clients must use the origin hostname on its allowlisted entry's port as the CONNECT target and supply matching SNI, rather than substitute an alternative endpoint.
- **Addresses:** As defense-in-depth against resolver or zone misconfiguration, only globally routable unicast destinations are eligible. Compare parsed numeric addresses, never textual forms. IPv4 candidates must not fall within `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, or `240.0.0.0/4`. IPv6 candidates must lie within `2000::/3` and outside `2001::/23`, `2001:db8::/32`, `2002::/16`, and `3fff::/20`. Prefixes that embed or translate IPv4 addresses are ineligible regardless of the embedded address, including IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4, and Teredo; Alumina never extracts an embedded IPv4 address to check it. NAT64/DNS64 deployments are outside the golden path. The table is fixed at build time; changing it requires a design revision. The IPv4 exclusion table is deliberately scoped to private, loopback, link-local, benchmark, documentation, and other non-globally-routable space; public special-use ranges — AS112 anycast `192.31.196.0/24`, AMT `192.52.193.0/24`, and direct-delegation AS112 `192.175.48.0/24` — are intentionally not excluded because they are globally routable and can legitimately host internet services, so their absence is not an omission. Validate every A/AAAA candidate before publication and again before each connection attempt.

### DNS response outcomes

Validate the entire response, query binding, framing, record bounds, and any
rooted CNAME chain in staging before classification or cache mutation. A
malformed or contradictory response is always an exchange failure, regardless
of its response code. Classify independently of the AA bit: AA is neither
required for acceptance nor proof of authenticity. Every cache action below
is conditional on the applicable generation and assurance checks.

For negative classification, an authority SOA, when present, must be exactly one IN-class SOA with valid RDATA whose owner is the terminal name or its ancestor at a DNS label boundary. The terminal name is the queried hostname for a direct answer, or the final target of the rooted CNAME chain. A malformed, non-covering, or ambiguous authority SOA is an exchange failure. NXDOMAIN does not require an SOA; Alumina's golden-path NODATA classification does.

For a classified NXDOMAIN, compare **both** A and AAAA generations of the
queried allowlist ordinal (`hostname:port`) with those captured at exchange
start. If either changed, conclude `Superseded` before checking assurance:
no eviction, rescheduling, incident change, or counted failure. Otherwise
check the reply against [that ordinal's minimum](#per-entry-dns-assurance-and-qualified-admission)
at publication. Without an SOA, `resolver_trusted` can accept the negative;
neither strong minimum can, even with AD=1. A below-minimum reply publishes
nothing: preserve both families' bindings, proof, and authorization deadlines;
count `insufficient_assurance` and apply ordinary failure backoff and incident
accounting only to the queried family.

| Outcome | Required response | Cache action |
| --- | --- | --- |
| Positive | `NOERROR` with answer-section addresses of the requested type at the queried or CNAME terminal name | Replace the queried type after candidate eligibility, TTL, and assurance checks; do not preserve old addresses merely because the new answer has no cacheable eligible bindings |
| NXDOMAIN | `NXDOMAIN` with any valid rooted CNAME chain and no contradictory requested-type address data at its terminal name; SOA optional | On acceptance, immediately evict A and AAAA together for the queried ordinal and invalidate older work for both. Then update both refresh schedules and clear both exchange-failure incidents. Do not change another ordinal's cache, schedules, or incidents, even for the same hostname on another port. |
| NODATA | `NOERROR` with no answer-section addresses of the requested type at the queried or CNAME terminal name, and a valid covering authority SOA | Evict the queried type immediately after assurance checks |
| Exchange failure | Timeout, `SERVFAIL`, `REFUSED`, other error codes, referral, unsupported DNAME, incomplete chain, empty `NOERROR` without a covering SOA, or malformed, mismatched, oversized, or contradictory response, or `insufficient_assurance` | Publish nothing; retain previous bindings only within their existing freshness and retirement deadlines |

An empty answer section alone is not NODATA. A referral does not become a negative answer merely because it has no addresses. Valid NXDOMAIN or NODATA after a CNAME chain is a complete negative outcome, not an incomplete positive answer. Neither negative outcome authorizes addresses for the CNAME target as a separate CONNECT hostname. Do not use another transport, resolver, record type, or endpoint-discovery mechanism to reinterpret an unsupported response; a later independently scheduled exchange follows the ordinary resolver and retry rules.

### Cache lifetime, refresh, and connection attempts

- Each ordinal has a cache entry per family. Deduplicate eligible numeric
  addresses before publication; one freshness deadline, retirement deadline,
  and generation govern that family's bindings. Let `s` be the raw earliest
  supporting CNAME/address TTL and `E = clamp(s, 1, 86400)`, in seconds.
  Compute freshness `F = receipt + E` and retirement `R = F + 259200` with
  checked addition. If either addition overflows, refuse publication and
  leave the prior matched entry unchanged. Raw zero TTL gets one second of
  address freshness (a deliberate RFC 1035 deviation), also used to derive
  `R`, and is due for refresh at the one-second boundary. It never allows
  stale use, and the one-second promotion does not apply to proof.
- For a nonempty entry, derive state from the owner clock: fresh while
  `now < F`, stale while `F <= now < R`, and retired at `now >= R`. Such an
  entry is stale-allowed exactly when `s != 0`. In the stale state, it may
  authorize a new peer only while `now < F + 3600` and the binding meets the ordinal's
  current assurance requirement. At `F + 3600` the stale-use window closes,
  even though the unchanged entry's derived state remains stale until `R`.
  Neither address window extends the query-start-anchored, exclusive proof
  deadline. Check the boundaries immediately before each dial, even if a
  timer is delayed. Failures, client activity and successful dials cannot
  extend any deadline. A replacement or eviction invalidates earlier bindings
  immediately, within the scope of the [published outcome](#dns-response-outcomes).
  Retirement does not close established tunnels, stop retries,
  remove the entry, or terminate the process.
- Capture generations when the exchange starts. Validate and stage the
  complete reply, then replace the relevant cache entry in one owner
  transition. Do not merge old addresses. Advance the generation of each
  replaced or evicted family.
  See [Qualified admission](#hardening-per-entry-dns-assurance-and-qualified-admission)
  for generation and assurance checks before publication.

- **Refresh scheduling:** After a positive answer with cacheable bindings, schedule the next normal refresh at receipt plus `min(900 seconds, max(5 seconds, entry TTL))` for a nonzero TTL, or one second for a raw zero TTL. These are due times, not freshness extensions. Refresh due times, backoff and the start-rate guard use whole seconds truncated from a single monotonic anchor. Track one due time per ordinal and family, without a separate query queue; superseding work overwrites the due time. Families maintain independent due times and retry state except when the ordinal publishes NXDOMAIN. Scan due entries in fixed rotating round-robin order on the single transport. Start at most one new scheduled exchange per ordinal and family in each whole second, not one per resolver or per wire send. A due time does not guarantee a start under contention; client requests cannot accelerate refresh or retries.
- **Negative refresh scheduling:** A published negative with an authority SOA schedules the next normal refresh using `min(900 seconds, max(30 seconds, min(SOA TTL, SOA.MINIMUM)))`, measured from receipt. NXDOMAIN sets both due times of the queried ordinal; NODATA sets only the queried family's. Negative TTL controls retry scheduling, never positive authorization: its expiry cannot restore evicted bindings. An accepted NXDOMAIN without an SOA schedules both families using bounded retry backoff; it is a successful negative exchange, not a counted failure or a backoff reset.
- **Refresh failures and recovery:** An exchange failure ends the affected resolution attempt; schedule later attempts from completion using 1, 2, 4, 8, 16, then 30-second capped backoff. The minimum normal refresh interval does not apply to failure retries. Keep retry state distinct for A and AAAA; only a published positive answer with cacheable bindings for the affected type resets its backoff. Retry missing or retired bindings using bounded backoff; evicted bindings use negative refresh scheduling when an SOA is available, otherwise backoff. Continue background attempts for as long as the process serves traffic. Repeated publications of NXDOMAIN without an SOA or of positives without cacheable bindings advance rather than reset retry backoff. An answer for another type must not reset a failing type's backoff or extend its authorization. A failing name cannot monopolize DNS work.
- **Bounds and retries:** Enforce the initial resource profile for DNS messages, record counts, CNAME chain length, and outstanding queries. Reject loops and results exceeding capacity rather than retaining an arbitrary truncated subset. Each DNS exchange has a 5-second deadline. Make at most four sequential upstream connection attempts per tunnel, each with a 2-second deadline within the absolute setup deadline. Immediately before each actual attempt, including a delayed retry, read the ordinal's current A and AAAA entries using the owner clock. Ignore any family without a currently admissible binding or whose attempt index is exhausted. If both families remain, use IPv4 for the first attempt and otherwise the family not used by the previous attempt; if one remains, use it. Within a family, use the address at index n, where n is the number of earlier attempts in that family; the family is exhausted when n reaches the entry's current address count. The tunnel stores only these per-family attempt counts, never addresses or cache references, so a replacement between attempts takes effect at the next attempt. Stop when no family remains. Revalidate address eligibility before each attempt. Commit the peer at the first successful TCP connection; retry only failed connection establishment and never replace a connected peer. Cache updates do not change the peer of an established tunnel.

<a id="hardening-per-entry-dns-assurance-and-qualified-admission"></a>

### Per-entry DNS assurance and qualified admission

Qualified admission is a fixed, config-owned per-entry capability. Each
allowlist key — a same-hostname/different-port pair is two ordinals with
independent requirements — carries the mandatory per-entry string key
`dns_assurance`. There is no omission default: a missing key is invalid
configuration (typed `InvalidDnsAssurance`, EX_CONFIG 78), never a silent
legacy admission. The operator must state the trust class for every entry,
because `resolver_trusted` admits unauthenticated origin evidence and an
omission is not a decision. Recognized values are:

- `resolver_trusted` (explicit only) — use address eligibility and lifetime
  checks without requiring reusable authentication proof. A plain resolver
  can satisfy this requirement.
- `resolver_authenticated` — must carry current authenticated-origin proof (an
  already-established strict-pin TLS identity fact), independent of
  qualification and of the AD bit, so AD=0 is valid and AD=1 is not required.
- `delegated_dnssec` — must carry the delegated class: authenticated origin
  additionally qualified by the operator-asserted root-validating deployment
  and the raw AD=1 bit; AD=1 is required.

The two strong tokens are governed together: an entry requiring either is valid
only when the document additionally declares the optional top-level
`recursive_dnssec_policy` valued exactly `"root_validating_no_stale"` and every
declared resolver, primary and backups alike, is strict-pinned (FQDN plus
`#pin-sha256=`). The check consumes the validated ResolverSet's typed recursion
policy — its root-validating declaration constructor refuses any non-strict
member — never a raw TOML key presence; a strong token without that declaration
and uniform strict pinning is invalid configuration (typed
`InvalidDnsAssurance`, EX_CONFIG), never a silent downgrade to legacy.

The root-validating trust model is an operator assertion, not an independently
proven root DNSSEC validation: the proxy never requests DO and performs no
local DNSSEC validation, so admission rests on the declared root-validating
policy completing positive support (the complete rooted CNAME chain plus the
terminal A/AAAA candidates) or validated-negative support on correct-time RRSIG
admissibility with no expired-stale authentication. "Qualified" means the
reply's resolving origin is a member of the declared root-validating set,
asserted by the operator through the declaration. Strong current proof differs
from endpoint TLS validation and address availability and is implied by neither.

The running cache is owned by the validated configuration: per-ordinal
requirements are bound at construction, never reconfigured at runtime, and the
config-owned constructor is the sole production cache owner. Admission is not
once-at-publication; it is re-evaluated on current clock-relative proof at
startup readiness and at every actual upstream connection attempt. Startup
usability requires at least one currently admissible binding under the
ordinal's requirement. Each actual dial — the initial attempt, every retry
within the per-tunnel attempt budget, and any attempt resumed after a delay —
re-reads the current cache and proof with the owner clock immediately before
connecting. A strong ordinal refuses expired, absent, or below-requirement
proof even while its address is fresh or stale-servable. Family order, attempt
budgets, and established-peer semantics are unchanged; later proof expiry tears
nothing down.

There is no cross-entry assurance ranking or best-family selection. Proof is
valid from the conservative query-start floor (inclusive) until that floor
plus the minimum required supporting TTL, capped at 86400 seconds (exclusive).
For a positive, take the minimum over all rooted CNAME links and terminal
addresses of the requested type. For a validated negative, take the minimum
over the rooted links, the covering SOA TTL, and SOA.MINIMUM. An NXDOMAIN
without a covering SOA, or any zero or unknown required TTL, gives no reusable
proof lease. These are authentication-evidence rules, not the receipt-based address
rules: no address TTL-0-to-one-second promotion, no refresh-floor reset, and no
stale-grace authorization for expired proof. Generation is checked before
assurance: an obsolete query generation fails before any admission check, an
obsolete application whose classified outcome is negative concludes as
Superseded (harmless, no failure count), any other obsolete or invalid
application — including an obsolete positive generation — is a fatal exchange
error, and pure probes are consumed before the publication path and never apply
their outcome.

A below-requirement reply cannot commit candidate cache, proof, or
success-schedule changes: the publication route refuses with the typed
`insufficient_assurance` outcome before any mutation, so previously valid
bindings and their existing deadlines are preserved unchanged and no renewed
authorization occurs. That atomicity is distinct from exchange-failure
accounting: the refusal is counted as the exact typed exchange failure
`insufficient_assurance`, bounded retry and exchange-failure backoff proceed
normally, and serving is never torn down.

### DNS incidents and corroboration

- **DNS incident notifications:** Track exchange failures independently for A and AAAA of each ordinal. The first failure for a family opens an incident and attempts one warning, subject to the startup diagnostics rule. Later failures update its reason without logging each retry. Publication clears that family's exchange-failure incident and attempts one info recovery with its duration; only NXDOMAIN can clear both families. Recovery does not imply restoration of eligible bindings or reset negative retry backoff. Report an immediate error when an ordinal loses its last eligible binding and one info notification when it regains eligible bindings, even if another port on the same hostname remains usable. Notifications never restart the process or alter retry scheduling.
- **Reporting window:** Keep one window per affected ordinal, starting with its first open incident. While either family has an exchange-failure incident or the ordinal has a sustained-negative incident, attempt one error summary per completed 3600-second window. Opening or closing another incident does not restart the window. When the last incident clears, attempt one final info summary for the partial window with its actual duration.
- **DNS incident summaries:** Include hostname, failing record types, incident start and elapsed duration per type, latest failure reason, last positive-resolution time per type, attempts and exchange failures per type during the reporting window, and per type the eligible address count, entry state (fresh, stale, or retired), and remaining freshness and retirement deadlines. Include the number of distinct tunnels with activity, total forwarded bytes, and new tunnels admitted with stale bindings during that window. Activity means at least one tunnel byte successfully forwarded in either direction; CONNECT response bytes, merely open sockets, buffered reads, and readiness events do not count. Count a tunnel once per window even if it predates the incident, remains open across windows, or closes before the summary. Count payload bytes once on successful writes, not on both reads and writes. Count a stale admission once when a new upstream peer is committed using a stale binding; retries and relay activity are not admissions.
- **DNS reporting bounds:** Preallocate incident state for both record types of each configured name, reporting counters and window state per name, and one last-counted window identifier per tunnel slot. Reporting windows use a monotonic clock; rotate window accounting before recording events at or after a boundary, so activity belongs to exactly one window. Reused tunnel slots reset their reporting marker; window identifiers cannot be reused while a live tunnel can retain them. Saturate counters on overflow and report an overflow flag rather than wrapping. Include window start, end, and duration in summaries; coalesce delayed notifications without catch-up bursts, identifying skipped windows rather than merging them into a purported one-hour report. Formatting and enqueueing remain allocation-free, bounded, and nonblocking. Notifications are best-effort under the existing log-drop policy; reset window counters at boundaries even if enqueueing fails, and count dropped notifications.

Track sustained NXDOMAIN separately from exchange failures. Open an incident
after at least eight published NXDOMAIN replies for the entry across at least
two distinct 3600-second windows. NODATA and exchange failures neither advance
nor reset the streak. A published positive in either family resets it and
closes any open sustained-negative incident. The global `sn` level counts
affected ordinals; it does not replace their incident summaries. Published
negatives still clear the applicable ordinary exchange-failure incidents.

When a sustained-negative incident opens and the set has at least two
resolvers, latch one corroboration request for its ordinal and family.
Do not stack requests or overwrite a pending one. The serving owner consumes
it on idle transport after the post-window sweep and before ordinary refresh.
Use a different configured resolver, without failback interception, and do
not retry or publish the probe result. Keep name cache and schedules
unchanged. Apply exactly one of these outcomes:

| Result | Effect |
| --- | --- |
| Valid NXDOMAIN, valid NODATA for the probed family, or positive without an eligible binding | Restore the prior active resolver with no degradation change or `cc` fact. NODATA agrees only that this family has no eligible binding; it does not assert that the hostname does not exist. |
| Positive with eligible bindings | Record `cc`; advance the prior active resolver by one counted failure and relocate to the next healthy resolver only if the prior resolver is degraded and a healthy alternative exists; arm failback grace if moving to a backup |
| Exchange failure | Restore the prior active resolver with no degradation change or fact |

Always close the corroboration connection so the next exchange dials the
restored or relocated resolver.

## Deployment boundary

Alumina is responsible for the egress it provides. VPC isolation mechanisms and prevention of alternative egress paths are outside its scope. Deployment supplies raw TCP connectivity and access to the configured DNS resolver.

### Typical deployment pattern

Run the application and Alumina under separate runtime and network-policy identities. The application's integration HTTPS clients explicitly use Alumina's private raw TCP endpoint as their proxy. Only Alumina has the network permissions needed to connect to third-party endpoints.

```text
Cloud-hosted server / integration HTTPS client
-> Private Alumina endpoint: HTTP CONNECT, then end-to-end TLS
-> Approved third-party endpoint: TCP <fqdn>:<port> (the allowlisted entry's port)

Application -> Direct or alternate third-party HTTPS path: denied
Alumina    -> Selected recursive resolver: TCP 53 or TLS/TCP 853
```

Deployment default-denies application egress except to Alumina and explicitly required platform or internal dependencies. These exceptions must not provide an alternate HTTPS path. Apply confinement across all routes and address families, restrict proxy ingress to the intended workloads, and prevent the application from changing proxy or network controls. Proxy configuration alone is not confinement. Alumina unavailability must not enable direct fallback. Alumina's egress path must not apply NAT64, and its selected resolver must not synthesize DNS64 AAAA records.

The production image is a minimal Linux container holding only the statically linked Alumina binary and its configuration file. It has no shell, package manager, or other executables. Run it as a non-root user with no added capabilities, a read-only root filesystem, no writable or secret volumes, and a runtime identity holding no cloud permissions; Alumina requires no credentials. Changing policy requires deploying a new instance with new configuration.

Private endpoint discovery, routing, firewalls, and any NAT or TCP load balancing are operator responsibilities. The pattern requires no particular cloud provider; platforms unable to enforce this separation are outside the golden path.

DNS readiness and resolver probe verdicts do not prove upstream reachability.
If required, an operator-owned check uses CONNECT through Alumina and
completes TLS to representative approved destinations, verifying certificates
and hostnames. Alumina performs no endpoint reachability probes. Deployment
startup and restart timing must allow local initialization plus the DNS
startup window.

### DNS deployment assumptions

**DNS trust:** Alumina relies on the configured recursive resolver for correct name-to-address bindings. A platform resolver is a possible configured resolver, not an implicit source. Deployment must protect the resolver, its configuration, and communication between Alumina and the resolver from modification or impersonation by compromised applications. Resolver responses must still pass all parsing, provenance, cache-lifetime, and destination-address checks.

**Third-party DNS compatibility:** Operators control the deployment but need not control approved third parties' DNS. Allowlisting accepts the DNS-directed infrastructure behind each approved hostname, including CDN and hosting-provider endpoints; CNAME validation does not establish exclusive third-party control or server authenticity. The golden path requires the selected recursive resolver to return complete direct or bounded-CNAME positive/negative answers for the actual allowlist. Qualify those responses before deployment and test vendor DNS changes. An incomplete or unsupported runtime response follows bounded stale retention, retries, and incident notifications; broader discovery requirements require an explicit design revision or a more capable proxy, not automatic compatibility fallback.

**DNS freshness limitation:** Bounded stale authorization trades freshness for availability and accepts the risk of address reassignment during the grace period. The retirement deadline bounds Alumina's own stale retention, not the age of authoritative data: the recursive resolver may itself return stale data as a successful positive answer, renewing Alumina's deadlines. Any end-to-end freshness guarantee requires a deployment-enforced upstream stale-answer bound; Alumina does not independently establish authoritative freshness.

### Initial test target

The following is a provider-specific validation target, not a requirement of the deployment pattern or a dependency of Alumina's design.

The initial GCP test target is a Cloud Run worker pool with Direct VPC connectivity, providing private TCP ingress and continuously allocated CPU, rather than ordinary Cloud Run service HTTP ingress. Platform network limits remain independent of CPU speed: the [Cloud Run Direct VPC documentation](https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc#limitations) currently specifies up to 1 Gbps per instance. Testing the 10 Gbps end of the target requires a deployment whose network ceiling permits it.

## Architecture

Alumina uses Rust and a single worker loop in the first iteration, following TigerStyle principles adapted to Rust. Ownership, protocol state transitions, scheduling budgets, timers, and resource bounds are explicit application responsibilities.

- **Compile-Time Bounds:** Max concurrent connections and buffer sizes are statically fixed.
- **Boot-Time Storage:** Application storage is allocated before serving traffic; stack usage is bounded. This does not imply constant total memory use or immunity to resource exhaustion.
- **Single Owner:** The worker owns tunnel state, DNS sockets, timers, and the entire DNS cache. There is no resolver thread, blocking system resolver, shared mutable cache, or cross-thread publication. Additional workers are outside the initial profile; any future worker must own its own connection and DNS state without cross-worker data-path coordination.
- **Cache ownership:** Validated configuration fixes each ordinal's A/AAAA
  entries and assurance requirement. The single owner stages complete results
  in reusable storage and publishes them using the
  [cache rules](#cache-lifetime-refresh-and-connection-attempts). Tunnels never
  hold cache references.
- **Scheduling:** Use fair round-robin scheduling with at most 64 KiB of I/O or 16 I/O operations per connection visit, whichever comes first. Recheck timers after at most 256 ready-slot visits or I/O operations, even if more work is pending. Reschedule unfinished work without waiting for a new readiness edge; DNS work receives bounded turns alongside tunnel traffic. Size ready queues and timer storage from fixed slot counts, with no duplicate queue entry per slot.
- **I/O model:** Use `mio` with Linux epoll for nonblocking socket readiness, without an async runtime or `async`/`await`. Advance forwarding gates and forwarded-byte accounting only on successful writes.
- **Failure Handling:** Expected input and I/O failures are handled explicitly. `panic = "abort"` is a fail-stop policy, not proof of panic freedom; `unwrap()` is excluded from production paths, and `expect()` is permitted only where the site carries a stated invariant argument that makes the call infallible, enforced by lint denial with a per-site expectation.
- **Runtime surface:** The CONNECT listener is the only runtime input interface. There is no control plane, administrative, health, metrics, debug, or reconfiguration interface, and configuration is read once at startup. SIGTERM is the only handled lifecycle signal: it starts shutdown and never reloads configuration or changes policy. Catchable administrative signals cannot reload configuration or change policy, and SIGPIPE is ignored. Runtime logs go to stdout only; local boot diagnostics may use stderr.
- **Runtime prerequisites:** Production targets a minimal Linux container. At startup, require a non-root UID, empty effective, permitted, and ambient capability sets, and `no_new_privs`; otherwise fail as an unmet local prerequisite. Read configuration once during startup and initialize all application storage before DNS resolution begins. Final shutdown closes sockets and exits without deallocating.

## Initial resource profile

These are fixed build-time limits, not optional TOML settings or measured capacity claims. Limit exhaustion rejects work; it never enlarges storage or relaxes validation.

| Resource | Limit |
| --- | --- |
| Configuration document / allowlist entries | 16 KiB / 1 through 32 |
| Worker threads | 1 |
| Concurrent tunnels, including setup / pending setups | 512 / 128 |
| Concurrent pending setups per canonical peer | 32, within the global pending limit |
| Traffic buffers per tunnel slot | Two 128 KiB buffers, one per direction |
| Total preallocated tunnel traffic storage | 128 MiB |
| Retained serving workspace (per-slot CONNECT head + two 64 KiB ClientHello inspector buffers + JA4 ClientHello retention) | 512 slots, approximately 76.6 MiB (type-derived parser and inspector storage) |
| CONNECT request head / header fields | 8 KiB / 16 |
| Initial TLS handshake message, including header | 16 KiB |
| Buffered TLS bytes before authorization, including record framing | 64 KiB |
| TLS plaintext record payload during inspection | 16 KiB |
| ClientHello distinct extensions tracked (duplicate rejection) | 64 |
| ClientHello offered `supported_versions` entries / signature algorithms retained | 32 / 64 |
| DNS response message / total resource records | 16 KiB / 128 |
| Cached address candidates per configured name | 16 IPv4 and 16 IPv6 |
| CNAME chain length / declared bailiwick suffixes | 8 links (loops rejected) / 32 suffixes total |
| DNS TCP connections / outstanding queries | 1 / 1 |
| Resolver set / per-resolver state | 5 / fixed |
| Setup deadline / individual upstream connect deadline | 10 seconds / 2 seconds |
| Upstream connection attempts per tunnel | 4, within the setup deadline |
| DNS exchange deadline | 5 seconds |
| Normal DNS refresh interval, nonzero TTL / zero TTL | 5–900 seconds / 1 second |
| SOA-based negative DNS refresh interval, lower / upper | 30 seconds / 900 seconds |
| DNS failure retry backoff | 1, 2, 4, 8, 16, then 30 seconds capped |
| Stale DNS retention after TTL expiry | 259200 seconds (72 hours) |
| Stale-serving window (new upstream authorization after TTL expiry) | 3600 seconds (1 hour) |
| DNS incident summary interval | 3600 seconds per affected ordinal |
| DNS reporting storage | 32 ordinal/window states, 64 record-type incident states, 512 tunnel window markers |
| Preallocated log queue / maximum encoded entry | 256 entries (512 KiB total) / 2 KiB, including framing |
| Log sink work per scheduling turn | 64 KiB or 16 I/O operations, whichever comes first |
| Startup resolution window | 90 seconds, absolute; includes DNS TCP establishment |
| Relay idle deadline / EOF drain deadline / shutdown grace period | 300 seconds / 5 seconds / 8 seconds |

Preallocate 512 tunnel slots with two 128 KiB directional buffers each: `512 * 2 * 128 KiB = 128 MiB`. Reuse these buffers across CONNECT parsing, ClientHello inspection, and relay without discarding coalesced tunnel bytes. The separate CONNECT and ClientHello limits still apply; larger relay buffers do not permit larger setup messages. The traffic budget excludes retained parser/inspector workspace, DNS and log storage, enforcement state, connection metadata, stacks, executable memory, and kernel socket buffers. Size the container for those separately.

The first-iteration target is 1-10 Gbps aggregate relayed payload throughput across both directions, subject to CPU speed, workload, and network limits. At these rates, 128 MiB represents approximately 1.07 seconds to 107 milliseconds of aggregate payload, not a throughput guarantee. Storage is partitioned by tunnel and direction and cannot all absorb a burst on one connection; a 128 KiB directional buffer represents approximately 1.05 milliseconds at 1 Gbps or 0.10 milliseconds at 10 Gbps. Use socket backpressure rather than buffer growth. Benchmark sustained relay and bursts separately; application buffer capacity is not a substitute for TCP window sizing or a measured CPU budget.

**Fixed profile (non-negotiable).** Resource limits, lifecycle deadlines, and
invariants are fixed. Packet dropping is not implemented. Dependency intake
(source review) precedes execution of a new dependency. No kernel pacing
knob is used.

The retained workspace accounts for each 8 KiB CONNECT head, two 64 KiB
ClientHello buffers, and in-slot JA4 inputs (8192 `u16` ciphers, 255 ALPN bytes,
64 `u16` extensions, 64 `u16` signature algorithms). The JA4 inputs are
already included in the type-derived workspace, not a second allocation to add
to its total. The boot inventory's approximately 205 MiB named-buffer lower
bound counts traffic, parser/inspector storage, and the 512-byte DNS query
buffer, 16386-byte DNS receive buffer, and reusable response staging
workspace. The fixed bailiwick arrays are retained once by the DNS transport,
separately from these named DNS buffers (about 16.8 KiB on the measured
64-bit layout). Neither figure is total process or kernel memory.

Enforcement uses fixed boot-owned storage for four global control entries and
two per ordinal, ordinal-block bits and the all-scope latch, per-slot
generation-tagged facts and window markers, per-ordinal monitor totals and
detail, and at most 64 retained capture relations. The JA4 baseline has
512 fixed 36-byte entries (18,432 bytes) and latest changed values add
32 × 36 bytes, excluding peer and counter metadata. No pacing credit is
reserved. Enforcement work composes with the 16-op/64 KiB visit limit and the
256-visit/operation timer recheck. Only Block All and Block FQDN may walk the
entire fixed tunnel slot table for enforcement. Each walk examines at most
512 slots. Block FQDN may physically close only slots for the blocked
destination ordinal. Closure does not allocate work. This restriction does
not apply to shutdown or to the separate bounded DNS assurance scan.

## Lifecycle

- **Setup:** Start the setup deadline at successful client accept; it ends when the forwarding gate opens and is never reset. Each upstream connect deadline starts when its attempt is initiated, ends on success or failure, and is clipped to the setup deadline.
- **Relay:** Handle partial reads and writes, backpressure, and spurious readiness without losing pending work. Start the idle deadline when the forwarding gate opens; reset it only on successful tunnel-byte writes in either direction, not on reads or readiness.
- **Closure:** On the first orderly EOF during relay, start the drain deadline without subsequent resets. Drain each EOF direction and shut down the peer's write direction; reverse traffic may continue. Close when both directions reach EOF and finish draining, or when an applicable deadline expires. Release connection resources exactly once.
- **Shutdown:** On the first handled SIGTERM, stop accepting connections and start the shutdown grace deadline; subsequent signals cannot extend it. Drain until all tunnels close or the deadline expires, then close remaining sockets and exit.
- **Capacity and logging:** When tunnel or setup capacity is exhausted, reject new connections with a best-effort static `503` and close; never evict established tunnels. Attempt an error entry when tunnel slots, pending setups, or log queue usage first exceeds 80%, and again when usage falls below 70%. Attempt one warn entry per rejected connection with the client address, reason, and requested hostname when valid. Attempt one warn entry per tunnel closed for early upstream activity with the hostname, peer address, and whether data, EOF, or reset was observed.
- **Log delivery:** Encode escaped structured records without allocating and
  drain stdout nonblockingly within the per-turn budget, retaining partial
  write progress. If a record exceeds the slot, drop it whole and count it
  once, never truncate it. Queue pressure also drops and counts whole
  records. Reserved kinds are `monitor`, `startup_final`,
  `shutdown_final`, and `resolver_probe`. A new normal record cannot displace
  queued records. On a full queue, a reserved enqueue displaces the newest
  normal record not yet being drained, or the newest not-started reserved
  record if none is eligible. A partially written front record is never an
  eviction victim. Reservation is bounded priority, not a delivery guarantee.

<a id="f-09--unrecoverable-stdout-sink-failure-exits-the-serving-owner-with-ex_ioerr-74"></a>

### Stdout sink failure

`WouldBlock`, `Interrupted` and zero progress are not hard failures and must
not delay rejection, relay, DNS or deadlines. An unrecoverable write error
latches sink failure permanently and counts each remaining queued record
once as dropped. The first serving owner turn that observes the latch exits
74 (`EX_IOERR`), including a latch set during startup or probing. If shutdown
has begun, its verdict wins: drained exits 0 and deadline-forced exits 70
(`EX_SOFTWARE`). Startup-termination drain residue counts as whole-record
loss; serving-shutdown residue after the final bounded drain is not counted
unless the sink failed. The terminal record's `dropped` snapshot is not a
delivery receipt. No fallback sink is used.

## Invariants

### I. Security & Authorization Invariants

- **The Destination-Binding Invariant:** An upstream tunnel connection may be opened only for an approved CONNECT hostname that is a valid FQDN, not an IPv4/IPv6 literal, on the allowlist entry's TCP port (1 through 65535). At each connection attempt, the destination address must come from a positive binding in that ordinal's current DNS cache that no later publication has replaced or evicted. It must be admissible at the owner clock under the address policy, freshness or permitted stale-serving window, absolute retirement deadline, and the ordinal's DNS assurance requirement. The selected peer remains fixed for that tunnel.
- **The Authorization-Before-Forwarding Invariant:** No client tunnel bytes, including ClientHello, are forwarded until the complete ClientHello passes the [TLS ClientHello profile](#tls-clienthello-profile), including the [strict offer check](#optional-post-quantum-key-exchange-offer) when enabled, and its mandatory SNI contains a valid, nonempty FQDN whose normalized value equals the approved CONNECT hostname's normalized value. No upstream bytes are forwarded before the [forwarding gate](#protocol-contract) opens. Upstream data, EOF, or reset observed through actual I/O while it is closed terminates setup without forwarding or logging upstream bytes. A successful CONNECT response alone does not authorize forwarding in either direction.
- **The Fail-Closed Invariant:** Malformed or unsupported input, ambiguous identity, DNS failure, and resource exhaustion cannot skip authorization checks or enable permissive fallback. A failed exchange grants no new authorization. An existing positive binding may be used only while fresh or explicitly stale-servable and still admissible for its ordinal; failure cannot extend its address or proof deadlines or revive a replaced, evicted, or retired binding.

### II. Memory & Resource Invariants

- **The Zero-Allocation Invariant:** After boot initialization, first-party code must not allocate or deallocate heap storage outside the [authorized per-connect DoT seam](#zero-allocation-invariant-scope). Dependency-internal DoT allocations are separately bounded. Shutdown exits without deallocating.
- **The Resource-Bounds Invariant:** Connections, buffers, queues, DNS requests, timers, and logs have explicit capacity limits. Exhaustion rejects work rather than expanding storage without bound.

### III. Execution & Concurrency Invariants

- **The Ownership Invariant:** Each live connection's mutable state belongs to exactly one worker.
- **The Generation-Isolation Invariant:** Connection-scoped events, timers, and buffered bytes belong to one connection generation. Stale work cannot affect reused connection storage; generation reuse must not make stale work valid again. DNS refresh and other non-connection work have independent lifetimes.
- **The Bounded-Work Invariant:** Each scheduling turn has a finite work budget. Pending work is rescheduled without losing readiness or starving other connections and deadlines.

### IV. Protocol & State Machine Invariants

- **The State-Transition Invariant:** Every I/O outcome has an explicit permitted transition. Invalid protocol transitions close the connection; readiness alone is not evidence that an operation succeeded.
- **The Stream-Parsing Invariant:** For the same byte stream within the specified size and time limits, parsing decisions are independent of TCP read boundaries. Parsing incomplete input never authorizes forwarding.
- **The Non-Decrypting Invariant:** For application tunnels, the proxy never terminates TLS, possesses endpoint TLS private keys, manages authority certificates, or decrypts payload traffic. It validates metadata and relays bytes. The separate resolver DoT client terminates only its DNS control connection.
- **The Byte-Conservation Invariant:** Forwarded tunnel bytes are an ordered, unmodified prefix of the received tunnel stream in each direction, without duplication or replay. Normal completion drains accepted tunnel bytes; failures terminate the stream rather than silently skipping data and continuing. Deadline-forced closure is failure, not normal completion.
- **The Deadline Invariant:** All deadlines use a monotonic clock. At or after expiry, progress cannot renew a timer or complete its expired phase, even if timer handling is delayed. Enforce the earliest applicable deadline.

### Zero-Allocation Invariant scope

The only authorized post-boot first-party heap seam is preparing TLS state for
a fresh DoT connection (`src/dns/transport.rs::build_tls_connection`): provider,
verifier and configuration references, the SNI string, and the boxed TLS
connection. Plain DNS creates no TLS state. Reusing an established connection
does not rebuild TLS state or allocate in first-party code. Dependency-internal
rustls record allocations on established DoT are bounded (approximately
16–18 KiB per record); they do not authorize any application-path allocation.
The DNS owner owns fresh state through setup and warm reuse. Failed setup,
retirement and relocation must not leave reusable failed state or accumulate
one retired allocation per redial. Closing a socket grants no new heap
exception. On shutdown close the socket but keep the owner and its retained
heap until process exit.

## Tripwire actions, monitoring, and pacing

### Action catalog and attribution

Map CONNECT parse errors, unallowlisted targets, TLS profile or SNI failures,
and ECH to `connect_parse`, `host_not_allowlisted`, `tls_profile`, and `ech`
respectively. These AnyIllegal failures always deny the connection and are
never attributed to a configured ordinal. The first AnyIllegal failure on a
connection selects its own control's configured effect; later ones are
baseline-only. Per-ordinal decisions do not consume that latch.

An actual upstream data read before the forwarding gate opens always
terminates setup. Only data observed after a validated matching ClientHello
can also select the ordinal's `early_data` control. EOF and reset while the
gate is closed retain their baseline handling, without policy action or
domain attribution. Operational failures and absent internal evidence do
not select policy actions. All per-entry effects use the fixed ordinal set.

### Block and Notify semantics

- **Block Connection:** Close the offending connection; retain no scope latch.
- **Block FQDN:** Mark the configured ordinal blocked for current and future
  flows until restart. Other ordinals are unaffected.
- **Block All:** Prevent further application I/O, including pending writes and
  admissions, then perform bounded physical closure of at most 512 slots.
  The latch persists until restart; there is no runtime unblock.
- **Notify:** Record notification context without authorizing forwarding,
  delaying mandatory denial, or widening scope. An applied Block implicitly
  notifies at the same scope.

### All-scope gates

| Gate | Facts counted |
| --- | --- |
| `bad_handshake` | Every `connect_parse`, `tls_profile`, and `ech` AnyIllegal fact |
| `illegal_fqdn` | Every `host_not_allowlisted` AnyIllegal fact |
| `ja4` | Only JA4 changes whose raw effect selects `block`/`all` |

Each counter uses its own configured whole-second window. At a window
boundary (`elapsed >= window_secs`), reset an unarmed count before recording
that fact. Reaching the threshold arms the class's counter until restart.
Only a selected `block`/`all` effect can arm the process-wide Block All latch,
and only when its class counter is armed. Below threshold the effect is
baseline-only. Counting `notify` or a baseline-only AnyIllegal fact cannot
promote it to Block All. Early data has no reachable Block All effect.

### JA4 client-fingerprint tripwire

Compute the canonical 36-character FoxIO JA4 fingerprint from the initial
ClientHello only. Retained inputs do not introduce cipher-suite or ALPN
policy, modify the handshake, or influence negotiation. Neither a later
HelloRetryRequest ClientHello nor encrypted traffic is fingerprinted.

#### JA4 format clause

```
{t/q/d}{ver}{sni d/i}{cipher_count:02}{ext_count:02}{alpn_first_last}_{hash12(ciphers_sorted)}_{hash12(exts_sorted_excl_SNI/ALPN + "_" + sigalgs_unsorted)}
```

- `t/q/d`: transport. Alumina uses `t` (TLS over TCP), never `q` or `d`.
- `ver`: highest non-GREASE `supported_versions` value, or the record-layer
  version if no non-GREASE value is offered. Encode TLS 1.0–1.3 as `10`–`13`
  and other values as `00`. The handshake's `legacy_version` does not supply
  this token.
- `sni d/i`: presence of the `server_name` extension gives `d`; absence
  gives `i`. This token does not validate the name or change the TLS profile.
- `cipher_count:02`: two-digit count of offered cipher suites, including SCSV `0x00ff` and `0x5600` and experimental/reserved `0xFE00`-`0xFEFF`, after GREASE filtering.
- `ext_count:02`: two-digit count of extension types, after GREASE filtering.
- `alpn_first_last`: the first and last bytes of the first ALPN value if both are ASCII alphanumeric. If either is not, use the first and last characters of that value's hexadecimal representation. An absent or empty first value gives `00`; a single alphanumeric byte supplies both positions.
- `hash12(ciphers_sorted)`: the first 12 lowercase hex characters of SHA-256
  over the sorted, GREASE-filtered cipher list; use 12 zeros if it is empty.
- `hash12(exts_sorted_excl_SNI/ALPN + "_" + sigalgs_unsorted)`: hash the sorted,
  GREASE-filtered extension list excluding SNI (`0`) and ALPN (`16`). If it
  is empty, use 12 zeros. Otherwise append `_` and the GREASE-filtered
  signature-algorithm list in wire order only if that list is nonempty,
  then take the first 12 lowercase hex characters of SHA-256.

Each list is comma-separated; each item is four lowercase hex digits.

Counts are two decimal digits, saturated at 99 without a marker. Retain the
full input to the signature-algorithm hash or reject the ClientHello under the
TLS profile; never silently truncate that input.

### JA4 change-signal value

Computing a fingerprint does not authorize recording it. Only after the
complete initial ClientHello passes the profile and its SNI matches the
authorized CONNECT entry may it seed or change that ordinal's row. A
malformed or mismatched ClientHello consumes no slot and triggers no
per-ordinal JA4 action.

| Value relative to the ordinal's row | Retention | Decision |
| --- | --- | --- |
| Empty row | Insert first value; count one seed | None |
| Already present | No change | None |
| New, space remains | Insert without overwriting | Change |
| New, row full | Do not insert | Change; latch detail loss unless ignored |

Rows are per ordinal, not per IP, with at most 16 distinct fingerprints each.
Every new value after seeding can select the entry's `ja4` action regardless
of remaining space. `"ignore"` still records the baseline but suppresses
change reporting and action, including the overflow loss signal.
For each counted change retain its fingerprint and the selected upstream
peer IP together. See [Monitoring](#monitoring) for the corresponding fields.

### Tarpit (deferred)

Tarpit is `Connection`-scope, post-gate, byte-preserving time-only pacing/backpressure on otherwise-authorized traffic, with a separate per-connection credit counter, a rate given as an integer bytes-per-second plus an explicit `Unlimited` variant, and no simulated packet or byte loss. **No real establishment-allowed predicate exists today**, so Tarpit cannot bind to any current failure without widening a mandatory-denial class; it is therefore **deferred**, not implemented. Configuration that selects `Tarpit` must be rejected with an explicit deferred-status diagnostic — it must never be accepted as an inert runtime setting — until a genuine trigger-catalog decision authorizes a real predicate.

## Logging and monitoring

### Monitoring

At each due report, attempt a reserved `kind=monitor` summary. Its 13 global
fields are `facts_total`, `actions_total`, `refusals_total`, `ofacts`,
`oactions`, `orefusals`, `report_drops`, `oreport_drops`, `capture_drops`,
`ocapture_drops`, `s0`, `s1`, and `ba`.

`facts_total` sums eleven event-counter families: AnyIllegal causes, early data,
unknown reasons, resolver degradation crossings (`rd`), typed DNS anomalies
(`bv`, `rpm`, `xttl`, `cc`), DoT-to-plain relocations (`dp`), probe relocations
(`pr`), silent peer-EOS retry admissions (`er`), expired pin-certificate
observations (`ep`), JA4 seeds (`js`), and JA4 changes. Each constituent fact
counter saturates without wrapping. Set
`ofacts` if any constituent fact counter overflows, even if its detail is
lost. The `ss` and `sn` levels, the `dx` detail-loss bitmap, and the separate
report and capture drop counters and flags contribute to neither
`facts_total` nor `ofacts`.

The resolver and JA4 folds below, all 20 AnyIllegal cause counters (`c0`–`c19`,
with ECH at `c19`), four `unk<i>` unknown-reason counters, and the `dx=<hex>`
bitmap are zero-suppressed.
Bit `i` means ordinal `i` lost JA4 detail at the set bound.
Render the 32-bit bitmap in lowercase hex without leading zeros. These bits
are latched, not facts counted in the total. Regular reports are event-driven
and at most once per whole second; a forced final report is still best-effort.

The following resolver and JA4 folds are emitted in this order when nonzero:

| Key | Meaning |
| --- | --- |
| `rd` | Passive degradation crossings in either direction |
| `ss` | Stale admission sets the level and marks the monitor dirty for the regular cadence. Fresh admission clears it without marking the monitor dirty. |
| `sn` | Number of ordinals with sustained-negative incidents |
| `dp` | Serving DoT-to-plain relocations; unreachable in validated homogeneous sets, never incremented by a sweep |
| `pr` | Post-window probe relocations |
| `er` | Silent peer-EOS retry admissions: one per actual restart admission on a retained startup or serving transport, never a counted failure or fast-fail |
| `ep` | Pinned certificates observed outside their validity window |
| `js` | JA4 row seeds, at most one per ordinal |
| `bv` | CNAME bailiwick violations |
| `rpm` | Mismatched resolver peers |
| `xttl` | Once per successfully published exchange with an answer-section A, AAAA or CNAME TTL above 345600 seconds; does not change the honored TTL |
| `cc` | Sustained-negative corroboration conflicts |

`monitor_domain` and `monitor_capture` are best-effort detail records with
`part=<n>/<total>`. Pack at most 11 ordinal blocks or 22 capture relations per
batch; each family has at most three batches and emits only nonzero detail.
For a nonzero ordinal change count, `d<i>j`, `d<i>v`, and `d<i>p` carry the count,
the latest 36-character JA4, and its upstream peer as quoted lowercase
zero-padded bytes (8 hex characters for IPv4, 32 for IPv6).
For example, with client `192.0.2.10` and upstream `1.1.1.1`, the peer field
is `"01010101"`. Neither address keys the baseline.

Capture the first detection relation per connection generation: actual slot
and generation, fact, and any selected effect. An effect never appears
without its fact. Later relations fold into applicable aggregates; they do
not replace the first detail. Within monitor records, an otherwise uncounted
operational early upstream observation appears only in bounded relation
detail. The separate [lifecycle warning attempt](#lifecycle) for pre-gate
data, EOF, or reset still applies; an EOF or reset is not a policy violation.
Fold before slot close or reuse. A committed summary consumes its capture
window even if all detail batches are lost. Reserve the summary first; count
unadmitted detail batches before encoding it, with domain batches taking
available detail slots before capture batches. A refused summary retains the
window and counts the loss; a refused final report cannot be recovered after
exit.

`report_drops` counts refused domain batches, not ordinal blocks.
`capture_drops` counts both individual capture-time suppressions or evictions,
and refused capture batches at report time (up to 22 relations per batch).
Both saturate and have overflow flags. Whole-record queue displacement and
stranding use the generic `dropped` count, not the detail counters.

### Startup-final record shape

The startup result is two record shapes, not one. Unresolved names are never embedded in the
summary record:

```
level=info kind=startup_name secs=<n> ordinal=<0..31> name="<full fqdn>" outcome=<negative|no_eligible|failed|not_attempted>[ reason="<token>"]
level=info kind=startup_final secs=<n> status="<full|degraded|failure|terminated>" allowance=<n> usable=<n> unresolved=<n> exchanges=<n> failed=<n> not_attempted=<n> dropped=<n> names_dropped=<n>
```

- Exactly one `startup_name` record is attempted per unresolved ordinal, in ascending allowlist
  ordinal order, before the summary. `name` is the full validated unresolved FQDN, at most
  253 bytes, and is never truncated or elided; `ordinal` is the same 0-based allowlist
  ordinal carried elsewhere in logs; `reason` appears only for the `failed` and
  `not_attempted` outcomes. No record is attempted for a usable ordinal,
  even if another port on the same hostname is unresolved.
- The summary embeds no names, so its field set is fixed and it fits its slot for any counter
  values, including `u64::MAX`. Attempt it last as a reserved record, even if all per-entry attempts were
  dropped. Enqueue success is not a delivery guarantee.
- A per-entry attempt that cannot be enqueued — full queue or encode overflow — is dropped
  whole and increments the shared whole-record drop counter exactly once. `names_dropped`
  reports how many of those failures were per-entry attempts: it is a subset of the summary's
  cumulative `dropped`, and the two are never summed. Counting, never truncation, remains the
  only overflow response.

Recorded worst-case encoded lengths for the kinds below include the terminal
newline and use maximum-width names and counters where applicable. These are
measurements against the fixed 2048-byte slot, not a list of all log kinds:

| Record kind | Worst case | Headroom |
| --- | --- | --- |
| `startup_name` | 380 B | 1668 B |
| `startup_final` | 325 B | 1723 B |
| `startup_warning` | 369 B | 1679 B |
| `reject` | 406 B | 1642 B |
| `early_activity` | 405 B | 1643 B |
| `exchange_failed` | 341 B | 1707 B |
| `fatal` | 360 B | 1688 B |
| `shutdown_final` | 103 B | 1945 B |
| `capacity_high` / `capacity_low` | 127 B / 125 B | 1921 B / 1923 B |
| `queue_high` / `queue_low` | 124 B / 122 B | 1924 B / 1926 B |
| `resolver_probe` | 1857 B | 191 B |
| `monitor` | 792 B | 1256 B |
| `monitor_domain` | 1870 B | 178 B |
| `monitor_capture` | 1237 B | 811 B |

Re-measure the worst case after any change to a record shape. The two
startup records above fit independently of whether per-entry records can
be enqueued.

### DNS assurance observations

At the shared full, degraded, or failed startup
decision, the owner attempts one nonblocking `dns_assurance` record per
configured FQDN and port using the same decision second, before the existing
startup records. Each boot record has `phase=boot`, entry-local `seq=0` and
`boot_status` of `full`, `degraded`, or `failure`. Its A and AAAA fields
separately retain the attempt bit and latest concluded result (`none`,
`positive`, `no_eligible`, `negative`, or `failed`, with the existing failure
reason when failed), alongside the cache-owned current grade, requirement,
outcome, usable count, and retained proof class, source, validity and
applicability. An absent conclusion is distinct from an unattempted family;
a failed refresh does not relabel an older retained proof. If cache capture
fails, the entry record instead states `cache_snapshot=unknown` and retains
the boot status and attempt/conclusion facts. A terminated startup or a
listener bind failure does not attempt these records. Queue saturation or
encoding failure counts a whole record drop; an attempt is not a delivery
promise and does not change listener or admission decisions, the drain budget,
or the sink failure rule. This boot observation makes no endpoint certificate
or SNI claim.

For a serving-class authoritative reply that passes the name, generation and
minimum-assurance checks, the owner observes the current cache before the
candidate publication. A successful atomic positive, NXDOMAIN or NODATA cache
mutation is observed once immediately afterward, before schedule and incident
bookkeeping; one NXDOMAIN after-observation contains both families. Both
observations use the same actual monotonic publication instant, sampled at the
existing apply-time clock position after receipt and resolver-origin policy are
known, and its corresponding mounted owner-clock second. The before observation
may record an expired retained proof even if later preparation refuses the
candidate. Startup exchanges and pure probes, including corroboration, do not
run this observer. A rejected generation or minimum produces no observation.

A material observation attempts one `dns_assurance` record with `phase=change`
and the owned entry's next sequence. Current grade and retained proof class and
time validity remain separate: in particular, a retained Trusted proof becoming
time-invalid is material even if the current grade remains Trusted. Same-level
TTL countdown, address, generation, equivalent-resolver and transport-liveness
changes do not alone produce a record. The marker advances on observation and
the sequence advances before the enqueue attempt, including a full-queue drop;
there is no retry or delivery guarantee. Sequence values saturate at
`u64::MAX`, after which distinct attempts can share that value. A later
publication or transport error does not undo an enqueue attempt; the existing
bounded queue, displacement, stranded-record and sink rules still apply.

An observation that cannot obtain or validate its owner-bound cache or clock
facts does not become an unchanged result or change the publication decision.
It attempts an error-level `dns_assurance_fault` record with `secs`, entry
`ordinal`, `phase` (`before`, `after`, `expiry` or `incident`) and a closed `reason` token:
`name_out_of_range`, `binding_capacity`, `family_mismatch`,
`generation_exhausted`, `stale_generation`, `deadline_overflow`,
`evidence_inconsistent`, `insufficient_assurance`, `unseeded`,
`before_startup`, `clock_regressed` or `clock_mismatch`. This auxiliary fault
attempt has no assurance sequence and follows the existing whole-record drop
accounting. A `CacheError` returned by an incident eligible-binding lookup is unknown: it leaves the previous eligible state and incident counters unchanged, and attempts one `phase=incident` fault per affected name per reporting pass without retry. Independent window rotation is unchanged; the fault does not change admission, retry scheduling, established tunnels or serving. On the current route a successful schedule preparation validates
the fixed index and the later incident clear has no reachable schedule error.

After startup has seeded an entry's observation state, the serving owner also
observes it on each completed poll turn without requiring another DNS reply.
Before each poll attempt, it examines retained positive and negative evidence
deadlines for each seeded entry and family. It previews the existing marker's
material-change decision on a copy at the later of the current owner-clock
second and the candidate deadline; preview changes neither the real marker nor
the retained proof. A material future deadline is mapped from the mounted
owner origin and epoch with checked arithmetic. An overdue, not-yet-observed
material expiry selects an immediate wake, including when time crossed its
deadline between turns; an already-observed expiry alone does not repeatedly
select a zero wait. Known-unseeded entries are skipped by the regular fold.

The expiry wake joins the existing slot, DNS, log, refresh and shutdown waits
in the single poll. After the poll, SIGTERM is handled first and a fresh actual
owner `Instant` drives one regular observation fold. A retained Trusted proof
becoming time-invalid is observed even if current grade stays Trusted. Normal
observation of expiry, a whole-record drop or an ordinary observation fault
does not itself change policy or terminate serving. Actual proof expiry
prevents the next strong dial from using that proof even if the record is
dropped; it does not close an established tunnel.
The marker and saturating sequence advance before one bounded enqueue attempt,
including a drop, with no retry. A regular-observation fault instead attempts
the existing auxiliary `dns_assurance_fault` with `phase=expiry` and does not
replace a DNS publication or admission result.

If the expiry wake plan cannot be computed because of an internal owner-clock,
cache or checked deadline-conversion fault, the owner attempts a typed
`dns_assurance_fault` with `phase=expiry` and follows the existing serving-error
path to `EX_SOFTWARE` (70), rather than treating the failure as no deadline.
This fail-closed operational path is distinct from ordinary expiry and dropped
records. The existing hard stdout-sink failure rule remains `EX_IOERR` (74).

Each planning attempt scans at most 32 entries and 64 family deadline
candidates, with the existing bounded 16-attempt interrupted-poll allowance;
one completed turn's regular observation fold scans at most 32 entries and
captures at most 64 family snapshots. Candidate previews use the same marker
decision, including its bounded cache projections. Existing log limits remain
256 slots of 2 KiB and at most 16 fragments or 64 KiB per drain; no new queue,
timer framework, endpoint, or post-boot first-party allocation seam is added.

## Verification requirements

- **Protocol and DNS:** Verify TLS 1.3-only acceptance, TLS 1.2 fallback and ECH rejection, fragmented ClientHello handling, DNS response binding, CNAME provenance, startup resolution failure, bounded stale retention on refresh failure, negative-answer eviction, and obsolete-result isolation. Check refresh scheduling at 0, 1, 4, 5, 6, 29, 30, 31, 299, 300, 301, 899, 900, and 901 seconds and at the earliest supporting CNAME/address TTL. Check that the zero-TTL exception gives one second of freshness and no stale permission or proof, and that large received TTLs do not exceed the fixed cache cap. Verify capped retry backoff, independent A/AAAA recovery, continued retries after retirement, and automatic recovery from a validated positive answer. Check admission immediately before, at, and after retirement, including delayed timer processing and retries between connection attempts. Replace, evict, and retire entries between connection attempts; later attempts must use only current entries, and each family must stop at its current address count. Confirm failures and client activity cannot extend deadlines, published negatives bypass grace, and established tunnels are unaffected. Exercise malformed input and exact byte/count boundaries with focused tests: CONNECT head length, header lines and CRLF, and ClientHello first-record, handshake, extension/version and signature limits. Before serving qualification, run actual fuzz loops for CONNECT parsing, ClientHello inspection, DNS wire parsing and log-record encoding; scaffold-only harnesses do not count. Verify address eligibility with boundary vectors for every listed IPv4 and IPv6 range (first, last, and adjacent addresses), including `64:ff9b::a9fe:a9fe`, `::ffff:10.0.0.1`, `::10.0.0.1`, `2002:a9fe:a9fe::1`, and a Teredo address encoding a private IPv4 address; all must be rejected, while native global addresses on either side of each boundary must be accepted. Verify independent A/AAAA due times and retry state except on NXDOMAIN publication. Exercise simultaneous due entries, a timeout followed by service of another due entry, and repeated failures across the full allowlist. Confirm transport contention does not cause starvation, duplicate pending work, or extension of cache retirement deadlines.
- **TLS forwarding gate:** Deterministically exercise data, EOF, and reset observed before gate opening: after the `200`, between ClientHello fragments, after validation, and during partial upstream writes. Check both forwarding barriers, `WouldBlock`, spurious and combined readable/writable readiness, and gate opening before the next upstream read. Do not reject fast responses first observed after opening as early activity. Verify interoperability with TLS 1.3 endpoints for ordinary handshakes, fragmentation, HelloRetryRequest, and fatal alerts.
- **TLS length timing:** Withhold the remainder of a validly framed first record.
  For a declared handshake total of 16385 bytes, three handshake-header bytes
  still need more input; the fourth rejects with no further input.
  Repeat with a total of 16384: it still needs more input, without acceptance or
  forwarding. The outcome at each boundary must not depend on the TCP read splits.
- **Hybrid offer:** With the flag omitted or false, keep existing decisions
  unchanged. Reject non-boolean or per-entry flags at boot.
  With it true, check an exact hybrid-only offer and refusal of missing or
  mixed groups, missing, wrongly sized or mismatched shares, and the TLS
  `pre_shared_key` and `early_data` extensions. On denial, even with `notify`,
  the upstream peer must receive no bytes and the JA4 baseline must not change.
- **Lifecycle deadlines:** Check each timer's start, end, and reset events immediately before, at, and after expiry, including delayed timer handling and overlapping deadlines. Exercise connect retries clipped to setup, gate opening at expiry, idle resets by writes in either direction but not reads or readiness, and second EOF/SIGTERM without extension. Verify normal draining and deadline-forced closure with buffered bytes remaining.
- **DNS classification:** Exercise direct and complete CNAME positive answers, self-zone and explicitly declared cross-suffix targets, unrelated-zone rejection, and wrong-family records, eight-link acceptance, nine-link rejection, loops, conflicting CNAME targets, CNAME/address coexistence, and answer-section provenance. Check direct and CNAME-terminal NXDOMAIN/NODATA with AA both clear and set; NODATA requires a valid covering SOA and evicts only the queried type on publication. Reject malformed or contradictory negatives, ambiguous or non-covering SOAs, referrals, incomplete chains, empty NOERROR without SOA, and answer-section DNAME including synthesized CNAME responses. Verify SOA TTL/MINIMUM scheduling at the fixed bounds, immediate eviction despite positive stale grace, zero-cacheable-binding replacement, and no revival after negative TTL expiry or obsolete work. No classification may trigger CNAME follow-up or endpoint substitution; corroboration is the separate isolated incident probe. Test pointer loops, self and forward pointers, reserved label types, label and name length limits, RDLENGTH mismatches, trailing bytes, and QDCOUNT other than 1.
- **NXDOMAIN publication:** Seed both families for the same hostname on two
  ports, one `resolver_trusted` and one `delegated_dnssec`. A current SOA-less
  NXDOMAIN for the trusted ordinal evicts only its two bindings, backs off
  both refreshes and clears both exchange-failure incidents. The same reply
  to the strong ordinal's own query is `insufficient_assurance` even with
  AD=1: only the queried family's failure accounting advances; existing
  bindings and deadlines stand. Repeat with sufficient current proof and a
  covering SOA: both families of the queried ordinal are evicted and use the
  SOA-based refresh schedule. In each case advance just one family's current
  generation after query start, testing each family in turn: expect `Superseded`,
  not success or a counted failure. Check the next dial against the current
  cache; established tunnels keep their peers.
- **DNS observability:** Verify first-failure warnings, hourly per-ordinal error summaries, independent A/AAAA incident recovery except when published NXDOMAIN clears both for one ordinal, immediate no-eligible-binding notifications, no stale-use or per-type retirement notifications, and final partial-window summaries. Confirm published NODATA does not start an exchange-failure incident. Exercise tunnels established before an incident, multiple writes and both directions in one window, activity across window boundaries, closed and reused slots, stale admissions, and exact-once forwarded-byte accounting. Verify delayed and skipped reporting windows, counter saturation, log-drop accounting, and continued DNS/deadline progress when the log sink is stalled. Reporting must not extend authorization or alter retry scheduling.
- **Resource profile:** Verify the 16384-byte configuration boundary, the 128 MiB traffic-buffer allocation, bounded queues and timers, allocation-free operation, deadline enforcement, and preservation of buffered bytes across setup and relay. Use allocator instrumentation and dependency checks to verify that startup DNS resolution, serving, background refresh, logging, and shutdown honor the first-party zero-allocation invariant, its sole fresh-DoT exception, and the dependency-internal DoT record seam. Report process and kernel memory separately from the traffic-buffer budget.
- **Logging:** Verify queue and encoded-entry boundaries, escaped text, whole-record drops and accounting, threshold transitions, and one enqueue attempt per rejection. Verify that the per-name unresolved-name records and the final startup summary result fit the encoded-entry limit for valid configurations, including framing, with exactly one attempt per unresolved entry at its full untruncated name length and the summary's dropped-name count accounting for per-name records that could not be enqueued. Exercise partial writes, backpressure, and a stalled sink; enforce the sink work budget while tunnel I/O, DNS, and deadlines continue. Formatting and delivery must remain allocation-free.
- **Startup readiness:** Verify a missing allowance fails configuration validation, integer/type/range validation, zero requiring all ordinals to be usable, and every valid allowlist requiring at least one usable ordinal. An empty allowlist must fail configuration validation before DNS queries or listener creation. Exercise all-ready early startup, exact-allowance degraded startup at the deadline, allowance-exceeded exit with status 75, configuration failure with status 78, not-yet-attempted entries, an ordinal unresolved after published NXDOMAIN counting against the allowance, eviction before readiness, and independent A/AAAA outcomes. Check responses immediately before, at, and after the 90-second deadline, delayed timer delivery, DNS TCP establishment inside the exchange budget, cancellation and obsolete-work isolation, and no extension from progress or retries. Verify degraded-result diagnostics, serving-mode incident/window handover, `502` for unavailable entries, automatic background recovery, and that DNS post-decision probes do not stand in for upstream endpoint reachability checks. Verify that failures across multiple entries and record types produce exactly one startup warning enqueue attempt, while preserving independent incident state and latest reasons. Confirm that serving begins without replaying suppressed warnings and that subsequent new incidents receive normal per-type warnings. Runtime loss of a binding must not reapply the startup allowance or enable permissive fallback.
- **Deployment confinement:** Demonstrate successful approved third-party calls through the private proxy endpoint and rejection of unapproved CONNECT hostnames. From the application runtime, verify direct connections to approved and unapproved third-party addresses are denied, including IPv4, IPv6 where available, alternate HTTPS ports, UDP/QUIC, private routes, provider-managed paths, and alternate proxies or relays. Exercise clients that ignore proxy settings, proxy-bypass configuration, and proxy unavailability; none may obtain direct egress. Confirm the workload cannot alter proxy or confinement controls, unauthorized sources cannot reach the listener, and clients retain upstream certificate verification. Repeat these checks when networking, client libraries, or permitted dependencies change; this is deployment verification, not a property Alumina can establish internally.
- **Initial deployment:** Demonstrate TCP DNS resolution and end-to-end CONNECT ingress on the selected Cloud Run worker-pool deployment. Qualify complete direct, CNAME, and negative recursive responses for the intended third-party allowlist against the configured resolver, including original CONNECT/SNI preservation. Measure network startup delays against the fixed 90-second DNS budget; verify the chosen allowance and operator-controlled restart policy without automatic timeout extensions. Demonstrate an operator-owned CONNECT plus authenticated TLS check through Alumina for deployment reachability assurance. Compatibility failure requires an explicit deployment or design revision, never automatic protocol or resolver fallback; add bounded follow-up queries only through an explicit revision justified by observed necessary compatibility gaps.
- **Runtime surface and deployment prerequisites:** Verify that startup fails as root, with nonempty effective, permitted, or ambient capability sets, or without `no_new_privs`. Verify that the running process has exactly one listening socket and no other inbound interface. Verify that SIGTERM performs bounded shutdown and that catchable administrative signals cannot reload configuration or change policy. Verify that the image contains only the specified files.
- **Performance:** Measure aggregate forwarded payload bytes once, not once on read and again on write. Benchmark 1-10 Gbps bursts where CPU and network capacity permit, and report burst duration, concurrency, payload sizes, CPU utilization, queueing, and sustained throughput separately. Include slow-peer backpressure and verify DNS and deadline progress under load. These targets and deployment behaviors are unverified until measured.
- **Resolver state:** Verify active transport-peer matching, TLS 1.3-only
  negotiation, wrong pin/name and empty-root refusals, validity-window
  observation without pin rejection, and mixed-trust configuration rejection.
  Verify the third-failure relocation, five-resolver exchange budget, three
  consecutive primary successes, failed-probe reset, warm reuse, and the
  exact idle, residual-budget and peer-EOS decision-table conditions,
  including retained plain TCP eligibility without `DoT` idle retirement.
  Exercise sweep selection and restore, and opposite probe/cache answers;
  neither a sweep nor a corroboration may change name authorization state.
- **DoT qualification:** Use hermetic loopback fixtures, not a public resolver.
  Publish A and AAAA for both names in a two-name fixture on one accepted
  connection. Verify completed TLS before DNS send, then receive. In separate
  wrong-pin, SAN-mismatch and empty-root fixtures, count four failed exchanges
  with no publications or A/AAAA bindings. Test fatal `protocol_version` alert
  refusal on both trust paths; this alert is a stand-in, not a TLS 1.2 handshake.
  Verify successful publication with a TLS 1.3-only loopback peer. For both
  pre-response TCP FIN and authenticated `close_notify` while TCP remains
  open, with sufficient residual budget, verify one redial of the same
  exchange under its original deadline, unchanged failure accounting before
  publication, and successful publication. Verify prompt counted failure
  before the deadline for a fresh transport, less than one second of residual
  budget, a second EOS, an observed reply octet, and a probe, with probe
  accounting preserved.
- **DNS assurance:** Verify required per-entry tokens and strict-pin/recursive
  policy prerequisites, origin and AD distinctions, TTL and proof expiry
  boundaries, generation-before-assurance checks, and atomic refusals.
  For a query starting at second 100, a positive received at 102 with
  supporting TTLs 30 and 10 has proof on `[100,110)` and address freshness
  until 112. At 110 a strong dial cannot use that proof, even if the expiry
  observation was lost. With two ports on one name and only one usable at
  the startup deadline, allowance one gives `usable=1`, `unresolved=1`, one
  `startup_name` attempt, and two boot `dns_assurance` attempts.
  Check admission at startup and every actual dial or retry without tearing
  down established tunnels. Check boot, before/after, idle expiry, observer
  and wake-planning faults, and sequence advancement on failed enqueue.
  Exercise sustained negatives and all single-shot corroboration outcomes.
- **Tripwires and monitor:** Verify first-slot action selection, exact cause
  accounting, class-window boundaries, legal action/scope combinations, and
  the sticky, bounded closure semantics. Check canonical JA4 vectors, seeding
  once, second distinct and unchanged inputs, capacity-independent decisions,
  `ignore`, the value/peer pair and loss bitmap. Verify exact monitor grammar,
  saturation, queue priority including an in-flight front, detail loss units,
  worst-case record fit at 2048 bytes, hard sink failure versus backpressure,
  and shutdown exit precedence.

Focused release regressions include
`src/dns/wire/tests.rs::from_allowlist_fails_stop_on_suffix_slot_overflow`,
`src/dns/cache/tests.rs::zero_ttl_entry_never_served_stale`,
`src/dns/transport/tests.rs::stale_generation_is_refused_at_apply`,
`src/dns/transport/tests.rs::probe_exchange_publishes_no_name_authorization_state`,
`src/runtime/reactor/tests.rs::ja4_second_distinct_fingerprint_selects_configured_action`,
and `src/log/tests.rs::logging_worst_case_record_per_kind_fits_the_slot_with_margin`.

## Open TODO — deferred intakes and architecture work

The original intakes were authorized 2026-10-31; the hybrid DoT intake is a
v0.2.0 work item. This section is a work list, not a behavioural clause: it amends no
rule above and nothing in it is implemented. Each item names the seam it must land in and the
decision that has to be taken before it can.

### Trust-anchor intake (required before unpinned DoT is usable)

Unpinned DoT fails against the empty root store. Before it can provide a
working resolver, review the candidate trust-anchor bundle, provenance and
update cadence, and define the chain and hostname verification contract.
Strictly pinned entries keep their existing validation. A leaf key can rotate
on the resolver operator's schedule. If an operator retains an inert unpinned
placeholder, place it last so it does not spend the startup budget ahead of
usable resolvers. This is placement guidance, not a parser rejection or a
working fallback.

### Hybrid DoT provider intake

Alumina is the TLS client for DoT, so it can enforce a **negotiated** group
here, unlike in a tunnel. The approved rustls `ring` provider has no
`X25519MLKEM768`. Before introducing a resolver mode, review the candidate
provider and its build dependencies **before execution**; demonstrate static
linkage, fixed resource and deadline bounds, and allocation behavior through
fresh setup, reuse, retirement and shutdown.

Qualification requires a real TLS 1.3 exchange restricted to `X25519MLKEM768`,
checking the negotiated group and peer identity before sending DNS bytes.
Prove classical-only resolvers fail without an ordinary TLS, PSK-only,
early-data, or plaintext fallback, also on retry, relocation and probe paths.
Keep existing pin/name/signature and DNS assurance checks. A preference or
an advertised group is not sufficient. No provider, switch, or new trust
anchor is adopted by this intake.

### Tarpit

Tarpit remains `Connection`-scope, post-gate, byte-preserving time-only pacing with a separate
per-connection credit counter, an integer bytes-per-second rate plus an explicit `Unlimited`
variant, and no simulated packet or byte loss (§Tarpit (deferred)). It cannot be implemented
until the trigger catalog admits a genuine establishment-allowed predicate — no current
failure class can bind to it without widening a mandatory-denial class — so configuration
that selects `Tarpit` continues to be rejected with the explicit deferred-status diagnostic.

### Control → tripwire → action architecture and metrics

The [per-control schema](#keyed-configuration-schema) defines the current
control vocabulary and scope rules. Before further controls or actions are admitted, the control → tripwire →
action pipeline needs one designed mapping: which control key raises which tripwire class, how
first-slot attribution and precedence resolve, where aggregation and implicit Notify scopes
attach, and how a control is added without re-deriving the rest. It also needs a metrics
surface over that pipeline. There is no metrics surface today — the bounded stdout log (the
monitor summary plus `monitor_domain`/capture batches) is the only fact channel, and it is
lossy by construction on detail overflow.

### Durable events integration with `corundum`

The proxy's facts are emitted only to the bounded stdout log. Its manager, `corundum`
(https://github.com/acje/corundum — the managed-Alumina supervisor: signed image and config
over NATS, warming standby, atomic host-level port swap, per-proxy metrics), carries **core
NATS only** and lists JetStream or any NATS server-side feature as a non-goal (the corundum
byte-canonical specification, §2 Goals and non-goals, §7 Wire format). A durable events integration
therefore needs an explicit decision rather than an assumption: an event schema for proxy
lifecycle (startup, promotion, refusal) and for tripwire/action facts, a delivery guarantee
that survives process and host restart, and the anchor for durability (a store owned by the
manager, or a server-side feature corundum does not currently admit). The bounded stdout log
stays the local diagnostic fallback; durability is additive and never a replacement for the
fixed log slot.
