//! The actual serving event loop: real mio sockets driving the retained
//! [`crate::runtime::storage::ServeStorage`] boundary and the pure two-barrier gate.
//!
//! The loop owns each accepted socket, parses the CONNECT head with a
//! boot-fixed parser fed incrementally (new bytes only), asks the retained
//! worker for the one decision over its own clock and the accept-owned slot
//! deadline, writes the canonical fixed refusal bodies for every
//! non-authorizing phase, and on an authorized [`AdmissionVerdict::Peer`] dials
//! the decided eligible destination, sends the fixed `200 Connection
//! established` response to the client, validates the client TLS `ClientHello`
//! against the approved hostname before forwarding, then relays in both
//! directions through bounded per-direction pending buffers without dropping
//! bytes or allocating per event.
//!
//! Barrier A (client->upstream) stays closed until the complete `ClientHello`
//! passes [`crate::inspection::client_hello::validate`] against the approved CONNECT
//! hostname; the gate opens in the same successful write that crosses the
//! validated hello end. Barrier B (upstream->client) stays closed until the
//! gate opens; any actual upstream data/EOF/reset observed pre-open
//! terminates the setup ([`crate::runtime::gate::Activity`]). A setup
//! graduates to established work the moment its gate opens, releasing a
//! pending seat; absolute setup deadlines are enforced by the poll timeout and
//! an expiry sweep (504).
//!
//! Host tests cover the refusal paths end to end with real sockets
//! (400/403/502/503/504 + release-once + slot reuse + edge drain). The
//! dial/hello/relay path is unit-tested in-process, and its socket behaviour
//! remains a native-Linux production obligation, not a host claim. The slot
//! token carries a generation so events for a reused slot index are dropped,
//! never misdirected.

use std::io;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
#[cfg(test)]
use std::rc::Rc;
use std::time::{Duration, Instant};

use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Registry, Token};

use signal_hook::consts::SIGTERM;

use crate::config::ALLOWLIST_MAX;
use crate::dns::cache::{EntryState, Family, MAX_ADDRESSES};
use crate::dns::transport::StartupDnsError;
use crate::eligibility::NumericAddr;
use crate::enforcement::action::{DomainOrdinal, FirstIllegalLatch, PerFqdnControl, Scope};
use crate::enforcement::monitor::{CapturedDetail, CapturedFact, SlotCapture};
use crate::enforcement::policy::{AnyIllegalCause, Effect, UnknownReason, Violation};
use crate::inspection::client_hello::{
    self, ClientHelloInspector, HelloParseStep, HelloRejectReason,
};
use crate::inspection::connect::{
    ConnectHeadReason, ConnectParseStep, ConnectParser, ConnectRequest,
};
use crate::log::{ActivityKind, RejectReason};
use crate::names::hostname::ApprovedHostname;
use crate::runtime::gate::{Activity, ForwardingGate, UpstreamWrite, ValidatedHello};
use crate::runtime::storage::ServeStorage;
use crate::runtime::tunnel::{
    AdmissionVerdict, Deadline, DecideError, MAX_TUNNELS, SlotIndex, TunnelIndex,
};

mod policy;
mod reject;
mod startup;

use self::policy::Refusal;

/// The listener registration token.
const LISTENER: Token = Token(0);

/// Boot-fixed per-slot client->upstream byte store: the CONNECT head plus any
/// coalesced tunnel bytes up to the `ClientHello` inspection cap, reused as a
/// recycling relay pending buffer. Allocated once before the postboot phase and
/// reused across connections. The mandated directional profile is two 128 KiB
/// buffers per tunnel (§Initial resource profile): 512 slots x 256 KiB =
/// 128 MiB traffic storage, not total RSS.
const HOLD_CAP: usize = crate::inventory::BUFFER_BYTES;

/// Boot-fixed per-slot upstream->client pending store (relay bytes and
/// canonical response/refusal bodies), bounded at the 128 KiB direction cap.
const DOWN_CAP: usize = crate::inventory::BUFFER_BYTES;

/// Idle deadline for an established tunnel once the gate has opened, reset on
/// every successful tunnel-byte write (§Lifecycle). Readiness alone
/// never extends it.
const IDLE_SECS: Duration = Duration::from_secs(300);

/// The first orderly EOF starts a drain deadline that is never reset
/// (§Lifecycle); the slot closes at both-EOF-drained or here.
const DRAIN_SECS: Duration = Duration::from_secs(5);

/// The fixed shutdown grace from the first observed SIGTERM: establish-alone
/// drains close their tunnels under this deadline, forced closure after is a
/// failure (§Lifecycle).
const SHUTDOWN_GRACE: Duration = Duration::from_secs(8);

/// Bounded re-arm backoff after a transient accept failure (e.g. EMFILE).
/// No canonical capacity number is invented; this only stops a hot re-arm loop
/// (xz3f N6 factual note).
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The canonical complete-visit I/O budget (§Architecture): at
/// most 64 KiB of I/O or 16 I/O operations per connection visit, whichever
/// comes first, combined across both directions and every arm of one visit.
/// A `WouldBlock` or spurious-readiness attempt counts as an I/O operation
/// so a stalled arm still consumes budget.
const VISIT_OPS: u16 = 16;
const VISIT_BYTES: u32 = 64 * 1024;

/// Timers rejoin the turn after at most this many ready-slot visits or I/O
/// operations within one poll dispatch (§Architecture), so an
/// over-long batch cannot delay an expired deadline past this bound.
const TIMER_RECHECK_EVERY: usize = 256;

/// The fixed event-buffer capacity: the poll batch is a bounded 1024-event
/// snapshot, preallocated at boot and reused across iterations. Per-batch slot
/// dedup (one complete visit per connection per batch) means the visit budget,
/// not this cap, bounds a slot's turn (§Architecture).
const POLL_EVENTS_CAP: usize = 1024;

/// The coarse direct-into-slab read chunk: a single read spans up to 32 KiB
/// straight into the retained 128 KiB directional slab, amortizing
/// epoll/read syscall density without a stack bounce buffer. The complete-visit
/// budget still bounds the total.
const READ_CHUNK: usize = 32 * 1024;

/// The minimum free slab room below which a slot refuses rather than
/// attempting another coarse read; equal to the legacy 4 KiB chunk, so the
/// refusal thresholds keep their exact behaviour.
const MIN_BUF_ROOM: usize = 4096;

/// Read probe chunk for the pre-open upstream activity classification: only
/// needs to fetch any byte to tell activity from EOF/reset, and stays small so
/// no unused slab space is touched on a probe.
const CHUNK: usize = 4096;

/// Client sockets occupy tokens `1..=MAX_TUNNELS`; each upstream socket uses a
/// disjoint token at `UPSTREAM_BASE + index` so no two registrations collide.
const UPSTREAM_BASE: usize = MAX_TUNNELS + 1;

/// The external DNS refresh source token: the first local id past the
/// listener (0), client (`1..=MAX_TUNNELS`) and upstream (`UPSTREAM_BASE..`)
/// ranges, so a single poll carrying the attached DNS transport can never
/// collide with a connection token. Dispatched as a benign readiness flag,
/// never a slot.
const DNS_LOCAL: usize = UPSTREAM_BASE + MAX_TUNNELS;

/// The SIGTERM self-pipe source token: the next free local id after the DNS
/// source, dispatched as a benign readiness flag that wakes the single poll
/// so a handler-only route could never start the shutdown grace on an idle
/// loop.
const SIGNAL_LOCAL: usize = DNS_LOCAL + 1;

/// Token layout: low 11 bits = local id (`1..=MAX_TUNNELS` client,
/// `UPSTREAM_BASE..` upstream, 0 = listener), high bits = slot generation so a
/// stale event for a reused slot index is dropped before touching a socket.
/// The local id space also carries the reserved readiness sources `DNS_LOCAL`
/// and `SIGNAL_LOCAL`, both below `LOCAL_MASK`.
const LOCAL_MASK: usize = 0x7ff;
const GEN_SHIFT: u32 = 11;
const _: () = assert!(
    SIGNAL_LOCAL <= LOCAL_MASK,
    "the reserved signal source must fit the local-id mask"
);

/// The token's generation field width: every bit above the local-id space,
/// derived once from the layout (`usize::BITS - GEN_SHIFT` — 53 bits on
/// 64-bit, 21 bits on 32-bit), so the stored counter and the packed field can
/// never disagree about their width.
const GEN_BITS: u32 = usize::BITS - GEN_SHIFT;

/// The low-bit mask of a `bits`-wide generation field, in the stored
/// counter's `u64`. The `>= u64::BITS` arm keeps the mask total in const code.
const fn generation_mask(bits: u32) -> u64 {
    if bits >= u64::BITS {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// The canonical stored-generation range. The counter is masked to the field
/// at its single increment site, so a live `slot_gen` is always exactly what
/// the token's generation field can carry back.
const GEN_FIELD_MASK: u64 = generation_mask(GEN_BITS);

/// The owner's shutdown phase. `Serving` is ordinary operation; once the
/// first SIGTERM is observed the owner stops admission, closes pending
/// setups, cancels the retained DNS transport and drains established tunnels
/// under the fixed monotonic [`SHUTDOWN_GRACE`] from that first observation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shutdown {
    Serving,
    Draining { deadline: Instant },
}

/// The typed process exit decision once shutdown settles: a clean drain of
/// every established tunnel exits 0; a deadline-forced closure of remaining
/// sockets is a failure and exits `EX_SOFTWARE` (70; §Lifecycle).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ShutdownExit {
    Drained,
    Forced,
}

impl ShutdownExit {
    pub(crate) const fn code(self) -> i32 {
        match self {
            ShutdownExit::Drained => 0,
            ShutdownExit::Forced => 70,
        }
    }

    /// The typed drain outcome carried by the single shutdown record, so a
    /// deadline-forced closure is never silently lost to the exit that follows.
    pub(crate) const fn status(self) -> crate::log::ShutdownStatus {
        match self {
            ShutdownExit::Drained => crate::log::ShutdownStatus::Drained,
            ShutdownExit::Forced => crate::log::ShutdownStatus::Forced,
        }
    }
}

const BODY_200: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const BODY_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 12\r\n\r\nno capacity\n";

/// Capacity of the test-only accept-fault queue (see
/// [`ServingLoop::inject_accept_fault`]); fixed so the seam never allocates.
#[cfg(test)]
const ACCEPT_FAULT_TEST_CAP: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ReadOutcome {
    Activity(Activity),
    Wait,
    Retry,
    Failed,
}

/// The accept loop's response to one non-`WouldBlock` accept error.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AcceptFault {
    /// The failed accept belonged to one connection (interrupted, aborted,
    /// reset while it was being accepted): the listener itself is healthy, so
    /// drop that connection and keep accepting. Pausing here would let a
    /// reachable peer convert one aborted connection into a global admission
    /// throttle.
    Drain,
    /// The listener could not accept for a resource reason (fd, memory or
    /// queue exhaustion): arm the bounded accept backoff and stop accepting
    /// until it elapses, so the failure is retried on a backed-off cadence.
    Pause,
}

/// Classifies one non-`WouldBlock` accept error by scope. Only the three
/// connection-scoped kinds are drained; every other kind is treated as a
/// listener/resource failure and paused. `WouldBlock` never reaches here: it is
/// the accept loop's ordinary termination and arms nothing.
const fn accept_fault(kind: io::ErrorKind) -> AcceptFault {
    match kind {
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset => AcceptFault::Drain,
        _ => AcceptFault::Pause,
    }
}

fn classify_read(result: &io::Result<usize>) -> ReadOutcome {
    match *result {
        Ok(0) => ReadOutcome::Activity(Activity::Eof),
        Ok(_) => ReadOutcome::Activity(Activity::Data),
        Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => ReadOutcome::Wait,
        Err(ref err) if err.kind() == io::ErrorKind::Interrupted => ReadOutcome::Retry,
        Err(ref err) if err.kind() == io::ErrorKind::ConnectionReset => {
            ReadOutcome::Activity(Activity::Reset)
        }
        Err(_) => ReadOutcome::Failed,
    }
}

/// The single expiry comparison for a slot-held absolute deadline held as a
/// plain instant: exactly [`Deadline::is_expired`]'s `deadline <= now`, so a
/// protected transition can re-check a deadline before it is consumed or
/// replaced and an elapsed window keeps its authority.
fn deadline_passed(deadline: Option<Instant>, now: Instant) -> bool {
    deadline.is_some_and(|d| now >= d)
}

/// The complete-visit I/O budget of one connection: how much read+write work
/// that visit has performed, so every arm of the visit resolves into one
/// shared counter against the canonical 16-op/64 KiB bound
/// (§Architecture). `Idle` between
/// dispatches and for non-connection events, so deadline sweeps and direct
/// test calls are never accidentally budgeted against a stale visit. One
/// connection is one visit per poll batch: both of its readiness tokens merge
/// into a single `Live` budget, sealed and counted once when a
/// different slot begins its visit or the batch ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum VisitState {
    Idle,
    Live { slot: usize, ops: u16, bytes: u32 },
}

impl VisitState {
    const fn idle() -> VisitState {
        VisitState::Idle
    }

    const fn live(slot: usize) -> VisitState {
        VisitState::Live {
            slot,
            ops: 0,
            bytes: 0,
        }
    }

    const fn exhausted(self) -> bool {
        match self {
            VisitState::Live { ops, bytes, .. } => ops >= VISIT_OPS || bytes >= VISIT_BYTES,
            VisitState::Idle => false,
        }
    }

    #[cfg(test)]
    const fn ops(self) -> u16 {
        match self {
            VisitState::Live { ops, .. } => ops,
            VisitState::Idle => 0,
        }
    }

    /// Records one attempted read/write syscall and the bytes it committed
    /// (0 for WouldBlock/Interrupted/failure, whose attempts still count as
    /// I/O operations). Saturates so the budget can never wrap; the byte
    /// counter is carried as `u32` via a checked cast (`io_room` already keeps
    /// a single syscall within 64 KiB, so this never clamps in practice).
    fn note(self, attempted: usize) -> VisitState {
        let bytes = u32::try_from(attempted).unwrap_or(u32::MAX);
        match self {
            VisitState::Live {
                slot,
                ops,
                bytes: acc,
            } => VisitState::Live {
                slot,
                ops: ops.saturating_add(1),
                bytes: acc.saturating_add(bytes),
            },
            VisitState::Idle => VisitState::Idle,
        }
    }
}

/// Counter of ready-slot visits and I/O operations since the last timer
/// recheck, so `expire_sweep` can rejoin the turn after at most
/// [`TIMER_RECHECK_EVERY`] units of work (§Architecture), even
/// when dispatch stays hot. The recheck is decided *before* dispatching the
/// visit that would cross the bound (one visit may add `1 + VISIT_OPS`
/// units), so no threshold overshoot lands before the sweep.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct BatchProgress {
    work_since_recheck: u16,
}

impl BatchProgress {
    /// Pre-dispatch bound: the next visit would add at most
    /// `1 + VISIT_OPS` units, so the recheck is due the moment those units
    /// would carry cumulative work past [`TIMER_RECHECK_EVERY`]. Checked
    /// *before* dispatching, so the sweep never lands after work has already
    /// crossed 256.
    const fn due(self) -> bool {
        self.work_since_recheck as usize + 1 + VISIT_OPS as usize > TIMER_RECHECK_EVERY
    }

    /// Notes one ready-slot visit plus its I/O operations (saturating, so the
    /// count can never wrap).
    const fn accrue(&mut self, ops: u16) {
        self.work_since_recheck = self
            .work_since_recheck
            .saturating_add(1)
            .saturating_add(ops);
    }
}

/// The outcome of one nonblocking write attempt, kept distinct from the visit
/// bookkeeping so the byte-cursor advance, the idle reset, and the op note are
/// each applied exactly once per syscall.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WriteOutcome {
    Wrote(usize),
    Wait,
    Failed,
    None,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ConnectState {
    Connected,
    Pending,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotStage {
    Idle,
    ReadingConnect,
    RunningDecision,
    Dialing,
    SendingConnected,
    ValidatingHello,
    WritingHello,
    Relay,
    Refusing(&'static [u8]),
    Closing,
}

/// Per-direction orderly-EOF state for the relay/drain phase. A source side
/// reaches `Eof` when its orderly FIN is observed; the sink half-close
/// (write) is sent only once that direction's accepted bytes have fully
/// drained, so the typed state can never claim a half-close while the
/// opposite direction still has pending accepted bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SideEof {
    Open,
    Eof { half_closed: bool },
}

/// Directional end-of-stream progress in the relay phase: `up` is the
/// client->upstream flow, `down` the upstream->client flow. Encoding the two
/// directions as distinct states makes illegal combinations (e.g. a client
/// FIN treated as whole-slot destruction) unrepresentable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct DirectionalEof {
    up: SideEof,
    down: SideEof,
}

impl DirectionalEof {
    const fn relay() -> DirectionalEof {
        DirectionalEof {
            up: SideEof::Open,
            down: SideEof::Open,
        }
    }
}

/// Consolidates one poll batch's per-slot readiness flags into a single
/// Copy value. Kept as named booleans (rather than a packed bitfield) so the
/// hot poll path stays auditable one flag at a time; refactoring to a bitfield
/// would be a behavior-sensitive performance change out of scope for a lint pass.
#[expect(
    clippy::struct_excessive_bools,
    reason = "per-slot readiness flag register joins one poll batch into a Copy value; named booleans keep the hot path auditable, a bitfield refactor is behavior-sensitive and out of scope"
)]
#[derive(Clone, Copy, Default)]
struct Readiness {
    readable: bool,
    writable: bool,
    error: bool,
    read_closed: bool,
    write_closed: bool,
}

impl Readiness {
    /// Merges two readiness observations of the same socket in one poll batch:
    /// the union of the two, so a readable and a writable token for a slot
    /// coalesce into one contiguous visit arm without losing either interest.
    const fn merge(self, other: Readiness) -> Readiness {
        Readiness {
            readable: self.readable || other.readable,
            writable: self.writable || other.writable,
            error: self.error || other.error,
            read_closed: self.read_closed || other.read_closed,
            write_closed: self.write_closed || other.write_closed,
        }
    }
}

#[cfg(test)]
impl Readiness {
    const fn none() -> Readiness {
        Readiness {
            readable: false,
            writable: false,
            error: false,
            read_closed: false,
            write_closed: false,
        }
    }
}

/// One slot's merged readiness inside a poll batch, in first-arrival order.
#[derive(Clone, Copy)]
struct SlotCoalesce {
    /// First-arrival order across slots; `u32::MAX` marks an unseen slot.
    order: u32,
    /// The index of the next slot in the first-arrival dispatch chain;
    /// [`CoalescedBatch::NONE`] marks the chain tail. Each freshly folded slot
    /// is appended exactly once, so the Pass 2 chain walk selects the same
    /// slot the O(`MAX_TUNNELS`) min-scan did, in O(1) per pop.
    next: usize,
    /// The slot generation recorded when the slot was first folded in this
    /// batch, so a mid-batch reuse (via `accept_all` between two tokens for
    /// the same index) drops the stale-generation token.
    slot_gen: u64,
    /// Whether the first token folded for this slot was the client arm; the
    /// directions of a single-slot batch dispatch in first-arrival order.
    client_first: bool,
    client: Option<Readiness>,
    upstream: Option<Readiness>,
}

impl SlotCoalesce {
    const UNSEEN: u32 = u32::MAX;

    const fn unseen() -> SlotCoalesce {
        SlotCoalesce {
            order: Self::UNSEEN,
            next: CoalescedBatch::NONE,
            slot_gen: 0,
            client_first: false,
            client: None,
            upstream: None,
        }
    }

    const fn seen(&self) -> bool {
        self.order != Self::UNSEEN
    }
}

/// The stack-allocated, zero-heap two-pass coalescer: Pass 1 folds every
/// `(Token, Readiness)` in a poll batch into per-slot merged readiness in
/// first-arrival order (a slot's client and upstream tokens merge even when
/// other slots' tokens interleave), and Pass 2 re-dispatches each slot
/// contiguously within one visit — no false `!live_here` reschedules and no
/// wasted `epoll_ctl(EPOLL_CTL_MOD)` re-arms. Pass 1 additionally chains every
/// freshly seen slot in arrival order, and Pass 2 pops the chain head, so the
/// dispatch order is identical to the list-selection it replaces but costs
/// O(seen) total instead of O(seen * `MAX_TUNNELS`) min-scans.
#[derive(Clone, Copy)]
struct CoalescedBatch {
    slots: [SlotCoalesce; MAX_TUNNELS],
    /// Total freshly folded slots in this batch (also the order counter).
    seen: usize,
    /// The first un-dispatched slot index in the arrival-order chain;
    /// [`CoalescedBatch::NONE`] once every seen slot is consumed.
    head: usize,
    /// The most recently appended slot index in the arrival-order chain;
    /// [`CoalescedBatch::NONE`] while the chain is empty.
    tail: usize,
}

impl CoalescedBatch {
    const NONE: usize = usize::MAX;

    const fn new() -> CoalescedBatch {
        CoalescedBatch {
            slots: [SlotCoalesce::unseen(); MAX_TUNNELS],
            seen: 0,
            head: Self::NONE,
            tail: Self::NONE,
        }
    }

    /// Folds one validated `(Token, Readiness)` into the batch: the first
    /// folded token for a slot records its arrival order, slot generation, and
    /// client-first direction, then appends the slot to the arrival-order
    /// chain exactly once. Every later token for the same slot and generation
    /// merges readiness without re-chaining; a token folded at a different
    /// generation (a mid-batch slot reuse) is dropped.
    #[expect(
        clippy::expect_used,
        reason = "coalesced sequential order is bounded by MAX_TUNNELS=512, which fits u32"
    )]
    fn fold(&mut self, index: usize, event_gen: u64, upstream: bool, ready: Readiness) {
        let acc = &mut self.slots[index];
        if acc.seen() && acc.slot_gen != event_gen {
            return;
        }
        let fresh = !acc.seen();
        if fresh {
            acc.order = u32::try_from(self.seen).expect("coalesced order fits u32");
            acc.slot_gen = event_gen;
            acc.client_first = !upstream;
        }
        if upstream {
            acc.upstream = Some(acc.upstream.map_or(ready, |prior| prior.merge(ready)));
        } else {
            acc.client = Some(acc.client.map_or(ready, |prior| prior.merge(ready)));
        }
        if fresh {
            if self.tail == Self::NONE {
                self.head = index;
            } else {
                self.slots[self.tail].next = index;
            }
            self.tail = index;
            self.seen += 1;
        }
    }

    /// The index of the next slot to dispatch: the head of the arrival-order
    /// chain, i.e. the seen slot with the earliest first-arrival order (`None`
    /// when every seen slot is consumed). Pops in O(1); the popped slot is
    /// marked unseen again, exactly as the former min-scan did, so a fresh
    /// batch never re-dispatches a consumed slot.
    const fn next(&mut self) -> Option<usize> {
        if self.head == Self::NONE {
            return None;
        }
        let index = self.head;
        self.head = self.slots[index].next;
        self.slots[index].order = SlotCoalesce::UNSEEN;
        if self.head == Self::NONE {
            self.tail = Self::NONE;
        }
        Some(index)
    }
}

/// One JA4 baseline slot: the full 36-byte JA4 fingerprint. An empty slot
/// carries `ja4 == [0; 36]` (JA4 fingerprints are ASCII and never all-zero),
/// the empty-set sentinel.
#[derive(Clone, Copy, Debug)]
struct Ja4BaselineEntry {
    ja4: [u8; 36],
}

/// The outcome of a JA4 baseline record attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BaselineOutcome {
    /// The row was empty: this is the ordinal's first distinct fingerprint, a
    /// seeding event.
    Seed,
    /// The value is new to a non-empty row and fits: a change signal.
    Changed,
    /// The JA4 was already in the ordinal's set (any peer address).
    Unchanged,
    /// The ordinal's `MAX_ADDRESSES`-entry set is full; the add is suppressed
    /// and the overflow is counted as a change signal.
    Overflow,
}

/// Fixed 512-entry JA4 baseline table: `ALLOWLIST_MAX` ordinals by
/// `MAX_ADDRESSES` set entries, allocated once at boot and never grown, so the
/// whole baseline path is zero-heap. Each ordinal holds up to 16 distinct
/// observed JA4 strings, filled in observation order and never overwritten;
/// the table is reset on restart (a boot-time value).
#[derive(Clone, Copy, Debug)]
struct Ja4BaselineTable {
    entries: [[Ja4BaselineEntry; MAX_ADDRESSES]; ALLOWLIST_MAX],
}

impl Ja4BaselineTable {
    #[expect(
        clippy::large_stack_arrays,
        reason = "boot-fixed 512-entry JA4 baseline table; no runtime heap"
    )]
    const fn new() -> Ja4BaselineTable {
        Ja4BaselineTable {
            entries: [[Ja4BaselineEntry { ja4: [0; 36] }; MAX_ADDRESSES]; ALLOWLIST_MAX],
        }
    }

    /// Records an observed JA4 for an ordinal's set, returning the baseline
    /// outcome. A JA4 already in the set is `Unchanged` regardless of peer
    /// address. A new JA4 in an empty row is that ordinal's single `Seed`; a
    /// new JA4 in a non-empty row that still fits is `Changed`. A full set
    /// drops the add as `Overflow`; the fixed table never grows.
    fn record(&mut self, ordinal: DomainOrdinal, ja4: [u8; 36]) -> BaselineOutcome {
        let row = &mut self.entries[ordinal.get()];
        let mut empty = true;
        for entry in row.iter() {
            if entry.ja4 == ja4 {
                return BaselineOutcome::Unchanged;
            }
            if entry.ja4 != [0; 36] {
                empty = false;
            }
        }
        for entry in row.iter_mut() {
            if entry.ja4 == [0; 36] {
                *entry = Ja4BaselineEntry { ja4 };
                return if empty {
                    BaselineOutcome::Seed
                } else {
                    BaselineOutcome::Changed
                };
            }
        }
        BaselineOutcome::Overflow
    }
}

/// The per-slot serving workspace: the byte stores come from the boot-owned
/// traffic store (transferred in by value), and the parser, inspector, gate,
/// and cursors live here. Nothing per event is allocated, and every direction's
/// pending bytes are conserved with explicit cursors.
struct SlotWorkspace {
    handle: Option<SlotIndex>,
    tunnel: Option<TunnelIndex>,
    slot_gen: u64,
    /// The batch generation in which this slot last began its single complete
    /// visit: a later token for the same slot in the
    /// same batch merges or re-arms instead of opening a second visit.
    batch_seen: u64,
    client: Option<TcpStream>,
    upstream: Option<TcpStream>,
    parser: ConnectParser,
    inspector: ClientHelloInspector,
    gate: ForwardingGate,
    approved: Option<ApprovedHostname>,
    approved_port: u16,
    first_slot: FirstIllegalLatch,
    capture: SlotCapture,
    stage: SlotStage,
    buf: Box<[u8]>,
    buf_base: usize,
    buf_len: usize,
    fwd: usize,
    parse_rel: usize,
    insp_rel: usize,
    head_len: usize,
    hello_consumed: usize,
    down: Box<[u8]>,
    down_len: usize,
    down_off: usize,
    directional: DirectionalEof,
    drain_deadline: Option<Instant>,
    idle_deadline: Option<Instant>,
    /// C15 snapshot of the absolute per-setup deadline
    /// (§Architecture), fixed at admit and immutable until release:
    /// `Some` exactly while the slot holds its worker setup handle (pre-gate),
    /// so the [`ServingLoop::poll_timeout`] slot fold reads a local field instead
    /// of a storage Vec access per occupied slot. Cleared when the handle is
    /// taken at gate open and on slot release; mirrors
    /// `ServeStorage::setup_deadline` for the handle-bearing window.
    setup_deadline: Option<Instant>,
    /// The family of the in-flight upstream dial, when a decision granted a
    /// [`AdmissionVerdict::Peer`] peer for this slot. Tracked so a failed
    /// establishment records on the exact family attempted and retries through
    /// the slot-carried ledger. `None` outside a live decision dial.
    connect_family: Option<Family>,
    /// The allowlist ordinal whose DNS incident report this slot's tunnel
    /// activity belongs to, set when a [`AdmissionVerdict::Peer`] decision commits
    /// the upstream peer and cleared on reset. `None` while the slot has no
    /// committed peer, so pre-relay writes are never attributed.
    report_name: Option<usize>,
    /// The clipped per-attempt connect deadline anchored at this attempt's
    /// initiation (§Architecture). Only meaningful while
    /// `stage == SlotStage::Dialing`; `None` otherwise.
    connect_deadline: Option<Deadline>,
    /// The destination IP the slot's upstream dial established, set on the
    /// successful `TcpStream::connect` and cleared on reset. The JA4 baseline
    /// is keyed on this exact address, so the baseline can never record a
    /// wrong or missing IP.
    dest_ip: Option<NumericAddr>,
    /// At-most-once latch: the JA4 baseline record was attempted (or
    /// neutrally dropped) for this connection, so the change signal fires at
    /// most once per connection.
    ja4_seen: bool,
    /// The baseline record was deferred past the pipelined-hello edge (the
    /// hello completed before the dial established `dest_ip`); a successful
    /// dial re-runs it.
    ja4_pending: bool,
    #[cfg(test)]
    visits: u16,
    #[cfg(test)]
    test_reads: std::vec::Vec<io::Result<usize>>,
}

#[derive(Clone, Copy)]
enum Side {
    Client,
    Upstream,
}

impl SlotWorkspace {
    const fn with_traffic(up: Box<[u8]>, down: Box<[u8]>) -> SlotWorkspace {
        SlotWorkspace {
            handle: None,
            tunnel: None,
            slot_gen: 0,
            batch_seen: 0,
            client: None,
            upstream: None,
            parser: ConnectParser::new(),
            inspector: ClientHelloInspector::new(),
            gate: ForwardingGate::new(),
            approved: None,
            approved_port: 443,
            first_slot: FirstIllegalLatch::new(),
            capture: SlotCapture::fresh(0, 0),
            stage: SlotStage::Idle,
            buf: up,
            buf_base: 0,
            buf_len: 0,
            fwd: 0,
            parse_rel: 0,
            insp_rel: 0,
            head_len: 0,
            hello_consumed: 0,
            down,
            down_len: 0,
            down_off: 0,
            directional: DirectionalEof::relay(),
            drain_deadline: None,
            idle_deadline: None,
            setup_deadline: None,
            connect_family: None,
            report_name: None,
            connect_deadline: None,
            dest_ip: None,
            ja4_seen: false,
            ja4_pending: false,
            #[cfg(test)]
            visits: 0,
            #[cfg(test)]
            test_reads: std::vec::Vec::new(),
        }
    }

    /// Reclaims consumed upstream-forwarded bytes at the front of `buf`,
    /// keeping the absolute stream base in lockstep. Never called before the
    /// relay phase (pre-open `fwd` is 0), so unvalidated head/hello bytes are
    /// never dropped.
    fn compact(&mut self) {
        if self.fwd == 0 {
            return;
        }
        let live = self.buf_len - self.fwd;
        self.buf.copy_within(self.fwd..self.buf_len, 0);
        self.buf_len = live;
        self.buf_base += self.fwd;
        self.fwd = 0;
    }

    /// Eagerly reclaims fully-forwarded relay bytes upstream: once the gate is
    /// open and every buffered byte has been written, fold `fwd` into
    /// `buf_base` and clear the cursor (the relay-phase mirror of `flush_down`'s
    /// down-direction reset). Keeps `buf_base + fwd` as the monotonic cumulative
    /// forwarded byte count. The `gate.is_open()` guard keeps pre-open
    /// head/hello bytes preserved for the gate handoff.
    fn relay_cursor_reset(&mut self) {
        if self.gate.is_open() && self.fwd >= self.buf_len {
            self.buf_base += self.fwd;
            self.buf_len = 0;
            self.fwd = 0;
        }
    }

    fn reset(&mut self) {
        self.parser = ConnectParser::new();
        self.inspector = ClientHelloInspector::new();
        self.gate = ForwardingGate::new();
        self.approved = None;
        self.approved_port = 443;
        self.first_slot = FirstIllegalLatch::new();
        self.capture = SlotCapture::default();
        self.stage = SlotStage::Idle;
        self.buf_len = 0;
        self.buf_base = 0;
        self.fwd = 0;
        self.parse_rel = 0;
        self.insp_rel = 0;
        self.head_len = 0;
        self.hello_consumed = 0;
        self.down_len = 0;
        self.down_off = 0;
        self.directional = DirectionalEof::relay();
        self.drain_deadline = None;
        self.idle_deadline = None;
        self.setup_deadline = None;
        self.connect_family = None;
        self.report_name = None;
        self.connect_deadline = None;
        self.dest_ip = None;
        self.ja4_seen = false;
        self.ja4_pending = false;
    }

    fn side_pair(&mut self, index: usize, side: Side) -> Option<(&mut TcpStream, Token)> {
        match side {
            Side::Client => self
                .client
                .as_mut()
                .map(|stream| (stream, client_token(self.slot_gen, index))),
            Side::Upstream => self
                .upstream
                .as_mut()
                .map(|stream| (stream, upstream_token(self.slot_gen, index))),
        }
    }

    /// Whether this slot currently feeds any deadline into
    /// [`ServingLoop::poll_timeout`]: the C15 setup snapshot, the connect deadline
    /// (kept live conservatively beyond the `Dialing`-only fold guard so a
    /// post-dial slot never loses its bit early), the idle deadline, or the
    /// drain deadline. This is the per-slot predicate the C50
    /// [`ServingLoop::sync_live_deadline`] re-derives the presence bitmap from.
    const fn has_live_deadline(&self) -> bool {
        self.setup_deadline.is_some()
            || self.connect_deadline.is_some()
            || self.idle_deadline.is_some()
            || self.drain_deadline.is_some()
    }

    fn applicable_deadline(&self) -> Option<Instant> {
        let mut candidate = self.setup_deadline;
        if self.stage == SlotStage::Dialing
            && let Some(connect) = self.connect_deadline
        {
            candidate = Some(candidate.map_or(connect.limit(), |c| c.min(connect.limit())));
        }
        if let Some(idle) = self.idle_deadline {
            candidate = Some(candidate.map_or(idle, |c| c.min(idle)));
        }
        if let Some(drain) = self.drain_deadline {
            candidate = Some(candidate.map_or(drain, |c| c.min(drain)));
        }
        candidate
    }

    fn arm_idle(&mut self, now: Instant) {
        self.idle_deadline = Some(now + IDLE_SECS);
    }

    fn arm_drain(&mut self, now: Instant) {
        self.drain_deadline = Some(now + DRAIN_SECS);
    }
}

#[derive(Debug)]
pub struct ServeError {
    kind: io::ErrorKind,
}

impl From<io::Error> for ServeError {
    fn from(err: io::Error) -> ServeError {
        ServeError { kind: err.kind() }
    }
}

impl From<StartupDnsError> for ServeError {
    fn from(err: StartupDnsError) -> ServeError {
        let kind = match err {
            StartupDnsError::Transport { kind, .. } | StartupDnsError::Exchange { kind, .. } => {
                kind
            }
            _ => io::ErrorKind::Other,
        };
        ServeError { kind }
    }
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "serving error: {}", self.kind)
    }
}

impl std::error::Error for ServeError {}

/// Word count of the fixed per-slot deadline-presence bitmap covering the
/// retained [`MAX_TUNNELS`] slot workspace list (C50).
const DEADLINE_SLOT_WORDS: usize = MAX_TUNNELS / 64;

/// Fixed per-slot presence bitmap: bit `i` set when slot `i` currently holds
/// at least one armed deadline source folded by [`ServingLoop::poll_timeout`]
/// (the C15 setup snapshot, connect, idle, or drain). The C50 O(1) gate that
/// lets the per-poll slot fold iterate only deadline-bearing slots instead of
/// all [`MAX_TUNNELS`]. Re-derived in lockstep at every slot-lifecycle
/// deadline write/clear via [`ServingLoop::sync_live_deadline`]; a stale-clear
/// bit can at worst postpone one sweep to the next [`ServingLoop::recheck_now`]
/// backstop, never postpone a real deadline beyond the bounded recheck window.
#[derive(Clone, Copy)]
struct DeadlineSlots([u64; DEADLINE_SLOT_WORDS]);

impl DeadlineSlots {
    const fn empty() -> DeadlineSlots {
        DeadlineSlots([0; DEADLINE_SLOT_WORDS])
    }

    const fn is_empty(self) -> bool {
        let mut i = 0;
        while i < DEADLINE_SLOT_WORDS {
            if self.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    fn set(&mut self, index: usize) {
        assert!(index < MAX_TUNNELS, "deadline bitmap slot out of range");
        let (word, bit) = (index >> 6, index & 63);
        self.0[word] |= 1u64 << bit;
    }

    fn clear(&mut self, index: usize) {
        assert!(index < MAX_TUNNELS, "deadline bitmap slot out of range");
        let (word, bit) = (index >> 6, index & 63);
        self.0[word] &= !(1u64 << bit);
    }

    #[cfg(test)]
    fn get(&self, index: usize) -> bool {
        assert!(index < MAX_TUNNELS, "deadline bitmap slot out of range");
        let (word, bit) = (index >> 6, index & 63);
        self.0[word] & (1u64 << bit) != 0
    }

    /// Yields the indices of every set bit, lowest first, without allocation,
    /// for the C50 poll-timeout fold over only deadline-bearing slots.
    fn iter_live(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(word_idx, &word)| {
            let mut remaining = word;
            std::iter::from_fn(move || {
                if remaining == 0 {
                    return None;
                }
                let bit = remaining.trailing_zeros() as usize;
                remaining &= remaining - 1;
                Some(word_idx * 64 + bit)
            })
        })
    }
}

/// The listener's poll-registry state. The accept pause is a real withdrawal
/// from the registry, so the state that says "paused" is also the state that
/// says "not registered": the rearm therefore uses `register`, never
/// `reregister` (mio requires a previously registered source for the latter).
/// [`ServingLoop::pause_listener`] and [`ServingLoop::resume_listener`] own the pause
/// cycle; [`ServingLoop::attach_listener`] establishes the registered state for a
/// newly attached listener, so the two can never disagree.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ListenerArm {
    /// Registered for readability: readiness edges are delivered and accepts run.
    Registered,
    /// Withdrawn from the poll registry until `at`; the resume turn
    /// re-registers the listener exactly once.
    Paused { at: Instant },
}

pub struct ServingLoop {
    poll: Poll,
    storage: ServeStorage,
    listener: Option<TcpListener>,
    slots: Vec<SlotWorkspace>,
    events: Events,
    listener_arm: ListenerArm,
    /// Test-only accept-fault queue: each entry is delivered as the next
    /// `accept()` error before the real listener is polled, so the accept-loop
    /// policy is driven through the production loop without a production seam.
    /// Fixed-size and empty on every production and witness path.
    #[cfg(test)]
    accept_faults: [Option<io::ErrorKind>; ACCEPT_FAULT_TEST_CAP],
    #[cfg(test)]
    accept_fault_count: usize,
    dns_event: bool,
    visit: VisitState,
    /// Poll-batch generation stamp for per-connection visit dedup: each
    /// connection owns at most one complete visit per batch, and runs outside
    /// `run_once` (direct test/driver dispatches) each open their own batch.
    batch_gen: u64,
    /// True while `run_once` dispatches one poll batch, so connection tokens
    /// for the same slot merge into that batch's single visit instead of
    /// opening fresh budgets.
    in_batch: bool,
    /// Work-since-recheck counter: the timer/DNS recheck rejoins
    /// the turn before the next visit would push the count past 256.
    progress: BatchProgress,
    /// Cached earliest live deadline across the four sources [`Self::expire_sweep`]
    /// enforces (setup, connect, idle, drain), recomputed fresh in
    /// [`Self::poll_timeout`] from the slot-scan it already performs so the
    /// per-poll O(512) sweep runs only once a deadline has actually elapsed
    /// `None` when no slot holds a deadline, so the
    /// [`Self::run_once`] gate skips the sweep entirely for deadline-free
    /// serving; the recheck backstop in [`Self::recheck_now`] still enforces
    /// every deadline regardless of this field.
    next_expiry: Option<Instant>,
    /// C50 per-slot deadline-presence bitmap maintained in lockstep with every
    /// deadline write/clear (admit, gate open, dial, slot release), so
    /// [`Self::poll_timeout`] folds only deadline-bearing slots. `is_empty`
    /// is the O(1) early-exit that skips the whole 512-slot scan.
    live_deadline: DeadlineSlots,
    /// Boot-fixed 512-entry JA4 baseline table keyed by `DomainOrdinal`: a
    /// boot-time value whose rows fill in observation order and are never
    /// overwritten, reset on restart.
    ja4_baseline: Ja4BaselineTable,
    /// Test-only high-water of `work_since_recheck` observed at a timer/DNS
    /// recheck boundary, so owner-turn fixtures assert the canonical ≤256
    /// bound actually fires between hot visits rather than being inferred.
    #[cfg(test)]
    pub(crate) max_work_since_recheck: u16,
    /// Test-only execution count of [`Self::expire_sweep`], so fixtures may
    /// assert the C16 early-exit gate actually skips the O(512) deadline sweep
    /// while every live deadline is still in the future.
    #[cfg(test)]
    pub(crate) sweeps: u64,
    /// Test-only tally of client-side re-arms issued by [`Self::reschedule`],
    /// so fixtures assert a budget-exhausted visit re-registers only the busy
    /// direction.
    #[cfg(test)]
    pub(crate) reschedule_client_arms: u64,
    /// Test-only tally of upstream-side re-arms issued by [`Self::reschedule`].
    #[cfg(test)]
    pub(crate) reschedule_upstream_arms: u64,
    shutdown: Shutdown,
    signal_rx: Option<UnixStream>,
    _signal_registration: Option<signal_hook::SigId>,
    signal_read_error: Option<io::ErrorKind>,
    #[cfg(test)]
    test_signal_wake: Option<UnixStream>,
    #[cfg(test)]
    pre_settlement: Option<Box<dyn FnOnce()>>,
    #[cfg(test)]
    pre_poll: Option<PrePollHook>,
    #[cfg(test)]
    poll_interrupts_remaining: u64,
    #[cfg(test)]
    poll_attempts: u64,
}

#[cfg(test)]
type PrePollHook = Rc<dyn Fn(&ServingLoop)>;

/// The direction whose `EPOLL_CTL_MOD` a [`ServingLoop::reschedule`] re-arm issues
/// on a budget-exhausted or re-queued visit: `Client` and `Upstream` name the
/// one busy side, `Both` the two sides serving pending work together. Making
/// the choice a typed sum keeps "re-arm nothing on a visit that still holds
/// pending work" unrepresentable (§Architecture).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RescheduleArm {
    Client,
    Upstream,
    Both,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DialProbe {
    Skipped,
    Pending,
    Failed,
    Connected,
}

fn dial_probe(serving: &ServingLoop, index: usize) -> DialProbe {
    if serving.slots[index].stage != SlotStage::Dialing {
        return DialProbe::Skipped;
    }
    match serving.upstream_connectedness(index) {
        ConnectState::Pending => DialProbe::Pending,
        ConnectState::Failed => DialProbe::Failed,
        ConnectState::Connected => DialProbe::Connected,
    }
}

fn live_slot_token(serving: &ServingLoop, raw: usize, local: usize) -> Option<(usize, bool)> {
    let upstream = local >= UPSTREAM_BASE;
    let index = if upstream {
        local - UPSTREAM_BASE
    } else {
        local - 1
    };
    if index >= serving.slots.len() {
        return None;
    }
    if decode_generation(raw, GEN_BITS) != serving.slots[index].slot_gen {
        return None;
    }
    Some((index, upstream))
}

fn upstream_error_read(
    serving: &mut ServingLoop,
    index: usize,
    ready: Readiness,
) -> Result<bool, ServeError> {
    if !ready.readable || serving.slots[index].gate.is_open() {
        return Ok(true);
    }
    if !serving.enter_visit(index, RescheduleArm::Upstream) {
        return Ok(false);
    }
    serving.upstream_readable(index)?;
    Ok(serving.slots[index].stage != SlotStage::Idle && !serving.visit.exhausted())
}

fn dispatch_error_arm(
    serving: &mut ServingLoop,
    index: usize,
    upstream: bool,
    ready: Readiness,
) -> Result<(), ServeError> {
    if !upstream {
        serving.close_slot(index);
        return Ok(());
    }
    let probe = dial_probe(serving, index);
    if probe == DialProbe::Pending {
        return Ok(());
    }
    if probe == DialProbe::Failed {
        return serving.fail_current_attempt(index);
    }
    if !upstream_error_read(serving, index, ready)? {
        return Ok(());
    }
    if probe == DialProbe::Connected {
        return serving.upstream_writable(index);
    }
    serving.close_slot(index);
    Ok(())
}

fn dispatch_upstream_ready(
    serving: &mut ServingLoop,
    index: usize,
    ready: Readiness,
) -> Result<(), ServeError> {
    if ready.readable || ready.read_closed || ready.write_closed {
        serving.upstream_readable(index)?;
    }
    if ready.writable {
        serving.upstream_writable(index)?;
    }
    Ok(())
}

fn dispatch_client_ready(
    serving: &mut ServingLoop,
    index: usize,
    ready: Readiness,
) -> Result<(), ServeError> {
    if ready.readable || ready.read_closed {
        serving.client_readable(index)?;
    }
    if ready.writable {
        serving.client_writable(index)?;
    }
    Ok(())
}

fn dispatch_ready_arm(
    serving: &mut ServingLoop,
    index: usize,
    upstream: bool,
    ready: Readiness,
) -> Result<(), ServeError> {
    let arm = if upstream {
        RescheduleArm::Upstream
    } else {
        RescheduleArm::Client
    };
    if !serving.enter_visit(index, arm) {
        return Ok(());
    }
    if upstream {
        dispatch_upstream_ready(serving, index, ready)
    } else {
        dispatch_client_ready(serving, index, ready)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientStep {
    Continue,
    Return,
}

fn client_can_progress(serving: &ServingLoop, index: usize) -> bool {
    match serving.slots[index].stage {
        SlotStage::ReadingConnect | SlotStage::ValidatingHello => true,
        SlotStage::Relay => !matches!(serving.slots[index].directional.up, SideEof::Eof { .. }),
        _ => false,
    }
}

fn refuse_no_room(serving: &mut ServingLoop, index: usize) {
    match serving.slots[index].stage {
        SlotStage::ReadingConnect => {
            serving.any_illegal(
                index,
                AnyIllegalCause::ConnectParse(ConnectHeadReason::TooLong),
            );
            serving.refuse(index, Refusal::BadRequest);
        }
        SlotStage::ValidatingHello => serving.reject_hello(index, HelloRejectReason::Profile),
        _ => {}
    }
}

fn flush_relay_backlog(serving: &mut ServingLoop, index: usize) -> bool {
    if serving.slots[index].stage != SlotStage::Relay
        || serving.slots[index].fwd >= serving.slots[index].buf_len
    {
        return false;
    }
    serving.flush_client_upstream(index);
    if serving.slots[index].fwd < serving.slots[index].buf_len {
        if serving.visit_exhausted(index) {
            serving.reschedule(index, RescheduleArm::Client);
        }
        return true;
    }
    if serving.visit_exhausted(index) {
        serving.reschedule(index, RescheduleArm::Client);
        return true;
    }
    false
}

fn client_prepare_read(serving: &mut ServingLoop, index: usize) -> Option<usize> {
    if serving.buf_room(index) < MIN_BUF_ROOM {
        refuse_no_room(serving, index);
        return None;
    }
    if flush_relay_backlog(serving, index) {
        return None;
    }
    let room = serving.read_room(index, HOLD_CAP, serving.slots[index].buf_len);
    if room == 0 {
        serving.reschedule(index, RescheduleArm::Client);
        return None;
    }
    Some(room)
}

fn read_client_bytes(serving: &mut ServingLoop, index: usize, room: usize) -> Option<usize> {
    let result = {
        let ws = &mut serving.slots[index];
        let client = ws.client.as_mut()?;
        client.read(&mut ws.buf[ws.buf_len..ws.buf_len + room])
    };
    match result {
        Ok(0) => {
            serving.note_op(index, 0);
            if serving.slots[index].stage == SlotStage::Relay {
                serving.observe_up_eof(index);
            } else {
                serving.close_slot(index);
            }
            None
        }
        Ok(n) => Some(n),
        Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
            serving.note_op(index, 0);
            None
        }
        Err(_) => {
            serving.note_op(index, 0);
            serving.close_slot(index);
            None
        }
    }
}

fn advance_client_stage(serving: &mut ServingLoop, index: usize) -> Result<bool, ServeError> {
    match serving.slots[index].stage {
        SlotStage::ReadingConnect => serving.buffer_and_parse(index, &[])?,
        SlotStage::ValidatingHello => serving.buffer_and_validate(index, &[]),
        SlotStage::Relay => serving.flush_client_upstream(index),
        _ => return Ok(false),
    }
    Ok(true)
}

fn client_post_read_continue(serving: &ServingLoop, index: usize) -> bool {
    match serving.slots[index].stage {
        SlotStage::ReadingConnect | SlotStage::ValidatingHello => true,
        SlotStage::Relay => serving.slots[index].fwd >= serving.slots[index].buf_len,
        _ => false,
    }
}

fn client_readable_step(serving: &mut ServingLoop, index: usize) -> Result<ClientStep, ServeError> {
    if serving.visit_exhausted(index) {
        serving.reschedule(index, serving.client_visit_reschedule_arm(index));
        return Ok(ClientStep::Return);
    }
    if !client_can_progress(serving, index) {
        return Ok(ClientStep::Return);
    }
    let Some(room) = client_prepare_read(serving, index) else {
        return Ok(ClientStep::Return);
    };
    let Some(n) = read_client_bytes(serving, index, room) else {
        return Ok(ClientStep::Return);
    };
    serving.note_op(index, n);
    serving.slots[index].buf_len += n;
    if !advance_client_stage(serving, index)? {
        return Ok(ClientStep::Return);
    }
    if serving.visit_exhausted(index) {
        serving.reschedule(index, serving.client_visit_reschedule_arm(index));
        return Ok(ClientStep::Return);
    }
    if client_post_read_continue(serving, index) {
        Ok(ClientStep::Continue)
    } else {
        Ok(ClientStep::Return)
    }
}

enum DrainEnd {
    Exhausted,
    Stalled,
    Failed,
    IdleExpired,
}

#[derive(Clone, Copy)]
enum RelayRead {
    Bytes(usize),
    Stop,
}

enum AcceptStep {
    Idle,
    Admitted(TcpStream, SocketAddr),
    WouldBlock,
    Failed(io::ErrorKind),
}

fn arm_tunnel_idle(ws: &mut SlotWorkspace) -> bool {
    if !ws.gate.is_open() {
        return false;
    }
    let expired = deadline_passed(ws.idle_deadline, Instant::now());
    if !expired {
        ws.arm_idle(Instant::now());
    }
    expired
}

fn upstream_write_once(
    serving: &mut ServingLoop,
    index: usize,
    room: usize,
) -> (WriteOutcome, bool) {
    let ws = &mut serving.slots[index];
    if ws.fwd >= ws.buf_len {
        return (WriteOutcome::None, false);
    }
    let end = ws.buf_len.min(ws.fwd.saturating_add(room));
    let Some(up) = ws.upstream.as_mut() else {
        return (WriteOutcome::None, false);
    };
    match up.write(&ws.buf[ws.fwd..end]) {
        Ok(n) => {
            ws.fwd += n;
            let expired = arm_tunnel_idle(ws);
            (WriteOutcome::Wrote(n), expired)
        }
        Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => (WriteOutcome::Wait, false),
        Err(_) => (WriteOutcome::Failed, false),
    }
}

fn drain_upstream_loop(serving: &mut ServingLoop, index: usize, secs: u64) -> (usize, DrainEnd) {
    let mut written = 0;
    loop {
        if serving.visit_exhausted(index) {
            return (written, DrainEnd::Exhausted);
        }
        let room = serving.io_room(index, usize::MAX);
        let (outcome, expired) = upstream_write_once(serving, index, room);
        match outcome {
            WriteOutcome::Wrote(n) => {
                written += n;
                serving.note_op(index, n);
                serving.note_incident_tunnel_bytes(index, n as u64, secs);
                if expired {
                    return (written, DrainEnd::IdleExpired);
                }
            }
            WriteOutcome::Wait => {
                serving.note_op(index, 0);
                return (written, DrainEnd::Stalled);
            }
            WriteOutcome::Failed => {
                serving.note_op(index, 0);
                return (written, DrainEnd::Failed);
            }
            WriteOutcome::None => return (written, DrainEnd::Stalled),
        }
    }
}

fn down_write_once(serving: &mut ServingLoop, index: usize, room: usize) -> (WriteOutcome, bool) {
    let ws = &mut serving.slots[index];
    if ws.down_off >= ws.down_len {
        return (WriteOutcome::None, false);
    }
    let end = ws.down_len.min(ws.down_off.saturating_add(room));
    let Some(client) = ws.client.as_mut() else {
        return (WriteOutcome::None, false);
    };
    match client.write(&ws.down[ws.down_off..end]) {
        Ok(n) => {
            ws.down_off += n;
            let expired = arm_tunnel_idle(ws);
            (WriteOutcome::Wrote(n), expired)
        }
        Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => (WriteOutcome::Wait, false),
        Err(_) => (WriteOutcome::Failed, false),
    }
}

fn note_down_written(serving: &mut ServingLoop, index: usize, bytes: usize, secs: u64) {
    serving.note_op(index, bytes);
    if bytes > 0 {
        serving.note_incident_tunnel_bytes(index, bytes as u64, secs);
    }
}

fn flush_down_loop(serving: &mut ServingLoop, index: usize, secs: u64) -> DrainEnd {
    loop {
        if serving.visit_exhausted(index) {
            return DrainEnd::Exhausted;
        }
        let room = serving.io_room(index, usize::MAX);
        let (outcome, expired) = down_write_once(serving, index, room);
        match outcome {
            WriteOutcome::Wrote(bytes) => {
                note_down_written(serving, index, bytes, secs);
                if expired {
                    return DrainEnd::IdleExpired;
                }
            }
            WriteOutcome::Wait => {
                serving.note_op(index, 0);
                return DrainEnd::Stalled;
            }
            WriteOutcome::Failed => {
                serving.note_op(index, 0);
                return DrainEnd::Failed;
            }
            WriteOutcome::None => return DrainEnd::Stalled,
        }
    }
}

fn flush_down_drained(serving: &mut ServingLoop, index: usize) {
    if serving.visit_exhausted(index) {
        serving.reschedule(index, RescheduleArm::Client);
        return;
    }
    let ws = &mut serving.slots[index];
    if ws.down_off >= ws.down_len {
        ws.down_len = 0;
        ws.down_off = 0;
    }
}

#[derive(Clone, Copy)]
struct DecisionState {
    ordinal: Option<DomainOrdinal>,
    now: Instant,
    approved: ApprovedHostname,
    approved_port: u16,
    observed: Option<EntryState>,
}

impl ServingLoop {
    /// Builds the loop's retained serving workspaces over boot-completed
    /// storage and the boot-owned traffic store, moving the retained per-slot
    /// buffer pairs into the fixed slot workspaces without a second traffic
    /// allocation and without registering the startup listener yet.
    ///
    /// This is the storage-init phase: the poll, the 512 slot workspaces
    /// (CONNECT parser, `ClientHello` inspector, gate, cursors) and the event
    /// buffer all exist here, so main can call it before the startup DNS
    /// window opens ([`Self::attach_listener`] registers the listener that
    /// later opens).
    ///
    /// The SIGTERM lifecycle source is armed here too, before the startup DNS
    /// window: [`signal_hook::low_level::pipe::register`] installs the safe
    /// self-pipe write action and the read end joins the single serving poll,
    /// so a signal can never be lost to a boot step that runs after serving
    /// construction. The `SigId` and read end are retained for the owner's
    /// lifetime and dropped only at (or after) process exit.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the poll cannot be created or the SIGTERM
    /// self-pipe source cannot be set up or registered.
    pub(crate) fn preallocate(
        storage: ServeStorage,
        traffic: crate::inventory::TrafficStorage,
    ) -> Result<ServingLoop, ServeError> {
        let poll = Poll::new()?;
        let slots = traffic
            .into_slots()
            .into_iter()
            .map(|slot| {
                let (up, down) = slot.into_parts();
                SlotWorkspace::with_traffic(up, down)
            })
            .collect();
        #[cfg_attr(
            test,
            expect(
                clippy::used_underscore_binding,
                reason = "test-only wake pipe stored in the cfg(test)-restricted ServingLoop field; the underscore keeps the tuple element unused-clean in production builds"
            )
        )]
        let (signal_rx, signal_registration, _test_wake) = Self::create_signal_source()?;
        let mut serving = ServingLoop {
            poll,
            storage,
            listener: None,
            slots,
            events: Events::with_capacity(POLL_EVENTS_CAP),
            listener_arm: ListenerArm::Registered,
            #[cfg(test)]
            accept_faults: [None; ACCEPT_FAULT_TEST_CAP],
            #[cfg(test)]
            accept_fault_count: 0,
            dns_event: false,
            visit: VisitState::idle(),
            batch_gen: 0,
            in_batch: false,
            progress: BatchProgress::default(),
            next_expiry: None,
            live_deadline: DeadlineSlots::empty(),
            ja4_baseline: Ja4BaselineTable::new(),
            #[cfg(test)]
            max_work_since_recheck: 0,
            #[cfg(test)]
            sweeps: 0,
            #[cfg(test)]
            reschedule_client_arms: 0,
            #[cfg(test)]
            reschedule_upstream_arms: 0,
            shutdown: Shutdown::Serving,
            signal_rx: Some(signal_rx),
            _signal_registration: Some(signal_registration),
            signal_read_error: None,
            #[cfg(test)]
            test_signal_wake: _test_wake,
            #[cfg(test)]
            pre_settlement: None,
            #[cfg(test)]
            pre_poll: None,
            #[cfg(test)]
            poll_interrupts_remaining: 0,
            #[cfg(test)]
            poll_attempts: 0,
        };
        serving.register_signal_source()?;
        Ok(serving)
    }

    /// Creates the retained SIGTERM self-pipe: a connected socket pair whose
    /// write end is registered with the safe signal-hook action and whose read
    /// end is returned for registration on the single serving poll. The write
    /// action and the read end are both retained until process exit. A test
    /// build additionally retains a clone of the write end ([`Self`]'s
    /// `test_signal_wake`) so an alloc-witness can drive the exact pipe event
    /// the signal handler would write, without delivering a process-wide
    /// SIGTERM to parallel-running host tests (the native E2E gates exercise
    /// real OS signal delivery against the binary).
    ///
    /// # Errors
    ///
    /// Returns a serve error when the socket pair cannot be created, made
    /// nonblocking, or the signal action cannot be registered.
    fn create_signal_source()
    -> Result<(UnixStream, signal_hook::SigId, Option<UnixStream>), ServeError> {
        let (rx, tx) = UnixStream::pair()?;
        rx.set_nonblocking(true)?;
        #[cfg(test)]
        let test_wake = tx.try_clone().ok();
        let sigid = signal_hook::low_level::pipe::register(SIGTERM, tx)?;
        Ok((rx, sigid, {
            #[cfg(test)]
            {
                test_wake
            }
            #[cfg(not(test))]
            {
                None
            }
        }))
    }

    /// Registers the retained SIGTERM read end on the single serving poll so
    /// the idle wait wakes on a signal, mirroring the DNS readiness source.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the external fd registration fails.
    fn register_signal_source(&mut self) -> Result<(), ServeError> {
        let Some(rx) = self.signal_rx.as_ref() else {
            return Ok(());
        };
        let fd = rx.as_raw_fd();
        let mut source = mio::unix::SourceFd(&fd);
        self.poll
            .registry()
            .register(&mut source, Self::signal_token(), Interest::READABLE)?;
        Ok(())
    }

    /// Registers the startup-bound listener on the serving poll, completing
    /// the loop after the startup window opened it for a serving decision.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the listener registration fails.
    pub(crate) fn attach_listener(&mut self, listener: TcpListener) -> Result<(), ServeError> {
        let mut listener = listener;
        self.poll
            .registry()
            .register(&mut listener, LISTENER, Interest::READABLE)?;
        self.listener = Some(listener);
        // Attaching registers the listener, so the arm is registered by
        // construction: a pause cannot outlive the listener it withdrew.
        self.listener_arm = ListenerArm::Registered;
        Ok(())
    }

    /// Builds the loop over an already-bound listener, boot-completed storage,
    /// and the boot-owned traffic store: preallocates the retained serving
    /// workspaces, then registers the listener. Host/test convenience over the
    /// two-phase [`Self::preallocate`] + [`Self::attach_listener`] owner seam.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the poll registry or listener registration
    /// fails.
    pub fn new(
        storage: ServeStorage,
        listener: TcpListener,
        traffic: crate::inventory::TrafficStorage,
    ) -> Result<ServingLoop, ServeError> {
        let mut serving = Self::preallocate(storage, traffic)?;
        serving.attach_listener(listener)?;
        Ok(serving)
    }

    /// The retained storage, for host tests inspecting slot occupancy.
    #[must_use]
    pub const fn storage(&self) -> &ServeStorage {
        &self.storage
    }

    /// The retained storage, mutable so the owner drives shared DNS turns.
    pub(crate) const fn storage_mut(&mut self) -> &mut ServeStorage {
        &mut self.storage
    }

    /// The single poll registry, exposed so the retained DNS transport is
    /// attached to the same readiness wait as the listener and connections.
    #[must_use]
    pub fn registry(&self) -> &Registry {
        self.poll.registry()
    }

    /// The fixed token the retained DNS source is attached under on this
    /// registry.
    #[must_use]
    pub const fn dns_token() -> Token {
        Token(DNS_LOCAL)
    }

    /// The fixed token the retained SIGTERM self-pipe read end is attached
    /// under on this registry.
    #[must_use]
    pub const fn signal_token() -> Token {
        Token(SIGNAL_LOCAL)
    }

    /// The owner's shutdown phase, for host tests inspecting lifecycle state.
    #[must_use]
    pub const fn shutdown(&self) -> Shutdown {
        self.shutdown
    }

    /// Whether the owner has entered shutdown: admission is stopped, pending
    /// setups are closed and established tunnels drain under the fixed grace.
    pub(crate) const fn is_shutdown(&self) -> bool {
        matches!(self.shutdown, Shutdown::Draining { .. })
    }

    /// Whether a DNS freshness event was observed since the last query, so the
    /// shared owner decides when to advance the cooperative exchange.
    pub const fn take_dns_event(&mut self) -> bool {
        let seen = self.dns_event;
        self.dns_event = false;
        seen
    }

    /// Attaches the retained DNS transport to this poll's registry so DNS
    /// freshness joins traffic readiness under the single wait. No-op at
    /// construction (no transport open yet); the owner re-attaches after a
    /// refresh opens a fresh transport.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the external registration fails.
    pub(crate) fn attach_dns_shared(&mut self) -> Result<(), ServeError> {
        let registry = self.poll.registry();
        self.storage
            .dns_mut()
            .attach_shared(registry, Self::dns_token())
            .map_err(ServeError::from)
    }

    /// Re-aligns the shared DNS registration to the current exchange phase
    /// after cooperative turns moved it. No-op while idle or unattached.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the external re-registration fails.
    pub(crate) fn sync_dns_shared(&mut self) -> Result<(), ServeError> {
        let registry = self.poll.registry();
        self.storage
            .dns_mut()
            .sync_shared(registry)
            .map_err(ServeError::from)
    }

    /// Maximum poll invocations in a single [`ServingLoop::run_once`] call,
    /// `Interrupted` results included; on exhaustion the call returns
    /// normally (`Ok(())`) with an empty event batch, so signal/timer
    /// handling still runs this turn and stale events are never replayed.
    const SERVING_POLL_INTERRUPT_ALLOWANCE: usize = 16;

    /// Runs one poll iteration, dispatching every ready event and enforcing
    /// the earliest pending deadline (setup, relay idle, or FIN drain).
    ///
    /// The batch is folded through a two-pass slot readiness coalescer: Pass 1
    /// first-handles the SIGTERM self-pipe, accepts listener work, raises the
    /// DNS freshness flag, and merges every connection token into per-slot
    /// readiness in first-arrival order; Pass 2 then re-dispatches each slot's
    /// client and upstream arms contiguously within one visit, so interleaved
    /// client+upstream tokens for the same slot can never false-`!live_here`
    /// reschedule or waste an `epoll_ctl(EPOLL_CTL_MOD)` re-arm.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the poll call itself or a listener re-arm
    /// after a paused accept fails.
    pub fn run_once(&mut self, timeout: Option<Duration>) -> Result<(), ServeError> {
        self.resume_listener(Instant::now())?;
        let batch = self.poll_batch(timeout)?;
        let now = Instant::now();
        self.handle_batch_signal(&batch)?;
        self.sweep_expiries(now);
        self.batch_gen = self.batch_gen.wrapping_add(1);
        self.in_batch = true;
        self.dispatch_events(&batch)?;
        self.events = batch;
        Ok(())
    }

    fn poll_batch(&mut self, timeout: Option<Duration>) -> Result<Events, ServeError> {
        let mut batch = std::mem::replace(&mut self.events, Events::with_capacity(0));
        let mut attempts = 0usize;
        loop {
            attempts += 1;
            let effective = match self.effective_deadline(timeout) {
                Ok(deadline) => deadline,
                Err(err) => {
                    self.events = batch;
                    return Err(err);
                }
            };
            match self.poll_once(&mut batch, effective) {
                Ok(()) => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    if attempts >= Self::SERVING_POLL_INTERRUPT_ALLOWANCE {
                        batch.clear();
                        break;
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(batch)
    }

    fn effective_deadline(
        &mut self,
        timeout: Option<Duration>,
    ) -> Result<Option<Duration>, ServeError> {
        let regular = self.poll_timeout();
        let assurance_now = Instant::now();
        let assurance = match self.storage.assurance_wake(assurance_now) {
            Ok(wake) => wake.map(|wake| wake.saturating_duration_since(Instant::now())),
            Err(fault) => {
                self.storage
                    .report_assurance_wake_fault(assurance_now, fault);
                return Err(io::Error::from(io::ErrorKind::Other).into());
            }
        };
        let internal = match (regular, assurance) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };
        Ok(match (internal, timeout) {
            (Some(d), Some(t)) => Some(d.min(t)),
            (Some(d), None) => Some(d),
            (None, t) => t,
        })
    }

    fn poll_once(&mut self, batch: &mut Events, effective: Option<Duration>) -> io::Result<()> {
        #[cfg(test)]
        let storm = {
            if self.poll_interrupts_remaining > 0 {
                self.poll_interrupts_remaining -= 1;
                self.poll_attempts += 1;
                true
            } else {
                false
            }
        };
        #[cfg(not(test))]
        let storm = false;
        if storm {
            Err(io::Error::from(io::ErrorKind::Interrupted))
        } else {
            self.poll.poll(batch, effective)
        }
    }

    fn handle_batch_signal(&mut self, batch: &Events) -> Result<(), ServeError> {
        if batch
            .iter()
            .any(|event| event.token().0 & LOCAL_MASK == SIGNAL_LOCAL)
        {
            self.on_sigterm()?;
        }
        Ok(())
    }

    fn sweep_expiries(&mut self, now: Instant) {
        self.storage.observe_assurance_expiry(Instant::now());
        if self.next_expiry.is_some_and(|deadline| now >= deadline) {
            self.expire_sweep(now);
        }
    }

    fn dispatch_events(&mut self, batch: &Events) -> Result<(), ServeError> {
        let mut items = [(Token(0), Readiness::default()); POLL_EVENTS_CAP];
        let mut count = 0;
        for event in batch.iter() {
            if event.token().0 & LOCAL_MASK == SIGNAL_LOCAL {
                continue;
            }
            items[count] = (
                event.token(),
                Readiness {
                    readable: event.is_readable(),
                    writable: event.is_writable(),
                    error: event.is_error(),
                    read_closed: event.is_read_closed(),
                    write_closed: event.is_write_closed(),
                },
            );
            count += 1;
        }
        self.dispatch_coalesced_batch(&items[..count])
    }

    /// Two-pass slot readiness coalescing for one poll batch (or a direct test
    /// caller): merges every connection token into per-slot readiness in
    /// first-arrival order, then dispatches each distinct slot's client and
    /// upstream arms back-to-back within a single contiguous visit
    /// (`self.visit = VisitState::live(index)`). `SIGNAL_LOCAL` is assumed
    /// already pre-handled by the caller ([`Self::run_once`]) and is ignored
    /// here; listener, DNS, generation, and error readiness handling each keep
    /// the exact behaviour of [`Self::dispatch_readiness`] (which remains
    /// unchanged for direct per-token test callers).
    ///
    /// Pass 1 folds the batch into per-slot merged readiness in first-arrival
    /// order (a slot's client and upstream tokens merge even when other slots'
    /// tokens interleave). The listener is folded as its own dispatch unit so
    /// the recheck decision precedes the accept batch. Slot tokens
    /// are skipped when the slot is idle, when their generation does not match
    /// the live slot generation, or when a mid-batch reuse gives them a
    /// generation different from the one recorded for the slot in this batch.
    ///
    /// Pass 2 dispatches each distinct slot contiguously in arrival order with
    /// its directions ordered by first arrival (`client_first`), each arm
    /// guarded so a slot closed (`SlotStage::Idle`) or re-admitted at a newer
    /// generation by [`Self::accept_all`], [`Self::recheck_now`], or the slot's
    /// own first arm is never dispatched onto stale state. The first arm opens
    /// the slot's single visit and the second merges into it,
    /// so interleaved tokens can never fall into another slot's live visit and
    /// false-reschedule.
    ///
    /// # Errors
    ///
    /// Returns a serve error when a dispatched arm errors.
    fn dispatch_coalesced_batch(
        &mut self,
        tokens: &[(Token, Readiness)],
    ) -> Result<(), ServeError> {
        let mut coalesced = CoalescedBatch::new();
        self.coalesce_tokens(tokens, &mut coalesced)?;
        while let Some(index) = coalesced.next() {
            self.dispatch_coalesced_slot(&coalesced, index)?;
        }
        self.finish_coalesced_batch();
        Ok(())
    }

    fn coalesce_tokens(
        &mut self,
        tokens: &[(Token, Readiness)],
        coalesced: &mut CoalescedBatch,
    ) -> Result<(), ServeError> {
        for (token, ready) in tokens {
            let raw = token.0;
            let local = raw & LOCAL_MASK;
            if raw == 0 {
                if self.recheck_due() {
                    self.recheck_now();
                }
                self.accept_all()?;
                continue;
            }
            if local == DNS_LOCAL {
                self.dns_event = true;
                continue;
            }
            if local == SIGNAL_LOCAL {
                continue;
            }
            let Some((index, upstream, event_gen)) = self.coalescible_slot(raw, local) else {
                continue;
            };
            coalesced.fold(index, event_gen, upstream, *ready);
        }
        Ok(())
    }

    fn coalescible_slot(&self, raw: usize, local: usize) -> Option<(usize, bool, u64)> {
        let event_gen = decode_generation(raw, GEN_BITS);
        let upstream = local >= UPSTREAM_BASE;
        let index = if upstream {
            local - UPSTREAM_BASE
        } else {
            local - 1
        };
        if index >= self.slots.len() {
            return None;
        }
        if self.slots[index].stage == SlotStage::Idle {
            return None;
        }
        if event_gen != self.slots[index].slot_gen {
            return None;
        }
        Some((index, upstream, event_gen))
    }

    fn dispatch_coalesced_slot(
        &mut self,
        coalesced: &CoalescedBatch,
        index: usize,
    ) -> Result<(), ServeError> {
        if self.recheck_due() {
            self.recheck_now();
        }
        let slot = coalesced.slots[index];
        let client = (client_token(slot.slot_gen, index), slot.client);
        let upstream = (upstream_token(slot.slot_gen, index), slot.upstream);
        let (first, second) = if slot.client_first {
            (client, upstream)
        } else {
            (upstream, client)
        };
        self.dispatch_coalesced_arm(index, slot.slot_gen, first)?;
        self.dispatch_coalesced_arm(index, slot.slot_gen, second)
    }

    fn dispatch_coalesced_arm(
        &mut self,
        index: usize,
        slot_gen: u64,
        (token, ready): (Token, Option<Readiness>),
    ) -> Result<(), ServeError> {
        if self.slots[index].slot_gen != slot_gen || self.slots[index].stage == SlotStage::Idle {
            return Ok(());
        }
        let Some(ready) = ready else {
            return Ok(());
        };
        self.dispatch_readiness(token, ready)
    }

    const fn finish_coalesced_batch(&mut self) {
        if let VisitState::Live { ops, .. } = self.visit {
            self.note_visit(ops);
        }
        self.visit = VisitState::idle();
        self.in_batch = false;
    }

    /// The single rearm site for a paused listener. It re-registers the
    /// withdrawn listener once the backoff has elapsed, so a transient accept
    /// failure is retried on a bounded cadence, never an immediate readiness
    /// hot loop. Because [`ServingLoop::pause_listener`] withdrew the listener from
    /// the poll registry, the matching call is `register` — `reregister`
    /// requires a previously registered source and fails on a withdrawn one.
    fn resume_listener(&mut self, now: Instant) -> Result<(), ServeError> {
        let ListenerArm::Paused { at } = self.listener_arm else {
            return Ok(());
        };
        if now < at {
            return Ok(());
        }
        self.listener_arm = ListenerArm::Registered;
        let Some(listener) = self.listener.as_mut() else {
            return Ok(());
        };
        self.poll
            .registry()
            .register(listener, LISTENER, Interest::READABLE)
            .map_err(Into::into)
    }

    fn dispatch_readiness(&mut self, token: Token, ready: Readiness) -> Result<(), ServeError> {
        if !self.in_batch {
            self.batch_gen = self.batch_gen.wrapping_add(1);
        }
        let raw = token.0;
        let local = raw & LOCAL_MASK;
        if raw == 0 {
            return self.accept_all();
        }
        if local == DNS_LOCAL {
            self.dns_event = true;
            return Ok(());
        }
        if local == SIGNAL_LOCAL {
            return self.on_sigterm();
        }
        let Some((index, upstream)) = live_slot_token(self, raw, local) else {
            return Ok(());
        };
        if ready.error {
            return dispatch_error_arm(self, index, upstream, ready);
        }
        dispatch_ready_arm(self, index, upstream, ready)
    }

    /// Opens (or joins) `index`'s complete-visit budget for the current poll
    /// batch: stamps the slot's batch generation, seals and counts the previous
    /// slot's visit, and installs a fresh budget. Returns `false` after
    /// re-arming `index` when this batch's visit was already sealed by another
    /// slot or its budget is spent, so the caller returns without dispatching.
    fn enter_visit(&mut self, index: usize, arm: RescheduleArm) -> bool {
        let first = self.slots[index].batch_seen != self.batch_gen;
        self.slots[index].batch_seen = self.batch_gen;
        if first {
            if let VisitState::Live { ops, .. } = self.visit {
                self.note_visit(ops);
            }
            self.visit = VisitState::live(index);
            #[cfg(test)]
            {
                self.slots[index].visits = self.slots[index].visits.saturating_add(1);
            }
            return true;
        }
        let live_here = matches!(
            self.visit,
            VisitState::Live { slot, .. } if slot == index
        );
        if live_here && !self.visit.exhausted() {
            return true;
        }
        self.reschedule(index, arm);
        false
    }

    /// Processes one SIGTERM observation: drains the retained self-pipe
    /// (bounded nonblocking reads), and on the first observation permanently
    /// stops admission, closes pending setups, cancels the retained DNS
    /// transport and fixes the monotonic shutdown deadline; every later
    /// observation only re-wakes the poll and never moves the deadline.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the listener deregistration fails.
    pub(crate) fn on_sigterm(&mut self) -> Result<(), ServeError> {
        self.drain_signal_pipe();
        if !matches!(self.shutdown, Shutdown::Serving) {
            return Ok(());
        }
        let now = Instant::now();
        self.shutdown = Shutdown::Draining {
            deadline: now + SHUTDOWN_GRACE,
        };
        self.stop_admission()?;
        self.close_pending_setups();
        self.cancel_dns_transport();
        Ok(())
    }

    /// Test-only writable handle to the SIGTERM self-pipe: writing one byte
    /// produces the identical readable edge on `signal_rx` that a real SIGTERM
    /// handler write would, so host tests drive the actual signal-observation
    /// path without a process-wide raise.
    #[cfg(test)]
    pub(crate) const fn signal_wake_mut(&mut self) -> Option<&mut UnixStream> {
        self.test_signal_wake.as_mut()
    }

    /// Test-only synchronisation point inside the shared startup window: arms
    /// a one-shot closure that fires exactly before the post-all-resolved
    /// zero-wait settlement recheck ([`Self::run_startup_window`]), so a test
    /// can deterministically deliver a SIGTERM byte to the self-pipe after the
    /// window has resolved every name but before the settlement turn decides
    /// Serve-vs-Terminated. Not a public control interface: `#[cfg(test)]`
    /// only, never set in a production build.
    #[cfg(test)]
    pub(crate) fn arm_pre_settlement_hook(&mut self, f: Box<dyn FnOnce()>) {
        self.pre_settlement = Some(f);
    }

    #[cfg(test)]
    pub(crate) fn arm_pre_poll_hook(&mut self, f: PrePollHook) {
        self.pre_poll = Some(f);
    }

    #[cfg(test)]
    pub(crate) fn test_dns_fd_readable(&self) -> bool {
        self.storage.dns().test_fd_readable()
    }

    #[cfg(test)]
    pub(crate) fn test_active_ordinal(&self) -> Option<usize> {
        self.storage.dns().active_ordinal()
    }

    #[cfg(test)]
    pub(crate) fn test_active_receiving(&self) -> bool {
        self.storage.dns().test_active_receiving()
    }

    /// Bounded nonblocking drain of the SIGTERM self-pipe: at most 64 bytes
    /// per observation, so a signal storm can never monopolize the shared poll
    /// turn while kernel coalescing keeps every drained byte at least one
    /// SIGTERM. A would-block or interrupted read is the benign empty/retry
    /// case; a real read error (e.g. `EBADF`) is *named* on [`Self`]
    /// ([`Self::signal_read_error`]) instead of being swallowed, so a broken
    /// self-pipe is visible rather than misread as "no signal pending".
    fn drain_signal_pipe(&mut self) {
        const DRAIN_CAP: usize = 64;
        let Some(rx) = self.signal_rx.as_mut() else {
            return;
        };
        let mut buf = [0u8; 16];
        let mut remaining = DRAIN_CAP;
        while remaining > 0 {
            let len = remaining.min(buf.len());
            match rx.read(&mut buf[..len]) {
                Ok(n) if n > 0 => remaining = remaining.saturating_sub(n),
                Ok(_) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    break;
                }
                Err(e) => {
                    self.signal_read_error = Some(e.kind());
                    break;
                }
            }
        }
    }

    /// The first real (non-benign) error observed draining the SIGTERM
    /// self-pipe, for host tests proving the drain names read errors exactly.
    #[cfg(test)]
    const fn signal_read_error(&self) -> Option<io::ErrorKind> {
        self.signal_read_error
    }

    /// Permanently stops admission: the listener socket is deregistered and
    /// dropped (owned sockets close once), so no new connection can be
    /// accepted for the rest of the process lifetime.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the listener deregistration fails.
    fn stop_admission(&mut self) -> Result<(), ServeError> {
        if let Some(mut listener) = self.listener.take() {
            match self.poll.registry().deregister(&mut listener) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }

    /// Closes every non-established slot at the first SIGTERM: pending setups
    /// (pre-Relay stages) have their sockets closed exactly once, established
    /// relay tunnels keep draining under unchanged deadlines, idle slots stay
    /// idle (nothing to release), and a slot already Closing is left to its
    /// own teardown rather than double-closed.
    fn close_pending_setups(&mut self) {
        for index in 0..self.slots.len() {
            match self.slots[index].stage {
                SlotStage::Idle | SlotStage::Relay | SlotStage::Closing => {}
                SlotStage::ReadingConnect
                | SlotStage::RunningDecision
                | SlotStage::Dialing
                | SlotStage::SendingConnected
                | SlotStage::ValidatingHello
                | SlotStage::WritingHello
                | SlotStage::Refusing(_) => self.close_slot(index),
            }
        }
    }

    /// Cancels the retained DNS transport: the active exchange and the open
    /// connection are cleared so no DNS deadline or refresh admission outlives
    /// the first SIGTERM, while the retained transport heap stays owned until
    /// process exit.
    fn cancel_dns_transport(&mut self) {
        self.storage.dns_mut().cancel_for_shutdown();
    }

    /// The typed exit decision while draining: a clean drain with no occupied
    /// slot exits 0 immediately; once the fixed shutdown deadline passes the
    /// remaining sockets are closed exactly once and the drain is declared a
    /// forced failure (exit 70).
    pub(crate) fn shutdown_exit(&mut self) -> Option<ShutdownExit> {
        let phase = self.shutdown;
        match phase {
            Shutdown::Serving => None,
            Shutdown::Draining { deadline } => {
                if Instant::now() >= deadline {
                    self.force_close_remaining_sockets();
                    Some(ShutdownExit::Forced)
                } else if self.storage.occupied() == 0 {
                    Some(ShutdownExit::Drained)
                } else {
                    None
                }
            }
        }
    }

    /// Closes every remaining owned socket in one sweep at the forced
    /// deadline: no established tunnel may outlive the shutdown grace.
    fn force_close_remaining_sockets(&mut self) {
        for index in 0..self.slots.len() {
            if self.slots[index].stage != SlotStage::Idle {
                self.close_slot(index);
            }
        }
    }

    /// Test-only seam: rewrites an already-draining shutdown deadline so the
    /// forced-closure decision can be exercised without waiting the grace.
    #[cfg(test)]
    pub(crate) const fn set_shutdown_deadline(&mut self, deadline: Instant) {
        if let Shutdown::Draining { deadline: stored } = &mut self.shutdown {
            *stored = deadline;
        }
    }

    /// Test-only seam: installs an established open-gate relay in `index` over
    /// real ready sockets, so runtime-level owner-turn composition fixtures
    /// can drive actual relay work through [`crate::runtime::owner::Runtime::turn`]
    /// without reaching through this module's private slot fields. Mirrors the
    /// `open_relay` test helper for callers outside the serving tests module.
    #[cfg(all(test, feature = "alloc-witness"))]
    pub(crate) fn test_setup_relay(
        &mut self,
        index: usize,
        up: TcpStream,
        client: TcpStream,
    ) -> Result<(), ServeError> {
        {
            let ws = &mut self.slots[index];
            ws.upstream = Some(up);
            ws.client = Some(client);
            ws.stage = SlotStage::Relay;
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.gate.on_connect_head(4);
            ws.gate.on_authorized();
            ws.gate.on_upstream_connected();
            ws.gate.on_response_ok();
            ws.gate.on_hello_validated(ValidatedHello::test_new(10));
            ws.gate.upstream_write(6);
        }
        self.register_upstream(index)?;
        self.register_client(index)
    }

    /// Test-only way for owner-turn fixtures to arm an expired idle deadline
    /// on `index` without reaching through this module's private slot fields.
    #[cfg(all(test, feature = "alloc-witness"))]
    pub(crate) fn test_mark_idle_expired(&mut self, index: usize) {
        self.slots[index].idle_deadline = Some(Instant::now() - Duration::from_millis(1));
        self.sync_live_deadline(index);
    }

    /// Test-only visibility into whether a seeded slot was swept closed.
    #[cfg(all(test, feature = "alloc-witness"))]
    pub(crate) fn test_slot_closed(&self, index: usize) -> bool {
        self.slots[index].client.is_none()
    }

    #[cfg(all(test, feature = "alloc-witness"))]
    pub(crate) fn test_slot_visits(&self, index: usize) -> u16 {
        self.slots[index].visits
    }

    /// Queues `kind` as the next injected accept error (LIFO) for the
    /// accept-loop policy tests. Test-only: the queue is fixed-size, and empty
    /// on every production and witness path, so it never allocates.
    #[cfg(test)]
    const fn inject_accept_fault(&mut self, kind: io::ErrorKind) {
        self.accept_faults[self.accept_fault_count] = Some(kind);
        self.accept_fault_count += 1;
    }

    /// Takes the most recently injected accept error, if any. Test-only.
    #[cfg(test)]
    const fn take_injected_accept_fault(&mut self) -> Option<io::ErrorKind> {
        if self.accept_fault_count == 0 {
            return None;
        }
        self.accept_fault_count -= 1;
        self.accept_faults[self.accept_fault_count].take()
    }

    fn accept_all(&mut self) -> Result<(), ServeError> {
        if self.accept_paused() {
            return Ok(());
        }
        loop {
            if self.accept_hold()? {
                return Ok(());
            }
            if self.accept_once()? {
                return Ok(());
            }
        }
    }

    fn accept_paused(&self) -> bool {
        // A paused accept stays paused: no readiness edge may admit a client
        // before `resume_listener` clears the backoff.
        if let ListenerArm::Paused { at } = self.listener_arm
            && Instant::now() < at
        {
            return true;
        }
        false
    }

    fn accept_hold(&mut self) -> Result<bool, ServeError> {
        if self.block_all_latched() {
            self.progress.accrue(1);
            return Ok(true);
        }
        if self.recheck_due() {
            self.reregister_listener()?;
            return Ok(true);
        }
        Ok(false)
    }

    fn accept_once(&mut self) -> Result<bool, ServeError> {
        match self.accept_step() {
            AcceptStep::Idle => return Ok(true),
            AcceptStep::Admitted(stream, addr) => {
                self.progress.accrue(1);
                self.admit(stream, addr.ip());
            }
            AcceptStep::WouldBlock => {
                self.progress.accrue(1);
                return Ok(true);
            }
            AcceptStep::Failed(kind) => {
                self.progress.accrue(1);
                if accept_fault(kind) == AcceptFault::Pause {
                    self.pause_listener(Instant::now())?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn accept_step(&mut self) -> AcceptStep {
        #[cfg(test)]
        let injected = self.take_injected_accept_fault();
        #[cfg(not(test))]
        let injected: Option<io::ErrorKind> = None;
        let accepted = if let Some(kind) = injected {
            Err(io::Error::from(kind))
        } else {
            let Some(listener) = &self.listener else {
                return AcceptStep::Idle;
            };
            listener.accept()
        };
        match accepted {
            Ok((stream, addr)) => AcceptStep::Admitted(stream, addr),
            Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => AcceptStep::WouldBlock,
            Err(ref err) => AcceptStep::Failed(err.kind()),
        }
    }

    /// Puts the listener into its bounded accept pause: the pause is armed at
    /// `now + ACCEPT_BACKOFF` and the listener is withdrawn from the poll
    /// registry (one state, so the rearm cannot choose `reregister` for a
    /// withdrawn source). A level-triggered readability edge therefore cannot
    /// spin the turn loop while paused. [`ServingLoop::resume_listener`] is the only
    /// site that clears the pause and re-registers once it has elapsed. A
    /// `NotFound` deregistration means the listener was not registered, which is
    /// the same paused state; any other registry error is propagated and the
    /// turn fails closed with the pause still armed.
    fn pause_listener(&mut self, now: Instant) -> Result<(), ServeError> {
        self.listener_arm = ListenerArm::Paused {
            at: now + ACCEPT_BACKOFF,
        };
        let Some(listener) = self.listener.as_mut() else {
            return Ok(());
        };
        match self.poll.registry().deregister(listener) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    fn admit(&mut self, stream: TcpStream, peer: IpAddr) {
        let now = Instant::now();
        match self.storage.accept(now, peer) {
            Err(_) => {
                let client = stream.peer_addr().ok();
                let secs = self.storage.cache_secs(now);
                let mut s = stream;
                write_all_bounded(&mut s, BODY_503);
                self.storage
                    .logs_mut()
                    .reject(secs, RejectReason::Capacity, client, None);
                self.note_occupancy(now);
            }
            Ok(slot) => {
                let index = ServeStorage::slot_index(&slot);
                let setup_deadline = self.storage.setup_deadline(&slot).map(Deadline::limit);
                self.apply_slot_deadline(index, |ws| {
                    ws.setup_deadline = setup_deadline;
                });
                let ws = &mut self.slots[index];
                ws.slot_gen = ws.slot_gen.wrapping_add(1) & GEN_FIELD_MASK;
                ws.capture = SlotCapture::fresh(index, ws.slot_gen);
                ws.handle = Some(slot);
                ws.client = Some(stream);
                ws.stage = SlotStage::ReadingConnect;
                if self.register_client(index).is_err() {
                    self.close_slot(index);
                }
                self.note_occupancy(now);
            }
        }
    }

    /// Evaluates the slot/setup capacity thresholds after an occupancy
    /// transition at `now`.
    fn note_occupancy(&mut self, now: Instant) {
        let secs = self.storage.cache_secs(now);
        let occupied = self.storage.occupied();
        let pending = self.storage.pending();
        self.storage
            .logs_mut()
            .note_capacity(secs, occupied, pending);
    }

    fn register_client(&mut self, index: usize) -> Result<(), ServeError> {
        let Some((client, token)) = self.slots[index].side_pair(index, Side::Client) else {
            return Ok(());
        };
        self.poll
            .registry()
            .register(client, token, Interest::READABLE | Interest::WRITABLE)
            .map_err(Into::into)
    }

    fn register_upstream(&mut self, index: usize) -> Result<(), ServeError> {
        let Some((upstream, token)) = self.slots[index].side_pair(index, Side::Upstream) else {
            return Ok(());
        };
        self.poll
            .registry()
            .register(upstream, token, Interest::READABLE | Interest::WRITABLE)
            .map_err(Into::into)
    }

    fn reregister_listener(&mut self) -> Result<(), ServeError> {
        if let Some(listener) = self.listener.as_mut() {
            self.poll
                .registry()
                .reregister(listener, LISTENER, Interest::READABLE)?;
        }
        Ok(())
    }

    fn reregister_client(&mut self, index: usize) -> Result<(), ServeError> {
        let Some((client, token)) = self.slots[index].side_pair(index, Side::Client) else {
            return Ok(());
        };
        self.poll
            .registry()
            .reregister(client, token, Interest::READABLE | Interest::WRITABLE)
            .map_err(Into::into)
    }

    fn reregister_upstream(&mut self, index: usize) -> Result<(), ServeError> {
        let Some((upstream, token)) = self.slots[index].side_pair(index, Side::Upstream) else {
            return Ok(());
        };
        self.poll
            .registry()
            .reregister(upstream, token, Interest::READABLE | Interest::WRITABLE)
            .map_err(Into::into)
    }

    fn buf_room(&mut self, index: usize) -> usize {
        let ws = &mut self.slots[index];
        if ws.fwd > 0 && HOLD_CAP - ws.buf_len < READ_CHUNK {
            ws.compact();
        }
        HOLD_CAP - ws.buf_len
    }

    /// Whether `index`'s visit is live and has consumed its complete budget.
    const fn visit_exhausted(&self, index: usize) -> bool {
        matches!(
            self.visit,
            VisitState::Live { slot, .. } if slot == index && self.visit.exhausted()
        )
    }

    /// Records one attempted read/write syscall on `index` into its visit, if
    /// that visit is live. Deadline sweeps and non-connection dispatches (no
    /// live visit) are unbudgeted.
    fn note_op(&mut self, index: usize, bytes: usize) {
        if matches!(
            self.visit,
            VisitState::Live { slot, .. } if slot == index
        ) {
            self.visit = self.visit.note(bytes);
        }
    }

    /// Folds one successful relay-phase write into the slot's name incident
    /// report window (§Configuration & DNS): only `SlotStage::Relay` writes are
    /// tunnel payload bytes — the CONNECT request, the CONNECT response, and
    /// refusal bodies are excluded. The slot's committed peer ordinal and
    /// generation stamp attribute the bytes to the exact tunnel and name.
    fn note_incident_tunnel_bytes(&mut self, index: usize, bytes: u64, secs: u64) {
        let Some(name) = self.slots[index].report_name else {
            return;
        };
        if self.slots[index].stage != SlotStage::Relay {
            return;
        }
        let slot_gen = self.slots[index].slot_gen;
        self.storage
            .incident_report_mut()
            .note_tunnel_bytes(name, index, slot_gen, bytes, secs);
    }

    /// The byte room left in `index`'s live visit; `default` when the visit is
    /// not live, so a single read/write slice can never push a live visit past
    /// the canonical 64 KiB bound.
    fn io_room(&self, index: usize, default: usize) -> usize {
        if let VisitState::Live { slot, bytes, .. } = self.visit
            && slot == index
        {
            (VISIT_BYTES as usize)
                .saturating_sub(bytes as usize)
                .min(default)
        } else {
            default
        }
    }

    /// The bounded byte room for one coarse direct-into-slab read on `index`:
    /// at most `READ_CHUNK`, capped by the slab's free tail (`slab_room`) and
    /// the visit's remaining byte budget. A relay read is always paired with
    /// the flush write that drains it in the same visit, so once the live
    /// visit has more than `MIN_BUF_ROOM` left the read is bounded to
    /// `(rem / 2).min(READ_CHUNK)`, leaving at least half the remaining budget
    /// for the flush. A return of 0 means no read should be attempted now (the
    /// paired flush owns the remaining budget, so the caller re-arms instead).
    fn read_room(&self, index: usize, slab_cap: usize, slab_len: usize) -> usize {
        let slab_room = slab_cap - slab_len;
        let rem = self.io_room(index, usize::MAX);
        if self.slots[index].stage == SlotStage::Relay {
            if rem <= MIN_BUF_ROOM {
                0
            } else {
                (rem / 2).min(READ_CHUNK).min(slab_room)
            }
        } else {
            rem.min(READ_CHUNK).min(slab_room)
        }
    }

    /// Pre-dispatch bound: the timer/DNS recheck must rejoin the turn
    /// before the next visit would push cumulative work past the canonical
    /// [`TIMER_RECHECK_EVERY`] units, where one visit adds at most
    /// `1 + VISIT_OPS` units. Checked *before* dispatching, so the sweep never
    /// lands after work has already crossed 256.
    const fn recheck_due(&self) -> bool {
        self.progress.due()
    }

    /// Runs the deadline sweep and resets the work-since-recheck counter.
    fn recheck_now(&mut self) {
        #[cfg(test)]
        {
            self.max_work_since_recheck = self
                .max_work_since_recheck
                .max(self.progress.work_since_recheck);
        }
        self.expire_sweep(Instant::now());
        self.progress.work_since_recheck = 0;
    }

    /// Counts one ready-slot visit plus its I/O operations into the running
    /// work-since-recheck total. Called on the seal of a visit —
    /// when a different slot opens its own, or at end of batch — so each slot
    /// counts exactly once per poll batch.
    const fn note_visit(&mut self, ops: u16) {
        self.progress.accrue(ops);
    }

    /// Re-arms poll interest on a budget-exhausted or re-queued slot so its
    /// unfinished work reschedules without waiting for a fresh readiness edge
    /// (§Architecture). Re-registers only the side(s) named by the
    /// arm: a direction still holding pending/readable work gets its
    /// `EPOLL_CTL_MOD`, while the untouched, satisfied side keeps its existing
    /// registration, so a later readiness transition still raises a fresh edge
    /// A re-registration failure leaves the slot without
    /// interest and is unclosable-only-once: a `Both` re-arm registers the
    /// client first and, on error, closes and returns before the upstream
    /// register is attempted, so a first-arm failure never double-closes via
    /// the second.
    fn reschedule(&mut self, index: usize, arm: RescheduleArm) {
        #[cfg(test)]
        {
            self.reschedule_client_arms =
                self.reschedule_client_arms
                    .saturating_add(u64::from(matches!(
                        arm,
                        RescheduleArm::Client | RescheduleArm::Both
                    )));
            self.reschedule_upstream_arms =
                self.reschedule_upstream_arms
                    .saturating_add(u64::from(matches!(
                        arm,
                        RescheduleArm::Upstream | RescheduleArm::Both
                    )));
        }
        match arm {
            RescheduleArm::Client => {
                if self.reregister_client(index).is_err() {
                    self.close_slot(index);
                }
            }
            RescheduleArm::Upstream => {
                if self.reregister_upstream(index).is_err() {
                    self.close_slot(index);
                }
            }
            RescheduleArm::Both => {
                if self.reregister_client(index).is_err() {
                    self.close_slot(index);
                    return;
                }
                if self.reregister_upstream(index).is_err() {
                    self.close_slot(index);
                }
            }
        }
    }

    /// The re-arm for a client-driven visit: the client interest is always
    /// re-registered because its edge was consumed this visit; the upstream
    /// interest is additionally re-registered while buffered client bytes still
    /// await forwarding, since a partial flush can leave a still-writable
    /// upstream edge consumed without an automatic `WouldBlock` re-arm
    /// A drained buffer (`fwd >= buf_len`) means only the
    /// client carries pending work.
    fn client_visit_reschedule_arm(&self, index: usize) -> RescheduleArm {
        if self.slots[index].fwd < self.slots[index].buf_len {
            RescheduleArm::Both
        } else {
            RescheduleArm::Client
        }
    }

    fn client_readable(&mut self, index: usize) -> Result<(), ServeError> {
        if self.clamp_on_latch(index) {
            return Ok(());
        }
        loop {
            if client_readable_step(self, index)? == ClientStep::Return {
                return Ok(());
            }
        }
    }

    fn append_client_bytes(&mut self, index: usize, bytes: &[u8]) {
        let ws = &mut self.slots[index];
        if ws.buf_len + bytes.len() > HOLD_CAP {
            ws.compact();
            debug_assert!(
                ws.buf_len + bytes.len() <= HOLD_CAP,
                "compaction must free enough room for the incoming client bytes"
            );
        }
        ws.buf[ws.buf_len..ws.buf_len + bytes.len()].copy_from_slice(bytes);
        ws.buf_len += bytes.len();
    }

    fn buffer_and_parse(&mut self, index: usize, bytes: &[u8]) -> Result<(), ServeError> {
        if !bytes.is_empty() {
            self.append_client_bytes(index, bytes);
        }
        let head = {
            let ws = &mut self.slots[index];
            let start = ws.parse_rel;
            let end = ws.buf_len;
            if end > start {
                let res = ws.parser.feed(&ws.buf[start..end]);
                ws.parse_rel = end;
                res
            } else {
                Ok(ConnectParseStep::Incomplete)
            }
        };
        match head {
            Ok(ConnectParseStep::Complete { head_len }) => {
                let slot = &mut self.slots[index];
                slot.head_len = head_len;
                slot.insp_rel = head_len;
                slot.hello_consumed = 0;
                slot.gate.on_connect_head(head_len);
                slot.stage = SlotStage::RunningDecision;
                self.run_decision(index)
            }
            Ok(ConnectParseStep::Incomplete) => Ok(()),
            Err(err) => {
                self.refuse_illegal_connect(
                    index,
                    AnyIllegalCause::ConnectParse(ConnectHeadReason::from_connect_error(&err)),
                    Refusal::BadRequest,
                    self.slots[index].approved,
                );
                Ok(())
            }
        }
    }

    const fn block_all_latched(&self) -> bool {
        self.storage.enforcement().block_all()
    }

    fn clamp_on_latch(&mut self, index: usize) -> bool {
        if !self.block_all_latched() {
            return false;
        }
        if self.slots[index].stage != SlotStage::Idle
            && self.slots[index].stage != SlotStage::Closing
        {
            self.close_slot(index);
        }
        true
    }

    fn stop_block_all(&mut self) {
        if !self.block_all_latched() {
            return;
        }
        self.stop_admission_latched();
        for index in 0..self.slots.len() {
            if self.slots[index].stage != SlotStage::Idle
                && self.slots[index].stage != SlotStage::Closing
            {
                self.close_slot(index);
            }
        }
    }

    fn stop_admission_latched(&mut self) {
        let _ = self.stop_admission();
    }

    fn stop_domain_block(&mut self, ordinal: DomainOrdinal) {
        for index in 0..self.slots.len() {
            if self.slots[index].stage != SlotStage::Idle
                && self.slots[index].stage != SlotStage::Closing
                && self.slot_ordinal(index) == Some(ordinal)
            {
                self.close_slot(index);
            }
        }
    }

    fn slot_ordinal(&self, index: usize) -> Option<DomainOrdinal> {
        let slot = &self.slots[index];
        slot.approved.as_ref()?;
        let raw = slot.report_name?;
        self.storage.enforcement().control().ordinal(raw)
    }

    fn any_illegal(&mut self, index: usize, cause: AnyIllegalCause) -> Effect {
        let violation = Violation::AnyIllegal { cause };
        let secs = self.storage.cache_secs(Instant::now());
        let effect = {
            let slot = &mut self.slots[index];
            let en = self.storage.enforcement_mut();
            en.decide(&mut slot.first_slot, violation, secs)
        };
        self.stamp_capture(index, CapturedFact::AnyIllegal(cause), effect);
        if matches!(effect, Effect::Block { scope: Scope::All }) {
            self.stop_block_all();
        }
        effect
    }

    fn project_tripwire(&mut self, index: usize, violation: Violation) -> Effect {
        let secs = self.storage.cache_secs(Instant::now());
        let effect = {
            let slot = &mut self.slots[index];
            let en = self.storage.enforcement_mut();
            en.decide(&mut slot.first_slot, violation, secs)
        };
        if let Some(fact) = captured_fact(violation) {
            self.stamp_capture(index, fact, effect);
        }
        match effect {
            Effect::Block { scope: Scope::All } => self.stop_block_all(),
            Effect::Block {
                scope: Scope::Connection,
            } => self.close_slot(index),
            Effect::Block {
                scope: Scope::Domain,
            } => {
                if let Violation::EarlyUpstreamData { ordinal } | Violation::Ja4Change { ordinal } =
                    violation
                {
                    self.stop_domain_block(ordinal);
                    if self.slots[index].stage != SlotStage::Idle
                        && self.slots[index].stage != SlotStage::Closing
                    {
                        self.close_slot(index);
                    }
                } else {
                    self.close_slot(index);
                }
            }
            _ => {}
        }
        effect
    }

    fn stamp_capture(&mut self, index: usize, fact: CapturedFact, effect: Effect) {
        let suppressed = {
            let ws = &mut self.slots[index];
            if ws.capture.detail.is_some() {
                true
            } else {
                ws.capture = SlotCapture {
                    slot: index,
                    generation: ws.slot_gen,
                    detail: Some(CapturedDetail { fact, effect }),
                };
                false
            }
        };
        if suppressed {
            self.storage.enforcement_mut().note_suppressed_detail();
        }
    }

    fn run_decision(&mut self, index: usize) -> Result<(), ServeError> {
        let Some(request) = self.decision_request(index) else {
            return Ok(());
        };
        let resolved = self.storage.resolve_request(&request);
        let approved = *resolved.request().fixed_hostname();
        let approved_port = resolved.request().port();
        let ordinal = resolved
            .ordinal()
            .and_then(|i| self.storage.enforcement().control().ordinal(i));
        if let Some(ordinal) = ordinal
            && self.storage.enforcement().is_blocked(ordinal)
        {
            self.refuse_blocked(index, ordinal, approved);
            return Ok(());
        }
        let now = Instant::now();
        let Some(slot) = self.slots[index].handle.as_ref() else {
            return Ok(());
        };
        let phase = self.storage.decide(slot, &resolved, now);
        let observed = match &phase {
            Ok(AdmissionVerdict::Peer { family, .. }) => {
                ordinal.and_then(|_| resolved.peer_state(*family, now))
            }
            _ => None,
        };
        self.apply_decision(
            index,
            &phase,
            DecisionState {
                ordinal,
                now,
                approved,
                approved_port,
                observed,
            },
        )
    }

    fn decision_request(&mut self, index: usize) -> Option<ConnectRequest> {
        self.slots[index].handle.as_ref()?;
        match self.slots[index].parser.result().copied() {
            Some(Ok(request)) => Some(request),
            Some(Err(err)) => {
                self.refuse_illegal_connect(
                    index,
                    AnyIllegalCause::ConnectParse(ConnectHeadReason::from_connect_error(&err)),
                    Refusal::BadRequest,
                    self.slots[index].approved,
                );
                None
            }
            None => {
                self.project_tripwire(index, Violation::MissingParseResult);
                self.close_slot(index);
                None
            }
        }
    }

    fn refuse_blocked(&mut self, index: usize, ordinal: DomainOrdinal, approved: ApprovedHostname) {
        self.storage.enforcement_mut().note_domain_block(ordinal);
        self.refuse_with_hostname(index, Refusal::Forbidden, approved);
    }

    fn refuse_illegal_connect(
        &mut self,
        index: usize,
        cause: AnyIllegalCause,
        refusal: Refusal,
        hostname: Option<ApprovedHostname>,
    ) {
        let client = self.slots[index].client.as_ref();
        let client = client.and_then(|socket| socket.peer_addr().ok());
        self.any_illegal(index, cause);
        if self.block_all_latched() {
            let secs = self.storage.cache_secs(Instant::now());
            self.storage.logs_mut().reject(
                secs,
                refusal.descriptor().reason,
                client,
                hostname.as_ref().map(ApprovedHostname::as_str),
            );
            self.close_slot(index);
        } else if let Some(hostname) = hostname {
            self.refuse_with_hostname(index, refusal, hostname);
        } else {
            self.refuse(index, refusal);
        }
    }

    fn apply_decision(
        &mut self,
        index: usize,
        phase: &Result<AdmissionVerdict, DecideError>,
        state: DecisionState,
    ) -> Result<(), ServeError> {
        match phase {
            Err(_) | Ok(AdmissionVerdict::CandidatesExhausted) => {
                self.refuse_with_hostname(index, Refusal::DialFailed, state.approved);
                Ok(())
            }
            Ok(AdmissionVerdict::Forbidden) => {
                self.refuse_illegal_connect(
                    index,
                    AnyIllegalCause::HostNotAllowlisted,
                    Refusal::Forbidden,
                    Some(state.approved),
                );
                Ok(())
            }
            Ok(AdmissionVerdict::NoBinding) => {
                self.refuse_with_hostname(index, Refusal::NoResolvedAddresses, state.approved);
                Ok(())
            }
            Ok(AdmissionVerdict::DeadlineExhausted) => {
                self.refuse_with_hostname(index, Refusal::SetupTimeout, state.approved);
                Ok(())
            }
            Ok(AdmissionVerdict::Peer {
                addr,
                connect_deadline,
                ..
            }) => {
                self.note_peer_freshness(state.observed, state.ordinal, state.now, index);
                {
                    let slot = &mut self.slots[index];
                    slot.report_name = state.ordinal.map(DomainOrdinal::get);
                    slot.approved = Some(state.approved);
                    slot.approved_port = state.approved_port;
                    slot.gate.on_authorized();
                    slot.stage = SlotStage::Dialing;
                }
                self.apply_slot_deadline(index, |ws| {
                    ws.connect_deadline = Some(*connect_deadline);
                });
                self.dial_checked(index, *addr)
            }
        }
    }

    /// Folds the admitted peer's selected-entry freshness into the persistent
    /// "serving from a stale cache entry" monitor level bit: a
    /// `StaleServing` observation latches the bit, a `Fresh` observation clears it.
    /// `Empty`/`Retired` and `None` are unreachable on a granted `Peer`
    /// (usable-peer gates on `Fresh | StaleServing`) and are no-ops. A first
    /// admission on a `StaleServing` entry also records a stale-binding admission in
    /// the name's incident report window (§Configuration & DNS): retries
    /// (the slot already carries a `connect_family`) and relay activity are
    /// not admissions. The state arrives from the bound-context observation
    /// ([`crate::runtime::tunnel::ResolvedRequest::peer_state`]); this helper never
    /// re-reads the cache, clock, or ordinal chain.
    fn note_peer_freshness(
        &mut self,
        observed: Option<EntryState>,
        ordinal: Option<DomainOrdinal>,
        now: Instant,
        index: usize,
    ) {
        let Some(ordinal) = ordinal else {
            return;
        };
        match observed {
            Some(EntryState::StaleServing) => {
                self.storage.enforcement_mut().note_serving_stale();
                if self.slots[index].connect_family.is_none() {
                    let secs = self.storage.cache_secs(now);
                    self.storage
                        .incident_report_mut()
                        .note_stale_admission(ordinal.get(), secs);
                }
            }
            Some(EntryState::Fresh) => self.storage.enforcement_mut().note_serving_fresh(),
            Some(EntryState::Empty | EntryState::Retired) | None => {}
        }
    }

    /// One failed upstream establishment on a Dialing slot: drop the failed
    /// socket, record the failed attempt family back into the slot-carried
    /// ledger, and re-run the decision against the advanced cursor (M1).
    /// A decision path that never granted a family is a synthetic/bypass dial;
    /// it keeps the pre-retry single-failure refusal. Never replaces a peer the
    /// gate has already committed to.
    fn fail_current_attempt(&mut self, index: usize) -> Result<(), ServeError> {
        if self.slots[index].stage != SlotStage::Dialing {
            return Ok(());
        }
        let family = self.slots[index].connect_family;
        self.slots[index].upstream = None;
        if let Some(handle) = self.slots[index].handle.as_ref()
            && let Some(family) = family
        {
            if self.storage.record_attempt(handle, family).is_err() {
                self.refuse(index, Refusal::DialFailed);
                return Ok(());
            }
            self.run_decision(index)
        } else {
            self.refuse(index, Refusal::DialFailed);
            Ok(())
        }
    }

    fn dial(&mut self, index: usize, addr: NumericAddr) -> Result<(), ServeError> {
        let ip = match addr {
            NumericAddr::V4(a) => IpAddr::V4(a),
            NumericAddr::V6(a) => IpAddr::V6(a),
        };
        let sock = SocketAddr::new(ip, self.slots[index].approved_port);
        self.slots[index].connect_family = Some(match addr {
            NumericAddr::V4(_) => Family::A,
            NumericAddr::V6(_) => Family::Aaaa,
        });
        let now = Instant::now();
        let setup = self.slots[index]
            .handle
            .as_ref()
            .and_then(|h| self.storage.setup_deadline(h))
            .unwrap_or_else(|| Deadline::setup(now));
        self.apply_slot_deadline(index, |ws| {
            ws.connect_deadline = Some(Deadline::connect_attempt(now, setup));
        });
        match TcpStream::connect(sock) {
            Ok(stream) => {
                if stream.set_nodelay(true).is_err() {
                    return self.fail_current_attempt(index);
                }
                self.slots[index].upstream = Some(stream);
                self.slots[index].dest_ip = Some(addr);
                if self.slots[index].ja4_pending && self.maybe_record_ja4_baseline(index) {
                    return Ok(());
                }
                if self.register_upstream(index).is_err() {
                    self.close_slot(index);
                }
                Ok(())
            }
            Err(_) => self.fail_current_attempt(index),
        }
    }

    fn dial_checked(&mut self, index: usize, addr: NumericAddr) -> Result<(), ServeError> {
        let Some(Ok(request)) = self.slots[index].parser.result().copied() else {
            self.refuse(index, Refusal::DialFailed);
            return Ok(());
        };
        let resolved = self.storage.resolve_request(&request);
        let approved = *resolved.request().fixed_hostname();
        match resolved.dial_admits(addr, Instant::now()) {
            Ok(true) => self.dial(index, addr),
            Ok(false) => {
                self.refuse_with_hostname(index, Refusal::NoResolvedAddresses, approved);
                Ok(())
            }
            Err(_) => {
                self.refuse_with_hostname(index, Refusal::DialFailed, approved);
                Ok(())
            }
        }
    }

    fn upstream_writable(&mut self, index: usize) -> Result<(), ServeError> {
        if self.clamp_on_latch(index) {
            return Ok(());
        }
        match self.slots[index].stage {
            SlotStage::Dialing => match self.upstream_connectedness(index) {
                ConnectState::Pending => Ok(()),
                ConnectState::Failed => self.fail_current_attempt(index),
                ConnectState::Connected => {
                    if self.slots[index]
                        .connect_deadline
                        .is_some_and(|d| d.is_expired(Instant::now()))
                    {
                        return self.fail_current_attempt(index);
                    }
                    self.slots[index].gate.on_upstream_connected();
                    let ws = &mut self.slots[index];
                    ws.down_off = 0;
                    ws.down[..BODY_200.len()].copy_from_slice(BODY_200);
                    ws.down_len = BODY_200.len();
                    ws.stage = SlotStage::SendingConnected;
                    self.flush_down(index);
                    let sent = {
                        let ws = &self.slots[index];
                        ws.stage == SlotStage::SendingConnected && ws.down_len == 0
                    };
                    if sent {
                        let ws = &mut self.slots[index];
                        ws.gate.on_response_ok();
                        ws.stage = SlotStage::ValidatingHello;
                        return self.enter_validating_hello(index);
                    }
                    Ok(())
                }
            },
            SlotStage::WritingHello => {
                self.flush_client_upstream(index);
                Ok(())
            }
            SlotStage::Relay => {
                self.flush_client_upstream(index);
                self.finish_drain(index);
                self.maybe_close_drained(index);
                if self.slots[index].stage == SlotStage::Relay
                    && self.slots[index].fwd >= self.slots[index].buf_len
                {
                    return self.client_readable(index);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn upstream_readable(&mut self, index: usize) -> Result<(), ServeError> {
        if self.clamp_on_latch(index) {
            return Ok(());
        }
        if self.slots[index].gate.is_open() {
            return self.relay_upstream_to_client(index);
        }
        match self.slots[index].stage {
            SlotStage::Dialing => match self.upstream_connectedness(index) {
                ConnectState::Pending => Ok(()),
                ConnectState::Failed => self.fail_current_attempt(index),
                ConnectState::Connected => self.observe_upstream_read(index),
            },
            _ => self.observe_upstream_read(index),
        }
    }

    fn upstream_connectedness(&self, index: usize) -> ConnectState {
        self.slots[index]
            .upstream
            .as_ref()
            .map_or(ConnectState::Failed, |up| match up.take_error() {
                Ok(None) => match up.peer_addr() {
                    Ok(_) => ConnectState::Connected,
                    Err(ref err) if err.kind() == io::ErrorKind::NotConnected => {
                        ConnectState::Pending
                    }
                    Err(_) => ConnectState::Failed,
                },
                Ok(Some(_)) | Err(_) => ConnectState::Failed,
            })
    }

    fn observe_upstream_read(&mut self, index: usize) -> Result<(), ServeError> {
        let mut scratch = [0u8; CHUNK];
        loop {
            if self.visit_exhausted(index) {
                self.reschedule(index, RescheduleArm::Upstream);
                return Ok(());
            }
            let outcome = classify_read(&self.read_upstream(index, &mut scratch));
            self.note_op(index, 0);
            match outcome {
                ReadOutcome::Activity(activity) => {
                    let activity_kind = match activity {
                        Activity::Data => ActivityKind::Data,
                        Activity::Eof => ActivityKind::Eof,
                        Activity::Reset => ActivityKind::Reset,
                    };
                    let approved = self.slots[index].approved;
                    let validated = self.slots[index].gate.hello_end().is_some();
                    {
                        let ws = &mut self.slots[index];
                        ws.gate.observe_upstream_activity(activity);
                    }
                    let peer = self.slots[index]
                        .upstream
                        .as_ref()
                        .and_then(|u| u.peer_addr().ok());
                    if activity == Activity::Data {
                        let violation = if validated {
                            self.slot_ordinal(index)
                                .map_or(Violation::Unattributed, |ordinal| {
                                    Violation::EarlyUpstreamData { ordinal }
                                })
                        } else {
                            Violation::EvidenceInsufficient
                        };
                        self.project_tripwire(index, violation);
                    }
                    let secs = self.storage.cache_secs(Instant::now());
                    let hostname = approved.as_ref().map(ApprovedHostname::as_str);
                    self.storage
                        .logs_mut()
                        .early_activity(secs, hostname, peer, activity_kind);
                    self.close_slot(index);
                    return Ok(());
                }
                ReadOutcome::Failed => {
                    if self.slots[index].stage == SlotStage::Dialing {
                        self.refuse(index, Refusal::DialFailed);
                        return Ok(());
                    }
                    self.close_slot(index);
                    return Ok(());
                }
                ReadOutcome::Wait => return Ok(()),
                ReadOutcome::Retry => {}
            }
        }
    }

    fn read_upstream(&mut self, index: usize, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(test)]
        if !self.slots[index].test_reads.is_empty() {
            return self.slots[index].test_reads.pop().expect("read injected");
        }
        self.slots[index].upstream.as_mut().map_or_else(
            || Err(io::Error::from(io::ErrorKind::WouldBlock)),
            |up| up.read(buf),
        )
    }

    fn buffer_and_validate(&mut self, index: usize, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.append_client_bytes(index, bytes);
        }
        let inspection = {
            let ws = &mut self.slots[index];
            let start = ws.insp_rel;
            let end = ws.buf_len;
            if end > start {
                let res = ws.inspector.feed(&ws.buf[start..end]);
                ws.insp_rel = end;
                res
            } else {
                Ok(HelloParseStep::NeedMore)
            }
        };
        match inspection {
            Err(err) => {
                self.reject_hello(index, HelloRejectReason::from_client_hello_error(&err));
            }
            Ok(HelloParseStep::NeedMore) => {}
            Ok(HelloParseStep::Complete { consumed }) => {
                self.slots[index].hello_consumed = consumed;
                self.hello_complete(index);
            }
        }
    }

    fn hello_complete(&mut self, index: usize) {
        let Some(approved) = self.slots[index].approved else {
            self.project_tripwire(index, Violation::MissingParseResult);
            self.close_slot(index);
            return;
        };
        let verdict = self.slots[index].inspector.hello().map(|hello| {
            client_hello::validate(hello, &approved, self.storage.config().require_pqc_offer())
        });
        let accepted = match verdict {
            Some(Ok(accepted)) => accepted,
            Some(Err(err)) => {
                self.reject_hello(index, HelloRejectReason::from_client_hello_error(&err));
                return;
            }
            None => {
                self.project_tripwire(index, Violation::MissingParseResult);
                self.close_slot(index);
                return;
            }
        };
        let ws = &mut self.slots[index];
        let end = ws.head_len + ws.hello_consumed;
        ws.gate
            .on_hello_validated(ValidatedHello::new(accepted, end));
        ws.stage = SlotStage::WritingHello;
        ws.fwd = ws.head_len - ws.buf_base;
        if !self.maybe_record_ja4_baseline(index) {
            self.flush_client_upstream(index);
        }
    }

    /// Records the JA4 baseline for the slot's connection, or
    /// defers it when the dial has not yet established `dest_ip`. Called from
    /// [`Self::hello_complete`] (the pipelined-hello edge) and again from
    /// [`Self::dial`] on a successful connect when the hello completed first.
    /// The `ja4_seen` latch bounds the record to at most once per connection;
    /// the record keys on the established `dest_ip`, so the baseline can never
    /// hold a wrong or missing IP. A `Seed` outcome (an empty row) records a
    /// seeding event; `Changed` and `Overflow` emit the per-ordinal JA4-change
    /// signal to the monitor, keyed to the triggering peer's destination IP,
    /// and `Overflow` additionally latches the detail-loss flag. Returns
    /// `true` when the record selected a `Block` effect, so the caller can
    /// withhold the upstream bytes the block forbids.
    fn maybe_record_ja4_baseline(&mut self, index: usize) -> bool {
        let Some(dest_ip) = self.slots[index].dest_ip else {
            self.slots[index].ja4_pending = true;
            return false;
        };
        let Some(ordinal) = self.slot_ordinal(index) else {
            return false;
        };
        let Some(ja4) = self.slots[index]
            .inspector
            .hello()
            .map(client_hello::ClientHello::ja4)
        else {
            return false;
        };
        self.slots[index].ja4_pending = false;
        if self.slots[index].ja4_seen {
            return false;
        }
        self.slots[index].ja4_seen = true;
        let outcome = self.ja4_baseline.record(ordinal, ja4);
        match outcome {
            BaselineOutcome::Seed => {
                self.storage.enforcement_mut().note_fact_ja4_seed();
                false
            }
            BaselineOutcome::Changed | BaselineOutcome::Overflow => {
                let control = self.storage.enforcement().control().ja4(ordinal);
                if control == Some(PerFqdnControl::Ignore) {
                    return false;
                }
                self.storage
                    .enforcement_mut()
                    .note_fact_ja4_change(ordinal, ja4, dest_ip);
                if outcome == BaselineOutcome::Overflow {
                    self.storage
                        .enforcement_mut()
                        .note_fact_ja4_change_loss(ordinal);
                }
                matches!(
                    self.project_tripwire(index, Violation::Ja4Change { ordinal }),
                    Effect::Block { .. }
                )
            }
            BaselineOutcome::Unchanged => false,
        }
    }

    /// Entry into the hello-inspection stage: inspect already-buffered bytes
    /// first (a same-segment pipelined hello), then drain whatever the client
    /// already sent while readiness pointed elsewhere, so a `ClientHello`
    /// pipelined before the CONNECT response completes is validated without
    /// waiting for a fresh readable edge.
    fn enter_validating_hello(&mut self, index: usize) -> Result<(), ServeError> {
        self.buffer_and_validate(index, &[]);
        if self.slots[index].stage == SlotStage::ValidatingHello {
            self.client_readable(index)?;
        }
        Ok(())
    }

    /// Drains buffered client bytes upstream until backpressure, failure,
    /// exhaustion, or an already-elapsed relay idle deadline. Returns the total
    /// bytes successfully written this cycle (a structural write delta: `fwd`
    /// advanced by exactly that count) plus whether the slot must close — a
    /// non-WouldBlock write failure, or a relay write that found its idle
    /// deadline already expired instead of re-arming it.
    fn drain_to_upstream(&mut self, index: usize) -> (usize, bool) {
        let secs = self.storage.cache_secs(Instant::now());
        let (written, end) = drain_upstream_loop(self, index, secs);
        let close = matches!(end, DrainEnd::Failed | DrainEnd::IdleExpired);
        (written, close)
    }

    fn flush_client_upstream(&mut self, index: usize) {
        let (written, failed) = self.drain_to_upstream(index);
        if failed {
            self.close_slot(index);
            return;
        }
        let was_open = self.slots[index].gate.is_open();
        if written == 0 || was_open {
            self.flush_client_tail(index);
            return;
        }
        if self.flush_client_open_gate(index, written) {
            self.flush_client_tail(index);
        }
    }

    fn flush_client_tail(&mut self, index: usize) {
        self.slots[index].relay_cursor_reset();
        if self.visit_exhausted(index) {
            self.reschedule(index, RescheduleArm::Upstream);
        }
    }

    fn flush_client_open_gate(&mut self, index: usize, written: usize) -> bool {
        let outcome = self.slots[index].gate.upstream_write(written);
        if !matches!(
            outcome,
            UpstreamWrite::GateOpened { .. } | UpstreamWrite::Open
        ) {
            return true;
        }
        if deadline_passed(self.slots[index].setup_deadline, Instant::now()) {
            self.flush_down(index);
            self.close_slot(index);
            return false;
        }
        if self.slots[index].tunnel.is_none() {
            let slot = self.slots[index].handle.take();
            if let Some(slot) = slot {
                let tunnel = self.storage.finish_setup(slot);
                self.slots[index].tunnel = Some(tunnel);
                self.note_occupancy(Instant::now());
            }
        }
        self.apply_slot_deadline(index, |ws| {
            ws.setup_deadline = None;
            ws.idle_deadline = Some(Instant::now() + IDLE_SECS);
            ws.stage = SlotStage::Relay;
        });
        let (written2, failed2) = self.drain_to_upstream(index);
        if failed2 {
            self.close_slot(index);
            return false;
        }
        if written2 > 0 {
            self.slots[index].gate.upstream_write(written2);
        }
        true
    }

    fn flush_down(&mut self, index: usize) {
        let secs = self.storage.cache_secs(Instant::now());
        match flush_down_loop(self, index, secs) {
            DrainEnd::Exhausted | DrainEnd::Stalled => flush_down_drained(self, index),
            DrainEnd::Failed | DrainEnd::IdleExpired => self.close_slot(index),
        }
    }

    fn relay_upstream_to_client(&mut self, index: usize) -> Result<(), ServeError> {
        loop {
            if self.visit_exhausted(index) {
                self.reschedule(index, RescheduleArm::Upstream);
                return Ok(());
            }
            let down_len = self.slots[index].down_len;
            if down_len + MIN_BUF_ROOM > DOWN_CAP {
                return Ok(());
            }
            let room = self.read_room(index, DOWN_CAP, down_len);
            if room == 0 {
                self.reschedule(index, RescheduleArm::Upstream);
                return Ok(());
            }
            let RelayRead::Bytes(n) = self.relay_read_upstream(index, room) else {
                return Ok(());
            };
            self.note_op(index, n);
            self.slots[index].down_len += n;
            self.flush_down(index);
            if self.visit_exhausted(index) {
                self.reschedule(index, RescheduleArm::Upstream);
                return Ok(());
            }
            if self.slots[index].down_len > 0 {
                return Ok(());
            }
        }
    }

    fn relay_read_upstream(&mut self, index: usize, room: usize) -> RelayRead {
        let result = {
            let ws = &mut self.slots[index];
            let Some(up) = ws.upstream.as_mut() else {
                return RelayRead::Stop;
            };
            up.read(&mut ws.down[ws.down_len..ws.down_len + room])
        };
        match result {
            Ok(0) => {
                self.note_op(index, 0);
                self.observe_down_eof(index);
                RelayRead::Stop
            }
            Ok(n) => RelayRead::Bytes(n),
            Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                self.note_op(index, 0);
                RelayRead::Stop
            }
            Err(_) => {
                self.note_op(index, 0);
                self.close_slot(index);
                RelayRead::Stop
            }
        }
    }

    fn client_writable(&mut self, index: usize) -> Result<(), ServeError> {
        if self.clamp_on_latch(index) {
            return Ok(());
        }
        match self.slots[index].stage {
            SlotStage::SendingConnected => {
                self.flush_down(index);
                let sent = {
                    let ws = &self.slots[index];
                    ws.stage == SlotStage::SendingConnected && ws.down_len == 0
                };
                if sent {
                    let ws = &mut self.slots[index];
                    ws.gate.on_response_ok();
                    ws.stage = SlotStage::ValidatingHello;
                    return self.enter_validating_hello(index);
                }
                Ok(())
            }
            SlotStage::Refusing(_) => {
                self.flush_down(index);
                if self.slots[index].down_len == 0 {
                    self.close_slot(index);
                }
                Ok(())
            }
            SlotStage::Relay => {
                self.flush_down(index);
                self.finish_drain(index);
                self.maybe_close_drained(index);
                let resume = {
                    let ws = &self.slots[index];
                    matches!(ws.directional.down, SideEof::Open)
                        && ws.down_off >= ws.down_len
                        && ws.stage == SlotStage::Relay
                };
                if resume {
                    return self.relay_upstream_to_client(index);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Record the client's orderly EOF on the up flow and start the once-started
    /// drain deadline. The accepted up bytes already in `buf` keep draining to
    /// the upstream; the upstream write half-close happens only once that drain
    /// finishes ([`Self::finish_drain`]). Never destroys the slot.
    fn observe_up_eof(&mut self, index: usize) {
        {
            let ws = &mut self.slots[index];
            if matches!(ws.directional.up, SideEof::Open) {
                ws.directional.up = SideEof::Eof { half_closed: false };
                if ws.drain_deadline.is_none() {
                    ws.arm_drain(Instant::now());
                }
            }
        }
        self.finish_drain(index);
        self.maybe_close_drained(index);
    }

    /// Record the upstream's orderly EOF on the down flow (mirror of
    /// [`Self::observe_up_eof`]); the down pending drains to the client and the
    /// client write half-close happens once that drain finishes.
    fn observe_down_eof(&mut self, index: usize) {
        {
            let ws = &mut self.slots[index];
            if matches!(ws.directional.down, SideEof::Open) {
                ws.directional.down = SideEof::Eof { half_closed: false };
                if ws.drain_deadline.is_none() {
                    ws.arm_drain(Instant::now());
                }
            }
        }
        self.finish_drain(index);
        self.maybe_close_drained(index);
    }

    /// Send a directional write half-close once that direction's accepted bytes
    /// have fully drained: the client EOF drains the up buffer then
    /// `shutdown(Write)`s the upstream; the upstream EOF drains the down buffer
    /// then `shutdown(Write)`s the client. The typed state guarantees a
    /// half-close is never claimed while pending accepted bytes remain.
    fn finish_drain(&mut self, index: usize) {
        let up_drained = {
            let ws = &self.slots[index];
            matches!(ws.directional.up, SideEof::Eof { half_closed: false }) && ws.fwd >= ws.buf_len
        };
        if up_drained {
            let ws = &mut self.slots[index];
            if let Some(up) = ws.upstream.as_mut() {
                half_close_best_effort(up);
            }
            ws.directional.up = SideEof::Eof { half_closed: true };
        }
        let down_drained = {
            let ws = &self.slots[index];
            matches!(ws.directional.down, SideEof::Eof { half_closed: false })
                && ws.down_off >= ws.down_len
        };
        if down_drained {
            let ws = &mut self.slots[index];
            if let Some(client) = ws.client.as_mut() {
                half_close_best_effort(client);
            }
            ws.directional.down = SideEof::Eof { half_closed: true };
        }
    }

    /// Close once both directions have EOF'd and drained (each write side
    /// half-closed): the slot releases exactly once ([`Self::close_slot`]).
    fn maybe_close_drained(&mut self, index: usize) {
        let both = {
            let ws = &self.slots[index];
            matches!(ws.directional.up, SideEof::Eof { half_closed: true })
                && matches!(ws.directional.down, SideEof::Eof { half_closed: true })
        };
        if both {
            self.close_slot(index);
        }
    }

    /// Re-derives the C50 presence bit for `index` from the slot's current
    /// deadline sources, keeping the bitmap in lockstep after every
    /// slot-lifecycle deadline write/clear (admit, gate open, dial, release).
    fn sync_live_deadline(&mut self, index: usize) {
        if self.slots[index].has_live_deadline() {
            self.live_deadline.set(index);
        } else {
            self.live_deadline.clear(index);
        }
    }

    fn apply_slot_deadline(&mut self, index: usize, update: impl FnOnce(&mut SlotWorkspace)) {
        update(&mut self.slots[index]);
        self.sync_live_deadline(index);
    }

    fn poll_timeout(&mut self) -> Option<Duration> {
        let mut earliest = self.slot_earliest_deadline();
        self.next_expiry = earliest;
        if let Some(dns) = self.storage.dns().exchange_deadline()
            && earliest.is_none_or(|e| dns < e)
        {
            earliest = Some(dns);
        }
        if let Shutdown::Draining { deadline } = self.shutdown
            && earliest.is_none_or(|e| deadline < e)
        {
            earliest = Some(deadline);
        }
        let now = Instant::now();
        let deadline = self.fold_now_wakes(now, earliest)?;
        if deadline <= now {
            Some(Duration::ZERO)
        } else {
            Some(deadline - now)
        }
    }

    fn slot_earliest_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        if !self.live_deadline.is_empty() {
            for i in self.live_deadline.iter_live() {
                if let Some(c) = self.slots[i].applicable_deadline()
                    && earliest.is_none_or(|e| c < e)
                {
                    earliest = Some(c);
                }
            }
        }
        earliest
    }

    fn fold_now_wakes(&self, now: Instant, mut earliest: Option<Instant>) -> Option<Instant> {
        if let ListenerArm::Paused { at } = self.listener_arm
            && earliest.is_none_or(|e| at < e)
        {
            earliest = Some(at);
        }
        if let Some(log_wake) = self.storage.logs().next_drain(now)
            && earliest.is_none_or(|e| log_wake < e)
        {
            earliest = Some(log_wake);
        }
        if let Some(wake) = self.storage.refresh_wake(now, self.is_shutdown()) {
            earliest = Some(earliest.map_or(wake, |e| e.min(wake)));
        }
        earliest
    }

    /// Expire the in-flight upstream dial when its per-attempt connect
    /// deadline has passed. The per-attempt 2 s cutoff is genuinely enforced
    /// here (§Configuration & DNS — "each with a 2-second deadline"),
    /// so a slow-but-healthy connect that crossed the 2 s bound is failed and
    /// retried or refused exactly like a refused one. The `Result` of
    /// [`ServingLoop::fail_current_attempt`] is intentionally discarded: the sweep
    /// has no caller to carry an error, and every failure path inside it
    /// already refuses or re-decides the slot itself.
    fn note_expired_dial(&mut self, i: usize) {
        let _ = self.fail_current_attempt(i);
    }

    /// Enforce every passed absolute deadline in one sweep: the per-setup
    /// deadline (refuse 504 pre-200, close-only once the 200 has begun), the
    /// established-tunnel idle deadline, and the once-started FIN-drain
    /// deadline. Never rewrites or splices a begun response (xz3f N5).
    fn expire_sweep(&mut self, now: Instant) {
        #[cfg(test)]
        {
            self.sweeps = self.sweeps.saturating_add(1);
        }
        for i in 0..self.slots.len() {
            let setup_expired = self.slots[i]
                .handle
                .as_ref()
                .and_then(|h| self.storage.setup_deadline(h))
                .is_some_and(|d| d.is_expired(now));
            if setup_expired {
                self.expire_setup(i);
                continue;
            }
            if self.slots[i].stage == SlotStage::Dialing
                && self.slots[i]
                    .connect_deadline
                    .is_some_and(|d| d.is_expired(now))
            {
                self.note_expired_dial(i);
                continue;
            }
            if self.slots[i].idle_deadline.is_some_and(|d| now >= d) {
                self.close_slot(i);
                continue;
            }
            if self.slots[i].drain_deadline.is_some_and(|d| now >= d) {
                self.close_slot(i);
            }
        }
    }

    /// Expire one pre-gate setup. Pre-200 stages receive the fixed 504 refusal;
    /// once the 200 has begun the slot closes with the in-flight body flushed
    /// best-effort but never replaced (xz3f N5). A refusal that cannot yet
    /// flush is closed on the next sweep, so the passed deadline cannot spin.
    fn expire_setup(&mut self, i: usize) {
        match self.slots[i].stage {
            SlotStage::ReadingConnect | SlotStage::RunningDecision | SlotStage::Dialing => {
                match self.slots[i].parser.result().copied() {
                    Some(Ok(request)) => {
                        self.refuse_with_hostname(
                            i,
                            Refusal::SetupTimeout,
                            *request.fixed_hostname(),
                        );
                    }
                    _ => self.refuse(i, Refusal::SetupTimeout),
                }
            }
            SlotStage::SendingConnected | SlotStage::ValidatingHello | SlotStage::WritingHello => {
                self.flush_down(i);
                self.close_slot(i);
            }
            SlotStage::Refusing(_) | SlotStage::Relay | SlotStage::Closing | SlotStage::Idle => {
                self.close_slot(i);
            }
        }
    }
}

/// Packs a stored generation into the token's `bits`-wide generation field.
/// The generation is masked before the shift, so encoding is the exact inverse
/// of [`decode_generation`] for every canonical stored generation and a
/// non-canonical seeded value is reduced into the same field instead of
/// spilling into the local-id bits.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the masked field occupies exactly the bits above GEN_SHIFT, so the shifted value fits usize by construction"
)]
const fn pack_generation(generation: u64, bits: u32) -> usize {
    ((generation & generation_mask(bits)) << GEN_SHIFT) as usize
}

/// Decodes the token's `bits`-wide generation field: the inverse of
/// [`pack_generation`] for a canonical stored generation. At [`GEN_BITS`] the
/// mask is the identity, because the shift already yields exactly the field.
const fn decode_generation(raw: usize, bits: u32) -> u64 {
    ((raw >> GEN_SHIFT) as u64) & generation_mask(bits)
}

const fn client_token(generation: u64, index: usize) -> Token {
    Token(pack_generation(generation, GEN_BITS) | (index + 1))
}

const fn captured_fact(violation: Violation) -> Option<CapturedFact> {
    match violation {
        Violation::EarlyUpstreamData { ordinal } => Some(CapturedFact::EarlyData(ordinal)),
        Violation::EvidenceInsufficient => {
            Some(CapturedFact::Unknown(UnknownReason::NotYetValidated))
        }
        Violation::Unattributed => Some(CapturedFact::Unknown(UnknownReason::Unattributed)),
        Violation::MissingParseResult => {
            Some(CapturedFact::Unknown(UnknownReason::MissingParseResult))
        }
        Violation::AnyIllegal { .. } | Violation::Ja4Change { .. } => None,
    }
}

const fn upstream_token(generation: u64, index: usize) -> Token {
    Token(pack_generation(generation, GEN_BITS) | (UPSTREAM_BASE + index))
}

fn half_close_best_effort(stream: &mut TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

fn write_all_bounded(stream: &mut TcpStream, body: &[u8]) {
    let mut pos = 0;
    while pos < body.len() {
        match stream.write(&body[pos..]) {
            Ok(n) => pos += n,
            Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
}

#[cfg(test)]
pub(crate) fn test_offset_pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let salt = u32::try_from(i)
                .expect("slot byte-offset fits u32")
                .wrapping_mul(2_654_435_761)
                .wrapping_add(seed);
            u8::try_from(salt & 0xff).expect("pattern salt low byte")
        })
        .collect()
}

#[cfg(test)]
mod tests;
