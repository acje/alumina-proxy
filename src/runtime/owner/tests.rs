use super::*;

use std::io::{self, Read, Seek, Write};

use std::net::SocketAddr;

use std::net::{TcpListener as StdListener, TcpStream};

use std::thread;

use crate::dns::cache::Family;

use crate::dns::transport::ExchangeClass;

use crate::dns::transport::ExchangeStep;

use crate::dns::transport::dot_tests::{
    AdversarialReply, GOOD_CERT, GOOD_KEY, pinned_resolver, spawn_tls_responder,
};
use crate::runtime::test_support::ephemeral_port;

fn config(port: u16) -> crate::config::Config {
    let doc = format!(
        "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[allowed_fqdn.\"sub.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
    );
    crate::config::parse_config_document(&doc).expect("valid test config")
}

fn config_two_names(port: u16) -> crate::config::Config {
    let doc = format!(
        "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[allowed_fqdn.\"sub.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n[allowed_fqdn.\"other.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
    );
    crate::config::parse_config_document(&doc).expect("valid test config")
}

/// A two-name allowlist configuration with an ephemeral listen port and a
/// sole `DoT` resolver line, so a real startup window can dial the injected
/// loopback TLS peer while the TLS identity comes from the resolver set.
fn dot_config_window(port: u16, resolver_line: &str) -> crate::config::Config {
    let doc = format!(
        "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"{resolver_line}\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[allowed_fqdn.\"alpha.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n[allowed_fqdn.\"beta.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
    );
    crate::config::parse_config_document(&doc).expect("valid pinned-dot window config")
}

#[cfg(feature = "alloc-witness")]
#[test]
fn startup_zero_window_reports_current_cache_admission_without_exchange() {
    use crate::dns::cache::evidence::{AssuranceRequirement, Evidence, ResolverSource};
    use crate::dns::cache::{Cache, Generation, StagedPositive};
    use crate::eligibility::NumericAddr;

    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate");

    {
        let cache = owner.serving.storage_mut().cache_mut();
        *cache = Cache::with_requirement(2, AssuranceRequirement::ResolverAuthenticated)
            .expect("strict owner-required cache");
        let name = cache
            .name_index(0)
            .expect("ordinal-zero allowlist name index");
        let evidence = Evidence::new(
            false,
            true,
            false,
            ResolverSource::index(0).expect("resolver zero"),
            Some(600),
            1_000_000,
        )
        .expect("consistent evidence");
        let staged = StagedPositive::stage_with_evidence(
            name,
            Family::A,
            Generation::INITIAL,
            &[NumericAddr::V4([8, 8, 8, 8].into())],
            1_000_001,
            600,
            Some(evidence),
        )
        .expect("stage admissible positive");
        cache
            .publish_positive(&staged)
            .expect("publish admissible positive");
    }

    let outcome = owner
        .run_startup_within(
            SocketAddr::from(([127, 0, 0, 1], port)),
            1_000_000,
            Duration::ZERO,
        )
        .expect("zero-length startup window settles without error");

    let cache = owner.serving.storage_mut().cache_mut();
    let name = cache
        .name_index(0)
        .expect("ordinal-zero allowlist name index");
    assert_eq!(
        cache.entry(name, Family::A).unwrap().state(1_000_600),
        crate::dns::cache::EntryState::Fresh,
        "binding is still fresh at the proof deadline"
    );
    assert!(
        !cache.is_name_admissible(name, 1_000_600).unwrap(),
        "an expired Auth proof must not admit the still-fresh binding"
    );

    assert_eq!(
        outcome.report.resolved_names, 1,
        "the live admissible name is reported resolved even with no exchange"
    );
    assert_eq!(
        outcome.report.exchanges, 0,
        "the zero-length window must not run any exchange"
    );
}

/// A stale DNS peer: accepts the transport connection, reads the query,
/// withholds any response, then finally answers just before closing so the
/// test exits cleanly.
fn spawn_stall_responder() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = StdListener::bind("127.0.0.1:0").expect("bind stall responder");
    let addr = listener.local_addr().expect("responder addr");
    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept transport");
        let mut sink = [0u8; 64];
        let _ = sock.read(&mut sink);
        thread::sleep(Duration::from_millis(300));
        let _ = sock.write(&sink);
        let _ = sock.flush();
        thread::sleep(Duration::from_millis(50));
    });
    (addr, handle)
}

fn connect(port: u16) -> TcpStream {
    TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).expect("client connect")
}

fn falsifier_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (responder_addr, responder) = spawn_stall_responder();

    let exchange_deadline = Instant::now() + Duration::from_secs(10);
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(responder_addr);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(0, Family::A, exchange_deadline, ExchangeClass::Serving)
        .expect("start exchange");

    let client = connect(port);
    let mut accepted = false;
    let mut dns_query_written = false;
    for _ in 0..300 {
        runtime
            .turn(Some(Duration::from_millis(2)))
            .expect("owner turn");
        accepted |= runtime.serving.storage().occupied() > 0;
        dns_query_written |= matches!(
            runtime.serving.storage().dns().exchange_step(),
            Some(crate::dns::transport::ExchangeStep::Receiving)
        );
        if accepted && dns_query_written {
            break;
        }
    }

    drop(client);
    drop(responder);
    assert!(
        accepted,
        "the single owner wait must observe listener accept readiness and admit the client"
    );
    assert!(
        dns_query_written,
        "the cooperative DNS exchange against a stalled peer must advance to Receiving \
         (query fully written) through the same single wait"
    );
}

/// A peer that never speaks: accepts, drains the query writes, sends nothing,
/// and stays open until the proxy closes the connection (EOF).
fn spawn_quiet_peer() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = StdListener::bind("127.0.0.1:0").expect("bind quiet peer");
    let addr = listener.local_addr().expect("peer addr");
    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept transport");
        let mut sink = [0u8; 256];
        while let Ok(n) = sock.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
    });
    (addr, handle)
}

/// Parked sendable in `SendReady`, one quiet `turn(None)` against a silent peer
/// must apply the zeroed poll and write the query remainder to `Receiving`.
fn sendable_quiet_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (peer_addr, peer) = spawn_quiet_peer();

    let exchange_deadline = Instant::now() + Duration::from_millis(1500);
    let dns = runtime.serving.storage_mut().dns_mut();
    dns.set_hold_send_partial(true);
    dns.set_peer_for_test(peer_addr);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(0, Family::A, exchange_deadline, ExchangeClass::Serving)
        .expect("start exchange");

    let mut parked = false;
    for _ in 0..64 {
        runtime
            .turn(Some(Duration::from_millis(2)))
            .expect("owner turn");
        if runtime.serving.storage().dns().exchange_step()
            == Some(crate::dns::transport::ExchangeStep::SendReady)
        {
            parked = true;
            break;
        }
    }
    assert!(parked, "the exchange must reach a sendable SendReady park");

    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_hold_send_partial(false);
    runtime.turn(None).expect("quiet turn");
    assert_eq!(
        runtime.last_run_poll,
        Some(Duration::ZERO),
        "the owner must apply effective_poll_timeout in turn while the exchange is sendable"
    );
    assert!(
        runtime.serving.storage().dns().exchange_step()
            == Some(crate::dns::transport::ExchangeStep::Receiving),
        "the quiet turn must write the query remainder and reach Receiving with no peer event"
    );

    drop(runtime);
    peer.join().expect("quiet peer thread");
}

fn exchange_failed_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");

    // A held loopback listener (never freed, so no port-reuse race) plus a
    // past exchange deadline settles the first cooperative turn as a counted
    // timeout: the mio nonblocking connect never completes synchronously, so
    // `probe_connect` returns NotReady on advance one and the deadline check
    // fires `Failed(Timeout)` deterministically, independent of when the
    // connect actually lands.
    let held = StdListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind held peer");
    let held_addr = held.local_addr().expect("held peer addr");
    let exchange_deadline = Instant::now() - Duration::from_secs(1);
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(held_addr);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(0, Family::A, exchange_deadline, ExchangeClass::Serving)
        .expect("start exchange");

    assert!(
        runtime
            .cooperative_dns_turn()
            .expect("cooperative turn")
            .is_none()
    );

    let record = runtime
        .serving
        .storage()
        .logs()
        .last_record_bytes()
        .expect("exchange_failed record");
    let text = String::from_utf8_lossy(record);
    assert!(
        text.contains("kind=exchange_failed"),
        "the serving-loop failure must emit an exchange_failed record: {text}"
    );
    assert!(
        text.contains("name=\"sub.example.org\""),
        "the record carries the allowlist name: {text}"
    );
    assert!(
        text.contains("reason=\"timeout\""),
        "the record carries the structural failure reason: {text}"
    );
}

#[cfg(feature = "alloc-witness")]
const HOT_SLOTS: usize = 17;
#[cfg(feature = "alloc-witness")]
const FIRST_HOT_INDEX: usize = 30;
#[cfg(feature = "alloc-witness")]
const EXPIRED_INDEX: usize = 47;

#[cfg(feature = "alloc-witness")]
struct HotLane {
    got: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    reader: thread::JoinHandle<()>,
}

#[cfg(feature = "alloc-witness")]
#[derive(Default)]
struct ServingFacts {
    expired_closed: bool,
    backlog_admitted: bool,
    lanes_complete: bool,
}

#[cfg(feature = "alloc-witness")]
#[derive(Default)]
struct HotProgress {
    turns: i32,
    dns_receiving: bool,
    dns_advanced_any: bool,
    serving: ServingFacts,
    second_visit_turn: [i32; HOT_SLOTS],
}

#[cfg(feature = "alloc-witness")]
impl HotProgress {
    fn observe(&mut self, runtime: &Runtime, lanes: &[HotLane], per_slot: usize, backlog: usize) {
        self.turns += 1;
        let advances = runtime.dns_advances_last_turn;
        assert!(
            advances <= DNS_ADVANCE_BOUND,
            "one owner turn must advance the stalled DNS exchange at most eight steps, \
             observed {advances}"
        );
        self.dns_advanced_any |= advances >= 1;
        self.serving.expired_closed |= runtime.serving.test_slot_closed(EXPIRED_INDEX);
        self.serving.backlog_admitted |= runtime.serving.storage().occupied() >= backlog;
        self.serving.lanes_complete = true;
        for (index, lane) in lanes.iter().enumerate() {
            let visits = runtime.serving.test_slot_visits(FIRST_HOT_INDEX + index);
            if visits >= 2 && self.second_visit_turn[index] == 0 {
                self.second_visit_turn[index] = self.turns;
            }
            if lane.got.lock().expect("hot lane lock").len() < per_slot {
                self.serving.lanes_complete = false;
            }
        }
        self.dns_receiving |= matches!(
            runtime.serving.storage().dns().exchange_step(),
            Some(crate::dns::transport::ExchangeStep::Receiving)
        );
    }

    fn complete(&self) -> bool {
        self.dns_receiving
            && self.serving.lanes_complete
            && self.serving.expired_closed
            && self.serving.backlog_admitted
    }
}

#[cfg(feature = "alloc-witness")]
fn install_relay(runtime: &mut Runtime, slot: usize) -> (TcpStream, TcpStream) {
    let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
    let sink_addr = sink.local_addr().expect("sink addr");
    let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
    let sink_stream = sink.accept().expect("accept sink side").0;
    sink_stream.set_nonblocking(true).expect("sink nonblocking");

    let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
    let peer_addr = peer_l.local_addr().expect("peer addr");
    let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
    let peer_stream = peer_l.accept().expect("accept peer side").0;

    runtime
        .serving_mut()
        .test_setup_relay(slot, up, client)
        .expect("install relay");
    (sink_stream, peer_stream)
}

#[cfg(feature = "alloc-witness")]
#[expect(
    clippy::large_stack_arrays,
    reason = "test staging buffer, not runtime path"
)]
fn install_hot_relay(
    runtime: &mut Runtime,
    slot: usize,
    per_slot: usize,
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> (HotLane, TcpStream) {
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    let (mut sink_stream, mut peer_stream) = install_relay(runtime, slot);

    let pattern = crate::runtime::reactor::test_offset_pattern(
        per_slot,
        u32::try_from(slot).expect("hot-slot index fits u32"),
    );
    peer_stream.write_all(&pattern).expect("preload pattern");

    let lane_got = Arc::new(Mutex::new(Vec::new()));
    let got = Arc::clone(&lane_got);
    let lane_stop = Arc::clone(stop);
    let reader = std::thread::spawn(move || {
        let mut tmp = [0u8; 65536];
        loop {
            if lane_stop.load(Ordering::SeqCst) {
                break;
            }
            match sink_stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => lane_got
                    .lock()
                    .expect("hot lane lock")
                    .extend_from_slice(&tmp[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    });
    (HotLane { got, reader }, peer_stream)
}

#[cfg(feature = "alloc-witness")]
fn install_expired_relay(runtime: &mut Runtime, slot: usize) -> TcpStream {
    let (sink_stream, mut peer_stream) = install_relay(runtime, slot);
    drop(sink_stream);
    peer_stream
        .write_all(&crate::runtime::reactor::test_offset_pattern(4096, 99))
        .expect("preload expired-timer relay");
    runtime.serving_mut().test_mark_idle_expired(slot);
    peer_stream
}

#[cfg(feature = "alloc-witness")]
fn install_hot_lanes(
    runtime: &mut Runtime,
    per_slot: usize,
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> (Vec<HotLane>, Vec<TcpStream>) {
    let mut lanes = Vec::new();
    let mut holds = Vec::new();
    for lane_index in 0..HOT_SLOTS {
        let (lane, hold) = install_hot_relay(runtime, FIRST_HOT_INDEX + lane_index, per_slot, stop);
        lanes.push(lane);
        holds.push(hold);
    }
    holds.push(install_expired_relay(runtime, EXPIRED_INDEX));
    (lanes, holds)
}

#[cfg(feature = "alloc-witness")]
fn finish_hot_lanes(
    lanes: &mut Vec<HotLane>,
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Vec<Vec<u8>> {
    use std::sync::atomic::Ordering;

    stop.store(true, Ordering::SeqCst);
    let tails: Vec<Vec<u8>> = lanes
        .iter()
        .map(|lane| lane.got.lock().expect("hot lane lock").clone())
        .collect();
    for lane in lanes.drain(..) {
        lane.reader.join().expect("sink reader");
    }
    tails
}

#[cfg(feature = "alloc-witness")]
fn drive_hot_turns(
    runtime: &mut Runtime,
    lanes: &[HotLane],
    per_slot: usize,
    backlog: usize,
) -> HotProgress {
    let mut progress = HotProgress::default();
    while progress.turns < 900 {
        runtime
            .turn(Some(Duration::from_millis(2)))
            .expect("owner turn");
        progress.observe(runtime, lanes, per_slot, backlog);
        if progress.complete() {
            break;
        }
    }
    progress
}

#[cfg(feature = "alloc-witness")]
fn assert_hot_relay_stalled_dns(progress: &HotProgress, high_water: u16) {
    assert!(
        progress.dns_receiving,
        "while {HOT_SLOTS} hot relays keep the owner busy, the stalled DNS exchange must              advance through the same turns (query fully written -> Receiving)"
    );
    assert!(
        progress.dns_advanced_any,
        "the stalled exchange must actually be advanced by the per-turn counter, never zero"
    );
    assert!(
        progress.serving.expired_closed,
        "the expired-timer slot must be swept closed on an owner turn while the hot slots              stay busy"
    );
    assert!(
        progress.serving.backlog_admitted,
        "a pending accept backlog must be admitted while hot relays and DNS busy the owner"
    );
    assert!(
        (200..=256).contains(&high_water),
        "the timer/DNS recheck must fire mid-batch under {HOT_SLOTS} hot slots, high-water \
         {high_water} outside [200, 256]"
    );
}

#[cfg(feature = "alloc-witness")]
fn assert_hot_relay_lanes(progress: &HotProgress, tails: &[Vec<u8>], per_slot: usize) {
    let per_slot_kib = per_slot / 1024;
    let visits_per_slot = per_slot.div_ceil(64 * 1024);
    assert_eq!(
        tails.len(),
        HOT_SLOTS,
        "the witness must carry one tail per hot slot, so every hot lane is actually checked"
    );
    for (i, tail) in tails.iter().enumerate() {
        assert!(
            (1..=i32::try_from(HOT_SLOTS).expect("HOT_SLOTS fits i32"))
                .contains(&progress.second_visit_turn[i]),
            "hot slot {i} must reach its second owner visit within one full round-robin pass \
             of the competing hot slots ({HOT_SLOTS} batches; one visit per slot per batch, \
             and {per_slot_kib}KiB needs {visits_per_slot} visits under the 64KiB cap), so \
             deferring the second visit past a full pass is starvation; observed on turn {turn}",
            turn = progress.second_visit_turn[i]
        );
        assert_eq!(
            tail.len(),
            per_slot,
            "hot relay {i} must complete under DNS + backlog load"
        );
        let pattern = crate::runtime::reactor::test_offset_pattern(
            per_slot,
            u32::try_from(FIRST_HOT_INDEX + i).expect("hot-slot index fits u32"),
        );
        assert_eq!(&tail[..], &pattern[..], "hot relay {i} bytes byte-exact");
    }
}

#[cfg(all(test, feature = "alloc-witness"))]
fn hot_relay_many_slots_body() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (responder_addr, responder) = spawn_stall_responder();

    let exchange_deadline = Instant::now() + Duration::from_secs(10);
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(responder_addr);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(0, Family::A, exchange_deadline, ExchangeClass::Serving)
        .expect("start exchange");

    let per_slot: usize = 160 * 1024;
    let stop = Arc::new(AtomicBool::new(false));
    let (mut lanes, holds) = install_hot_lanes(&mut runtime, per_slot, &stop);

    let mut accept_backlog = Vec::new();
    for _ in 0..4 {
        accept_backlog.push(connect(port));
    }

    for lane in &lanes {
        drop(lane.got.lock().unwrap());
    }
    let mut progress = HotProgress::default();
    let ((), counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
        progress = drive_hot_turns(&mut runtime, &lanes, per_slot, accept_backlog.len());
    });
    assert!(
        counts.all_zero(),
        "the composed serving owner loop must allocate/deallocate nothing: {counts:?}"
    );
    let tails = finish_hot_lanes(&mut lanes, &stop);
    drop(holds);
    drop(accept_backlog);
    drop(responder);

    let high_water = runtime.serving.max_work_since_recheck;
    assert_hot_relay_stalled_dns(&progress, high_water);
    assert_hot_relay_lanes(&progress, &tails, per_slot);
}

fn due_refresh_is_deferred_while_probe_sweep_owns_the_transport_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (responder_addr, responder) = spawn_stall_responder();
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(responder_addr);
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .seed_probe_sweep_for_test();

    let secs = runtime.serving().storage().dns().now_u64();
    runtime
        .serving
        .storage_mut()
        .schedules_mut()
        .overwrite_due_at(0, Family::A, secs)
        .expect("due now for the deferred-refresh probe");
    runtime
        .turn(Some(Duration::from_millis(2)))
        .expect("owner turn");

    assert!(
        runtime.serving().storage().dns().sweep_active(),
        "the probe sweep must still own the transport while the refresh is deferred"
    );
    assert_eq!(
        runtime
            .serving()
            .storage()
            .schedules()
            .next_selectable_due(secs),
        Some(secs),
        "the due refresh slot must remain selectable (never consumed by select_due) \
         while the probe sweep owns the transport"
    );

    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .take_sweep_verdicts();
    runtime
        .turn(Some(Duration::from_millis(2)))
        .expect("owner turn");
    assert!(
        runtime.serving().storage().dns().has_active_exchange(),
        "the deferred refresh must start once the sweep terminates via sweep_ran"
    );

    drop(responder);
}

fn read_exact(sock: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = sock.read(&mut buf[filled..])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        filled += n;
    }
    Ok(())
}

fn read_query(sock: &mut TcpStream) -> Option<Vec<u8>> {
    let mut lenb = [0u8; 2];
    read_exact(sock, &mut lenb).ok()?;
    let qlen = usize::from(u16::from_be_bytes(lenb));
    if qlen == 0 {
        return None;
    }
    let mut q = vec![0u8; qlen];
    read_exact(sock, &mut q).ok()?;
    Some(q)
}

fn read_exact_interruptible(
    sock: &mut TcpStream,
    buf: &mut [u8],
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stop"));
        }
        match sock.read(&mut buf[filled..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn read_query_interruptible(
    sock: &mut TcpStream,
    stop: &std::sync::atomic::AtomicBool,
) -> Option<Vec<u8>> {
    let mut lenb = [0u8; 2];
    read_exact_interruptible(sock, &mut lenb, stop).ok()?;
    let qlen = usize::from(u16::from_be_bytes(lenb));
    if qlen == 0 {
        return None;
    }
    let mut q = vec![0u8; qlen];
    read_exact_interruptible(sock, &mut q, stop).ok()?;
    Some(q)
}

fn write_response_interruptible(
    sock: &mut TcpStream,
    reply: &[u8],
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    let mut framed = Vec::with_capacity(reply.len() + 2);
    framed.extend_from_slice(
        &u16::try_from(reply.len())
            .expect("dns reply fits u16 length prefix")
            .to_be_bytes(),
    );
    framed.extend_from_slice(reply);
    let mut written = 0;
    while written < framed.len() {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stop"));
        }
        match sock.write(&framed[written..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")),
            Ok(n) => written += n,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn record(owner: &[u8], ty: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut rec = owner.to_vec();
    rec.extend_from_slice(&ty.to_be_bytes());
    rec.extend_from_slice(&1u16.to_be_bytes());
    rec.extend_from_slice(&ttl.to_be_bytes());
    rec.extend_from_slice(
        &u16::try_from(rdata.len())
            .expect("rdata fits u16 wire length")
            .to_be_bytes(),
    );
    rec.extend_from_slice(rdata);
    rec
}

fn positive_response(msg: &[u8]) -> Option<Vec<u8>> {
    if msg.len() < 14 {
        return None;
    }
    let tid = u16::from_be_bytes([msg[0], msg[1]]);
    let qname = &msg[12..msg.len() - 4];
    let qtype = u16::from_be_bytes([msg[msg.len() - 4], msg[msg.len() - 3]]);
    let (rtype, rdata): (u16, Vec<u8>) = match qtype {
        1 => (1, vec![93, 184, 216, 34]),
        28 => (
            28,
            vec![
                0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
        ),
        _ => return None,
    };
    let mut out = Vec::new();
    out.extend_from_slice(&tid.to_be_bytes());
    out.extend_from_slice(&0x8000u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&msg[12..]);
    out.extend_from_slice(&record(qname, rtype, 120, &rdata));
    Some(out)
}

fn write_response(sock: &mut TcpStream, reply: &[u8]) -> io::Result<()> {
    sock.write_all(
        &u16::try_from(reply.len())
            .expect("dns reply fits u16 length prefix")
            .to_be_bytes(),
    )?;
    sock.write_all(reply)
}

fn answer_queries_until_write_error(sock: &mut TcpStream) {
    while let Some(query) = read_query(sock) {
        if let Some(reply) = positive_response(&query)
            && write_response(sock, &reply).is_err()
        {
            break;
        }
    }
}

fn drain_until_peer_close(sock: &mut TcpStream) {
    let mut sink = [0u8; 64];
    loop {
        match sock.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

fn spawn_responder_keep_alive() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = StdListener::bind("127.0.0.1:0").expect("bind responder");
    let addr = listener.local_addr().expect("responder addr");
    let handle = thread::spawn(move || {
        loop {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            answer_queries_until_write_error(&mut sock);
        }
    });
    (addr, handle)
}

fn spawn_responder_close_after_answer() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = StdListener::bind("127.0.0.1:0").expect("bind responder");
    let addr = listener.local_addr().expect("responder addr");
    let handle = thread::spawn(move || {
        loop {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            if let Some(q) = read_query(&mut sock)
                && let Some(reply) = positive_response(&q)
            {
                let _ = write_response(&mut sock, &reply);
            }
        }
    });
    (addr, handle)
}

/// A DNS peer that answers every query on the FIRST accepted connection
/// and stays silent on every subsequent one, mirroring the e2e
/// `silent_after_first_session` responder. A transport that keeps the
/// single startup connection warm across names resolves both on session 1;
/// a transport that closes after each name reconnects onto a silent
/// session and the later name can never publish.
fn spawn_responder_first_session_only() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = StdListener::bind("127.0.0.1:0").expect("bind responder");
    let addr = listener.local_addr().expect("responder addr");
    let handle = thread::spawn(move || {
        let mut sessions = 0usize;
        loop {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            if sessions == 0 {
                answer_queries_until_write_error(&mut sock);
            } else {
                drain_until_peer_close(&mut sock);
            }
            sessions += 1;
        }
    });
    (addr, handle)
}

type HeldFinalResponder = (
    SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::mpsc::Sender<()>,
    std::sync::mpsc::Receiver<()>,
    thread::JoinHandle<()>,
);

/// A DNS responder that withholds the final allowlist answer (the query
/// whose qname is the first distinct name beyond the initially-answered
/// one) until the coordinator releases it, mirroring the e2e
/// `hold_final` mechanic: the window is provably mid-resolution with an
/// unanswered final name when a SIGTERM lands, so a settlement race is
/// deterministic rather than timing-dependent. Returns the responder
/// address, a flag raised once the final answer is withheld, the release
/// sender, a channel acking the held answer's `write_response` having
/// returned, and the thread handle.
fn spawn_responder_hold_final() -> HeldFinalResponder {
    let listener = StdListener::bind("127.0.0.1:0").expect("bind responder");
    let addr = listener.local_addr().expect("responder addr");
    let held_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag_for_thread = held_flag.clone();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (wrote_tx, wrote_rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept transport");
        let mut seen = std::collections::HashSet::new();
        let mut held = false;
        while let Some(query) = read_query(&mut sock) {
            let Some(reply) = positive_response(&query) else {
                break;
            };
            let qname = query[12..query.len() - 4].to_vec();
            let new_name = !seen.contains(&qname);
            if new_name && !seen.is_empty() && !held {
                held = true;
                flag_for_thread.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = release_rx.recv();
            }
            seen.insert(qname);
            if write_response(&mut sock, &reply).is_err() {
                break;
            }
            if held {
                let _ = wrote_tx.send(());
                break;
            }
        }
    });
    (addr, held_flag, release_tx, wrote_rx, handle)
}

fn name_published(runtime: &Runtime, ordinal: usize, family: Family) -> bool {
    let cache = runtime.serving.storage().cache();
    let Some(name_index) = cache.name_index(ordinal) else {
        return false;
    };
    matches!(cache.entry(name_index, family), Ok(entry) if !entry.bindings().is_empty())
}

fn owner_name_published(owner: &Preallocated, ordinal: usize, family: Family) -> bool {
    let cache = owner.serving.storage().cache();
    let Some(name_index) = cache.name_index(ordinal) else {
        return false;
    };
    matches!(cache.entry(name_index, family), Ok(entry) if !entry.bindings().is_empty())
}

fn idle_falsifier_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (responder_addr, responder) = spawn_responder_keep_alive();

    let exchange_deadline = Instant::now() + Duration::from_secs(10);
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(responder_addr);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(0, Family::A, exchange_deadline, ExchangeClass::Serving)
        .expect("start exchange");

    let mut published = false;
    for _ in 0..200 {
        runtime
            .turn(Some(Duration::from_millis(5)))
            .expect("owner turn");
        if !runtime.serving.storage().dns().has_active_exchange()
            && name_published(&runtime, 0, Family::A)
        {
            published = true;
            break;
        }
    }
    assert!(
        published,
        "the cooperative exchange must publish before the idle probe"
    );

    let probe_start = Instant::now();
    let mut wakeups = 0u32;
    for _ in 0..20 {
        runtime
            .turn(Some(Duration::from_millis(5)))
            .expect("idle owner turn");
        if runtime.serving.take_dns_event() {
            wakeups += 1;
        }
    }
    let elapsed = probe_start.elapsed();
    drop(responder);
    assert_eq!(
        wakeups, 0,
        "an exchange settled idle must produce no DNS wakeups (no retained registered socket)"
    );
    assert!(
        elapsed >= Duration::from_millis(80),
        "idle turns must wait out the serving timeout rather than spin: {elapsed:?}"
    );
}

fn reconnect_falsifier_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (responder_addr, responder) = spawn_responder_close_after_answer();

    start_serving_exchange(
        &mut runtime,
        responder_addr,
        Family::A,
        Instant::now() + Duration::from_secs(10),
    );
    let first = turn_until(
        &mut runtime,
        Some(Duration::from_millis(5)),
        200,
        |runtime| name_published(runtime, 0, Family::A),
    );
    assert!(
        first,
        "the first exchange must publish against a responder that closes after answering"
    );

    start_serving_exchange(
        &mut runtime,
        responder_addr,
        Family::Aaaa,
        Instant::now() + Duration::from_secs(10),
    );
    let second = turn_until(
        &mut runtime,
        Some(Duration::from_millis(5)),
        200,
        |runtime| name_published(runtime, 0, Family::Aaaa),
    );
    drop(responder);
    assert!(
        second,
        "a reconnect after the peer closed must publish through a fresh connection"
    );
}

use crate::runtime::storage::{ServingMode, StartupDecision};

/// Mirrors main.rs exactly: the retained serving workspaces are preallocated
/// BEFORE any DNS exchange, the startup window then runs over that complete
/// owner, and the serving decision's listener is attached for traffic.
///
/// The listen port is kernel-assigned inside the startup window, so that bind
/// is the port's single owner and the client dials the port the listener
/// actually holds; no probe is bound, dropped, or re-taken. The literal below
/// only has to parse: the kernel-assigned override replaces it before boot.
fn main_wiring_body() {
    let storage =
        ServeStorage::boot(&config(1).with_kernel_assigned_test_listener()).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut owner =
        Preallocated::preallocate(storage, traffic).expect("preallocate serving workspaces");
    assert!(
        !owner.serving().storage().dns().has_active_exchange(),
        "the retained DNS transport must not start an exchange before the window"
    );

    let (responder_addr, responder) = spawn_responder_keep_alive();
    let outcome = owner
        .run_startup_within(responder_addr, 1000, Duration::from_secs(2))
        .expect("startup window");
    let decision = outcome.decision();
    assert_eq!(decision, StartupDecision::Serve(ServingMode::Full));
    assert_eq!(
        outcome.report.family_results[0][0],
        Some(Ok(crate::dns::transport::PublishedKind::ResolvedPositive))
    );
    assert!(!outcome.report.attempted[0][1]);
    assert_eq!(outcome.report.family_results[0][1], None);
    let listener = outcome
        .into_listener()
        .expect("a serving decision binds the connect listener");
    let port = listener.local_addr().expect("bound listener addr").port();
    let mut runtime = owner.attach(listener).expect("attach listener + dns");

    let client = connect(port);
    let mut accepted = false;
    for _ in 0..200 {
        runtime
            .turn(Some(Duration::from_millis(2)))
            .expect("owner turn");
        if runtime.serving().storage().occupied() > 0 {
            accepted = true;
            break;
        }
    }
    drop(client);
    drop(responder);
    assert!(
        accepted,
        "the wired owner must accept the client on the startup-bound listener"
    );
}

/// The shared-startup window must observe a queued SIGTERM even while the
/// first-failure warning sits queued in an unblocked runnable sink and the
/// retry backoff offers nothing due: the zero-wait log state must not
/// `continue` past the shared poll. The warning is enqueued before the
/// window (the 97nx queued-runnable state), the signal byte is queued
/// before the window, and the refused nameserver (a dead loopback port)
/// keeps the exchange pending so the window cannot resolve early. A
/// correct owner settles Terminated and never binds a listener; a starved
/// owner spins to the window deadline and decides Exit75 instead.
fn startup_starvation_falsifier_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate");
    owner.serving.storage_mut().logs_mut().startup_warning_ctx(
        1000,
        "sub.example.org",
        Family::A,
        "timeout",
        None,
    );
    let dead = ephemeral_port();
    let dead_addr = SocketAddr::from(([127, 0, 0, 1], dead));
    owner
        .wake_signal_test()
        .expect("self-pipe test write end")
        .write_all(&[1])
        .expect("queue a SIGTERM byte before the startup window");
    let outcome = owner
        .run_startup_within(dead_addr, 1000, Duration::from_secs(2))
        .expect("startup window");
    assert_eq!(
        outcome.decision(),
        StartupDecision::Terminated,
        "a queued SIGTERM during a queued-runnable retry backoff must settle as the \
         terminated outcome instead of being starved by the queued runnable warning"
    );
    assert!(
        outcome.listener().is_none(),
        "the terminated startup must never bind a listener"
    );
}

fn test_sink_file() -> std::fs::File {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "alumina-runtime-log-{}-{}.log",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .expect(
            "exclusive temp sink file: a pre-existing path is an explicit failure, never a clobber",
        );
    std::fs::remove_file(&path).expect("unlink exact test sink");
    file
}

fn drain_sink_text(file: &mut std::fs::File) -> String {
    file.rewind().expect("rewind the sink");
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).expect("read the sink");
    String::from_utf8(buf).expect("ascii log records")
}

fn drained_warning_lines(file: &mut std::fs::File) -> Vec<String> {
    let text = drain_sink_text(file);
    text.lines()
        .filter(|line| line.contains("kind=startup_warning"))
        .map(str::to_owned)
        .collect()
}

fn startup_warning_private_owner_body() {
    let port = ephemeral_port();
    let mut storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
    let mut file = test_sink_file();
    *storage.logs_mut() = crate::log::LogStore::with_fd(&file).expect("file sink store");
    let dead_addr = SocketAddr::from(([127, 0, 0, 1], ephemeral_port()));
    let outcome = storage
        .run_startup_within(dead_addr, 1000, Duration::from_secs(2))
        .expect("startup window");
    assert!(
        outcome.report.failed >= 2,
        "the refused nameserver must produce several counted failures, observed {}",
        outcome.report.failed
    );
    let warnings = drained_warning_lines(&mut file);
    assert_eq!(
        warnings.len(),
        1,
        "exactly one private first-failure warning across {} failures, sink: {warnings:?}",
        outcome.report.failed
    );
    assert!(
        warnings[0].contains("reason=\"connect\""),
        "the private warning must carry the actually observed refused-connect cause: {}",
        warnings[0]
    );
}

fn startup_warning_cooperative_owner_body() {
    let port = ephemeral_port();
    let mut storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut file = test_sink_file();
    *storage.logs_mut() = crate::log::LogStore::with_fd(&file).expect("file sink store");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate");
    let dead_addr = SocketAddr::from(([127, 0, 0, 1], ephemeral_port()));
    let outcome = owner
        .run_startup_within(dead_addr, 1000, Duration::from_secs(2))
        .expect("startup window");
    assert!(
        outcome.report.failed >= 2,
        "the cooperative owner must observe several counted failures, observed {}",
        outcome.report.failed
    );
    assert!(
        outcome
            .report
            .family_results
            .iter()
            .any(|pair| matches!(pair[1], Some(Err(_)))),
        "the cooperative owner retains a concluded AAAA failure"
    );
    let warnings = drained_warning_lines(&mut file);
    assert_eq!(
        warnings.len(),
        1,
        "exactly one cooperative first-failure warning across {} failures, sink: {warnings:?}",
        outcome.report.failed
    );
    assert!(
        warnings[0].contains("reason=\"connect\""),
        "the cooperative warning must carry the actually observed refused-connect cause: {}",
        warnings[0]
    );
    let all = drain_sink_text(&mut file);
    assert!(
        all.contains("kind=startup_final"),
        "the cooperative startup window must emit its own startup_final report (sink must not be empty), sink: {all}"
    );
    assert!(
        !all.contains("kind=exchange_failed"),
        "the cooperative startup window must never emit a serving exchange_failed record, sink: {all}"
    );
}

fn shutdown_falsifier_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (responder_addr, responder) = spawn_stall_responder();

    let exchange_deadline = Instant::now() + Duration::from_secs(30);
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(responder_addr);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(0, Family::A, exchange_deadline, ExchangeClass::Serving)
        .expect("start exchange");
    assert!(
        runtime.serving().storage().dns().has_active_exchange(),
        "the exchange must be active before the signal"
    );

    runtime
        .serving
        .on_sigterm()
        .expect("first observed SIGTERM");
    assert!(
        runtime.serving().is_shutdown(),
        "the runtime owner must enter shutdown after the first signal"
    );
    assert!(
        !runtime.serving().storage().dns().has_active_exchange(),
        "the retained DNS transport must be cancelled at the first signal"
    );
    assert!(
        !runtime.dns_deadline_due(),
        "no DNS deadline may remain due after the transport is cancelled"
    );

    for _ in 0..10 {
        runtime
            .turn(Some(Duration::from_millis(5)))
            .expect("owner turn during shutdown");
        assert!(
            runtime.serving().is_shutdown(),
            "a serving turn must not leave the draining phase"
        );
    }
    drop(responder);
}

/// The shared startup window must resolve every allowlist name over one
/// reusable connection, exactly as the private driver does: the window
/// owner closes the transport once at the end, never after each published
/// name. A first-session-only responder proves the connection stayed warm
/// across names — a per-publish close reconnects the second name onto a
/// silent session it can never resolve, forcing the decision down from
/// Full to Exit75.
fn startup_reuse_window_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate");

    let (responder_addr, responder) = spawn_responder_first_session_only();
    let outcome = owner
        .run_startup_within(responder_addr, 1000, Duration::from_secs(3))
        .expect("startup window");
    drop(responder);

    assert_eq!(
        outcome.decision(),
        StartupDecision::Serve(ServingMode::Full),
        "both allowlist names must resolve on a single reusable startup connection"
    );
}

/// The R1 repair proof: the actual startup window must zero its single poll
/// while the active exchange is sendable-without-wait. A real `DoT` handshake
/// is parked in `HandshakeContinue` for a few advances (test countdown knob,
/// no mid-window mutation), so the `pre_poll` hook sees the pump re-advance the
/// exchange immediately instead of riding out the window deadline; once the
/// countdown releases, the held handshake resumes and the window still
/// resolves every name promptly, never to the exchange/window deadline.
#[derive(Default)]
struct ZeroWaitObservation {
    observations: std::rc::Rc<std::cell::Cell<usize>>,
    worst_gap: std::rc::Rc<std::cell::Cell<Duration>>,
    last: std::rc::Rc<std::cell::Cell<Option<Instant>>>,
    observed_continue: std::rc::Rc<std::cell::Cell<bool>>,
}

fn arm_zero_wait_hook(owner: &mut Preallocated) -> ZeroWaitObservation {
    use std::rc::Rc;

    let observation = ZeroWaitObservation::default();
    let obs_hook = Rc::clone(&observation.observations);
    let gap_hook = Rc::clone(&observation.worst_gap);
    let last_hook = Rc::clone(&observation.last);
    let continue_hook = Rc::clone(&observation.observed_continue);
    let hook = Rc::new(move |serving: &ServingLoop| {
        let dns = serving.storage().dns();
        if !dns.has_active_exchange() || dns.needs_wait() {
            return;
        }
        if dns.exchange_step() == Some(ExchangeStep::HandshakeContinue) {
            continue_hook.set(true);
        }
        obs_hook.set(obs_hook.get() + 1);
        let now = Instant::now();
        if let Some(prev) = last_hook.get() {
            let gap = now.saturating_duration_since(prev);
            if gap > gap_hook.get() {
                gap_hook.set(gap);
            }
        }
        last_hook.set(Some(now));
    });
    owner.serving.arm_pre_poll_hook(hook);
    observation
}

fn startup_zero_wait_body() {
    let config_port = ephemeral_port();
    let storage = ServeStorage::boot(&dot_config_window(config_port, &pinned_resolver()))
        .expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate");
    owner
        .serving
        .storage_mut()
        .dns_mut()
        .set_hold_handshake_defer_remaining(6);
    let observation = arm_zero_wait_hook(&mut owner);

    let responder = spawn_tls_responder(GOOD_CERT, GOOD_KEY, AdversarialReply::Positive);
    let port = responder.port();
    let started = Instant::now();
    let outcome = owner
        .run_startup_within(
            SocketAddr::from(([127, 0, 0, 1], port)),
            1000,
            Duration::from_secs(6),
        )
        .expect("startup window");
    let elapsed = started.elapsed();
    owner
        .serving
        .storage_mut()
        .dns_mut()
        .close_connection()
        .expect("window teardown close must succeed");
    drop(responder);

    assert!(
        observation.observed_continue.get(),
        "the window must park the held handshake in HandshakeContinue"
    );
    assert!(
        observation.observations.get() >= 2,
        "the pump must re-advance a sendable exchange more than once, saw {:?}",
        observation.observations.get()
    );
    assert!(
        observation.worst_gap.get() < Duration::from_millis(250),
        "a sendable exchange must never get a real deadline-length wait; worst gap {:?}",
        observation.worst_gap.get()
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "the window must resolve promptly, not ride out its deadline: took {elapsed:?}"
    );
    assert_eq!(
        outcome.decision(),
        StartupDecision::Serve(ServingMode::Full),
        "both names must resolve once the deferred handshake resumes"
    );
}

/// The retained DNS transport must reach an observable `Receiving` step
/// against a peer that withholds its answer, and the first-observed
/// SIGTERM — delivered through the real signal self-pipe and observed by a
/// serving `turn`, not by calling `on_sigterm` directly — must cancel the
/// active exchange, leave no DNS deadline due, and keep the owner draining
/// across later turns.
fn selfpipe_receiving_cancellation_body() {
    let port = ephemeral_port();
    let (mut runtime, responder) =
        boot_stalled_runtime(port, &config(port), Duration::from_secs(30));

    let saw_receiving = turn_until(
        &mut runtime,
        Some(Duration::from_millis(2)),
        300,
        |runtime| {
            matches!(
                runtime.serving.storage().dns().exchange_step(),
                Some(crate::dns::transport::ExchangeStep::Receiving)
            )
        },
    );
    assert!(
        saw_receiving,
        "the retained DNS exchange must observably reach Receiving against a silent peer"
    );
    assert!(
        runtime.serving().storage().dns().has_active_exchange(),
        "the exchange must be active when the SIGTERM self-pipe byte lands"
    );

    runtime
        .serving
        .signal_wake_mut()
        .expect("self-pipe test write end")
        .write_all(&[1])
        .expect("queue a SIGTERM byte through the real self-pipe");
    for _ in 0..10 {
        runtime
            .turn(Some(Duration::from_millis(5)))
            .expect("owner turn during shutdown");
        assert!(
            runtime.serving().is_shutdown(),
            "the first self-pipe-observed SIGTERM must enter the draining phase"
        );
        assert!(
            !runtime.serving().storage().dns().has_active_exchange(),
            "the active Receiving exchange must be cancelled at the first signal"
        );
        assert!(
            !runtime.dns_deadline_due(),
            "no DNS deadline may remain due after the transport is cancelled"
        );
    }
    drop(responder);
}

/// Every allowlist name resolves, so the window leaves the selection loop
/// all-resolved; only then — at the pre-settlement checkpoint, before the
/// zero-wait recheck decides Serve-vs-Terminated — a real SIGTERM self-pipe
/// byte becomes readable. The settlement turn must observe it and settle
/// Terminated, never binding a listener: the
/// pending-signal race is against the settlement boundary, not a stale DNS
/// deadline.
fn post_all_resolved_settlement_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate");
    let (responder_addr, responder) = spawn_responder_keep_alive();

    let wake = owner
        .serving
        .signal_wake_mut()
        .expect("self-pipe test write end")
        .try_clone()
        .expect("clone the self-pipe write end for the settlement hook");
    owner.serving.arm_pre_settlement_hook(Box::new(move || {
        let mut wake = wake;
        wake.write_all(&[1])
            .expect("queue a SIGTERM byte at the pre-settlement checkpoint");
    }));

    let outcome = owner
        .run_startup_within(responder_addr, 1000, Duration::from_secs(5))
        .expect("startup window");
    drop(responder);

    assert_eq!(
        outcome.decision(),
        StartupDecision::Terminated,
        "a SIGTERM readable at the post-all-resolved pre-settlement checkpoint must settle \
         Terminated through the zero-wait recheck"
    );
    assert!(
        outcome.listener().is_none(),
        "the terminated startup must never bind a listener"
    );
}

/// Mirrors the e2e SIMULTANEOUS-COMPLETION case natively and proves the
/// same-batch ownership claim: once the final allowlist exchange's query is
/// on the wire the pre-poll hook spins until the responder reports the
/// answer withheld, releases it, waits until the owner's DNS stream is
/// readable but not yet read, and only then queues the SIGTERM byte, so a
/// single in-loop poll observes DNS-ready plus the pending signal in one
/// batch. A correct owner must settle that batch as Terminated (signal
/// priority over a just-completed DNS readiness) and never bind a listener
/// and must not count the final name as resolved or
/// published past the signal. Both ordering defenses matter: the startup DNS
/// transport cancellation in `on_sigterm` clears the active exchange inside
/// the same turn, and the post-poll loop head re-checks shutdown before
/// `advance_dns` runs — either alone keeps the final name unpublished.
struct HeldFinalControl {
    held: std::sync::Arc<std::sync::atomic::AtomicBool>,
    release: std::sync::mpsc::Sender<()>,
    wrote: std::sync::mpsc::Receiver<()>,
}

fn arm_both_ready_hook(owner: &mut Preallocated, control: HeldFinalControl) {
    use std::cell::{Cell, RefCell};

    let wake = RefCell::new(
        owner
            .serving
            .signal_wake_mut()
            .expect("self-pipe test write end")
            .try_clone()
            .expect("clone the self-pipe write end"),
    );
    let fired = Cell::new(false);
    let HeldFinalControl {
        held,
        release,
        wrote,
    } = control;
    let hook = std::rc::Rc::new(move |serving: &ServingLoop| {
        if fired.get() {
            return;
        }
        if serving.test_active_ordinal() == Some(1) && !serving.test_active_receiving() {
            return;
        }
        let spin_deadline = Instant::now() + Duration::from_millis(1500);
        while !held.load(std::sync::atomic::Ordering::SeqCst) {
            if serving.test_active_ordinal() != Some(1) {
                return;
            }
            assert!(
                Instant::now() < spin_deadline,
                "final allowlist answer must be withheld once the final exchange is in flight"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        fired.set(true);
        release
            .send(())
            .expect("release the held final allowlist answer");
        wrote
            .recv_timeout(Duration::from_secs(5))
            .expect("the held answer write_response must return before the signal byte");
        assert!(
            spin_until_dns_readable(serving, Duration::from_secs(5)),
            "owner DNS fd must become readable after the write ack"
        );
        wake.borrow_mut()
            .write_all(&[1])
            .expect("queue a SIGTERM byte only after DNS-ready is observed");
    });
    owner.serving.arm_pre_poll_hook(hook);
}

fn both_ready_settlement_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate");

    let (responder_addr, held_flag, release_tx, wrote_rx, responder) = spawn_responder_hold_final();
    arm_both_ready_hook(
        &mut owner,
        HeldFinalControl {
            held: held_flag,
            release: release_tx,
            wrote: wrote_rx,
        },
    );

    let outcome = owner
        .run_startup_within(responder_addr, 1000, Duration::from_secs(5))
        .expect("startup window");
    drop(responder);

    assert_eq!(
        outcome.decision(),
        StartupDecision::Terminated,
        "same-batch DNS-ready + pending signal must settle Terminated, never Serve"
    );
    assert!(
        outcome.listener().is_none(),
        "the terminated startup must never bind a listener"
    );
    assert_eq!(
        outcome.report.resolved_names, 1,
        "the final name's answer became readable in the same poll batch, so the \
         post-batch turn re-checks shutdown before advance_dns and never counts it resolved"
    );
}

/// F3 boundary: a complete response already readable at window expiry must
/// not be published. The window withholds the final allowlist answer until
/// the exchange deadline passes with the response fully queued on the DNS fd;
/// the pre-publication clock check (§Configuration & DNS) must fail the
/// exchange without publishing, so the name stays unresolved and no later
/// publication occurs.
fn startup_expiry_gates_already_readable_response_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate");

    let (responder_addr, held_flag, release_tx, wrote_rx, responder) = spawn_responder_hold_final();

    let fired = std::cell::Cell::new(false);
    let held_for_hook = held_flag;
    let release = release_tx;
    let wrote = wrote_rx;
    let hook = std::rc::Rc::new(move |serving: &ServingLoop| {
        if fired.get() {
            return;
        }
        if serving.test_active_ordinal() != Some(1) || !serving.test_active_receiving() {
            return;
        }
        let spin_deadline = Instant::now() + Duration::from_millis(1500);
        while !held_for_hook.load(std::sync::atomic::Ordering::SeqCst) {
            if serving.test_active_ordinal() != Some(1) {
                return;
            }
            assert!(
                Instant::now() < spin_deadline,
                "the final answer must be withheld once the final exchange is in flight"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        fired.set(true);
        release
            .send(())
            .expect("release the held final allowlist answer");
        wrote
            .recv_timeout(Duration::from_secs(5))
            .expect("the held answer write_response must return before the exchange deadline");
        assert!(
            spin_until_dns_readable(serving, Duration::from_secs(5)),
            "the complete response must become readable before the exchange deadline"
        );
        spin_until(exchange_deadline(serving));
    });
    owner.serving.arm_pre_poll_hook(hook);

    let outcome = owner
        .run_startup_within(responder_addr, 1000, Duration::from_secs(6))
        .expect("startup window");
    drop(responder);

    assert!(
        !owner_name_published(&owner, 1, Family::A),
        "a response already readable at expiry must never be published"
    );
    assert_eq!(
        outcome.report.resolved_names, 1,
        "only the initially-resolved name may count resolved at expiry"
    );
}

/// F3 boundary: a response completing during the final turn (after the
/// exchange deadline) must not be published. The window withholds the final
/// answer until the exchange deadline has passed, so the response completes
/// strictly after expiry; the pre-publication clock check must fail the
/// exchange without publishing (§Configuration & DNS).
fn startup_expiry_gates_response_completing_during_final_turn_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate");

    let (responder_addr, held_flag, release_tx, wrote_rx, responder) = spawn_responder_hold_final();

    let fired = std::cell::Cell::new(false);
    let held_for_hook = held_flag;
    let release = release_tx;
    let wrote = wrote_rx;
    let hook = std::rc::Rc::new(move |serving: &ServingLoop| {
        if fired.get() {
            return;
        }
        if serving.test_active_ordinal() != Some(1) || !serving.test_active_receiving() {
            return;
        }
        let spin_deadline = Instant::now() + Duration::from_millis(1500);
        while !held_for_hook.load(std::sync::atomic::Ordering::SeqCst) {
            if serving.test_active_ordinal() != Some(1) {
                return;
            }
            assert!(
                Instant::now() < spin_deadline,
                "the final answer must be withheld once the final exchange is in flight"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        fired.set(true);
        spin_until(exchange_deadline(serving));
        release
            .send(())
            .expect("release the held final allowlist answer after expiry");
        wrote
            .recv_timeout(Duration::from_secs(5))
            .expect("the held answer write_response must return after expiry");
        assert!(
            spin_until_dns_readable(serving, Duration::from_millis(500)),
            "the response must complete after the exchange deadline"
        );
    });
    owner.serving.arm_pre_poll_hook(hook);

    let outcome = owner
        .run_startup_within(responder_addr, 1000, Duration::from_secs(6))
        .expect("startup window");
    drop(responder);

    assert!(
        !owner_name_published(&owner, 1, Family::A),
        "a response completing after expiry must never be published"
    );
    assert_eq!(
        outcome.report.resolved_names, 1,
        "only the initially-resolved name may count resolved at expiry"
    );
}

/// F3 boundary: the serving runtime must cancel a retained startup exchange
/// whose window already expired rather than let it advance and publish past
/// expiry. A past-deadline exchange is constructed directly on the attached
/// owner (bypassing the window) and deliberately NOT marked as serving; one
/// serving turn must cancel it without mutating the refresh schedule and
/// without any publication (§Configuration & DNS).
fn retained_startup_exchange_cannot_advance_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (responder_addr, responder) = spawn_stall_responder();

    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(responder_addr);
    let past_deadline = Instant::now() - Duration::from_secs(1);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(0, Family::A, past_deadline, ExchangeClass::Startup)
        .expect("start a retained startup exchange past its deadline");

    assert!(
        !runtime.serving.storage().dns().active_is_serving(),
        "a directly-started exchange is a retained startup exchange, not a serving refresh"
    );
    let due_before = runtime.serving.storage().schedules().due_time(0, Family::A);

    runtime
        .turn(Some(Duration::from_millis(2)))
        .expect("one serving turn");

    let due_after = runtime.serving.storage().schedules().due_time(0, Family::A);
    assert!(
        !runtime.serving.storage().dns().has_active_exchange(),
        "the retained startup exchange must be cancelled by the serving runtime"
    );
    assert!(
        !name_published(&runtime, 0, Family::A),
        "a retained startup exchange past deadline must never publish"
    );
    assert_eq!(
        due_before, due_after,
        "cancelling a retained startup exchange must not mutate the refresh schedule"
    );
    drop(responder);
}

/// F-06 regression, production-path pin: a due schedule and an idle serving
/// owner must auto-start a refresh through
/// [`ServeStorage::start_due_serving_refresh`] (serve.rs:811) — the only
/// serving classification site — and that started exchange must carry
/// [`ExchangeClass::Serving`]. The startup
/// cancellation guard at the top of every turn (runtime.rs:258-262) cancels
/// only a retained [`ExchangeClass::Startup`] exchange; a refresh whose class
/// were mis-started at the production site would read as retained startup work
/// and be cancelled there, losing the refresh. The typed class makes the
/// forgotten state unrepresentable; this test drives the production site
/// through a due schedule and pins the classification via
/// [`StartupDns::active_is_serving`] without re-supplying the class at a test
/// call site.
fn serving_refresh_survives_next_turn_body() {
    let port = ephemeral_port();
    let (mut runtime, responder) = boot_peer_runtime(port, &config(port));

    let secs = runtime.serving().storage().dns().now_u64();
    set_due(&mut runtime, Family::A, secs);
    assert!(
        !runtime.serving().storage().dns().has_active_exchange(),
        "the retained transport must be idle before the due refresh"
    );

    let started = turn_until(
        &mut runtime,
        Some(Duration::from_millis(2)),
        200,
        |runtime| runtime.serving().storage().dns().has_active_exchange(),
    );
    assert!(
        started,
        "an idle serving owner must auto-start the due refresh through \
         the production start_due_serving_refresh path"
    );
    assert!(
        runtime.serving().storage().dns().active_is_serving(),
        "the production-started refresh must be classified Serving \
         (active_is_serving), not re-supplied at a test call site"
    );

    runtime
        .turn(Some(Duration::from_millis(2)))
        .expect("one more serving turn");
    assert!(
        runtime.serving().storage().dns().has_active_exchange(),
        "a Serving-class refresh must survive the next turn's startup-exchange \
         cancellation guard (runtime.rs:258-262)"
    );
    assert!(
        runtime.serving().storage().dns().active_is_serving(),
        "and must still be classified Serving after that turn"
    );

    let concluded = turn_until(
        &mut runtime,
        Some(Duration::from_millis(5)),
        200,
        |runtime| !runtime.serving().storage().dns().has_active_exchange(),
    );
    assert!(
        concluded,
        "the survived Serving refresh must conclude through the serving turns \
         once the stall responder answers, not hang"
    );
    drop(responder);
}

/// F1 regression (alox18): the corroboration exchange must conclude through the
/// real serving path. The corroboration is a pure-sensor probe exchange started
/// by the serving owner; if `cancel_retained_startup_exchange` cancelled it at
/// the start of the next serving turn (its `!serving` discriminator), the
/// conflict/consistent logic would never run and the incident latch would be
/// lost. This test seeds an in-flight corroboration exchange and drives it
/// through `Runtime::turn`, asserting the conflict outcome fires.
fn corroboration_concludes_through_serving_turns_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (responder_addr, responder) = spawn_responder_keep_alive();

    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(responder_addr);
    let fqdn = crate::config::Fqdn::parse("sub.example.org:443").expect("fqdn");
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .seed_corroboration_for_test(&fqdn)
        .expect("seed corroboration");

    assert!(
        runtime.serving.storage().dns().has_active_exchange(),
        "the corroboration exchange must be in flight after seeding"
    );

    let mut conflict = false;
    for _ in 0..200 {
        runtime
            .turn(Some(Duration::from_millis(5)))
            .expect("owner turn");
        if runtime
            .serving
            .storage()
            .enforcement()
            .monitor()
            .facts_dns_anomaly(crate::enforcement::monitor::DnsAnomalyKind::CorroborationConflict)
            > 0
        {
            conflict = true;
            break;
        }
        if !runtime.serving.storage().dns().has_active_exchange() {
            break;
        }
    }
    assert!(
        conflict,
        "the corroboration exchange must conclude through the serving turns and emit the conflict fact"
    );
    drop(responder);
}

fn sink_runtime(port: u16) -> (Runtime, std::fs::File) {
    let mut storage = ServeStorage::boot(&config(port.max(1))).expect("boot storage");
    let file = test_sink_file();
    *storage.logs_mut() = crate::log::LogStore::with_fd(&file).expect("file sink store");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    (runtime, file)
}

fn held_loopback_peer() -> (StdListener, SocketAddr) {
    let held = StdListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind held peer");
    let addr = held.local_addr().expect("held peer addr");
    (held, addr)
}

fn begin_two_resolver_window(runtime: &mut Runtime, peer: SocketAddr) {
    let set = crate::dns::resolver::ResolverSet::from_slice(&[
        crate::dns::resolver::select("127.0.0.1").expect("loopback resolver"),
        crate::dns::resolver::select("127.0.0.1").expect("loopback resolver"),
    ])
    .expect("two-resolver set");
    let now = runtime.serving.storage().dns().now_u64();
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .begin_window(peer, set, now, Duration::from_secs(10))
        .expect("begin window");
}

fn settle_probe_against_dead_peer(runtime: &mut Runtime, peer: SocketAddr) {
    let fqdn = crate::config::Fqdn::parse("sub.example.org:443").expect("fqdn");
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(peer);
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .seed_corroboration_for_test(&fqdn)
        .expect("seed corroboration");
    for _ in 0..50 {
        runtime
            .turn(Some(Duration::from_millis(1)))
            .expect("owner turn");
        if !runtime.serving.storage().dns().has_active_exchange() {
            break;
        }
    }
    assert!(
        !runtime.serving.storage().dns().has_active_exchange(),
        "the seeded probe exchange must settle through the serving turns"
    );
}

fn assert_per_event_resolver_attribution(text: &str) {
    let failed: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("kind=exchange_failed"))
        .collect();
    assert_eq!(failed.len(), 2, "one record per failure: {text}");
    let probe = failed
        .iter()
        .find(|line| line.contains("reason=\"connect\""))
        .expect("probe refused-connect record");
    assert!(
        probe.contains("resolver=1"),
        "the probe must carry the per-event resolver 1, not the history origin 0: {probe}"
    );
    let serving = failed
        .iter()
        .find(|line| line.contains("reason=\"timeout\""))
        .expect("serving timeout record");
    assert!(
        serving.contains("resolver=0"),
        "serving keeps resolver 0: {serving}"
    );
}

fn drive_recovery_until_published(runtime: &mut Runtime, peer: SocketAddr) {
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(peer);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(
            0,
            Family::A,
            Instant::now() + Duration::from_secs(10),
            ExchangeClass::Serving,
        )
        .expect("start recovery exchange");
    for _ in 0..50 {
        runtime
            .turn(Some(Duration::from_millis(1)))
            .expect("recovery turn");
        if name_published(runtime, 0, Family::A) {
            break;
        }
    }
}

fn assert_failover_origin_frames(text: &str) {
    let kind = |needle: &str| {
        text.lines()
            .filter(|line| line.contains(&format!("kind={needle}")))
            .collect::<Vec<_>>()
    };
    let failed = kind("exchange_failed");
    assert_eq!(failed.len(), 3, "three counted failures: {text}");
    assert!(
        failed.iter().all(|line| line.contains("resolver=0")),
        "every counted failure keeps origin 0: {failed:?}"
    );
    let open = kind("incident_open");
    assert_eq!(open.len(), 1, "one incident open: {text}");
    assert!(
        open[0].contains("resolver=0"),
        "the open names origin 0: {}",
        open[0]
    );
    let recovered = kind("incident_recovered");
    assert_eq!(recovered.len(), 1, "one incident recovery: {text}");
    assert!(
        recovered[0].contains("resolver=1"),
        "the recovery names resolver 1: {}",
        recovered[0]
    );
    let summary = kind("incident_summary");
    assert_eq!(summary.len(), 1, "one closed-window summary: {text}");
    assert!(
        summary[0].contains("a_resolver=0"),
        "the closed summary keeps origin 0 despite current 1: {}",
        summary[0]
    );
    assert!(
        summary[0].contains("a_failures=3"),
        "the closed window counted three failures: {}",
        summary[0]
    );
}

#[cfg(feature = "alloc-witness")]
fn drive_until_exchange_settles(runtime: &mut Runtime, attempts: usize, step: Duration) {
    for _ in 0..attempts {
        runtime.turn(Some(step)).expect("owner turn");
        if !runtime.serving.storage().dns().has_active_exchange() {
            break;
        }
    }
}

fn probe_exchange_failed_reports_per_event_resolver_body() {
    let port = ephemeral_port();
    let (mut runtime, mut file) = sink_runtime(port);
    let (_held, held_addr) = held_loopback_peer();
    begin_two_resolver_window(&mut runtime, held_addr);
    start_serving_exchange(
        &mut runtime,
        held_addr,
        Family::A,
        Instant::now() - Duration::from_secs(1),
    );
    assert!(
        runtime
            .cooperative_dns_turn()
            .expect("serving turn")
            .is_none()
    );

    let (dead, dead_addr) = held_loopback_peer();
    drop(dead);
    settle_probe_against_dead_peer(&mut runtime, dead_addr);

    let text = drain_sink_text(&mut file);
    assert_per_event_resolver_attribution(&text);
    assert_eq!(
        runtime.serving.storage().dns().current_resolver_index(),
        Some(0),
        "the failed probe must restore the pre-probe resolver 0"
    );
}

fn failover_and_recovery_emit_truthful_origin_body() {
    let port = ephemeral_port();
    let (mut runtime, mut file) = sink_runtime(port);
    let (dead, dead_addr) = held_loopback_peer();
    drop(dead);
    begin_two_resolver_window(&mut runtime, dead_addr);
    for _ in 0..3 {
        start_serving_exchange(
            &mut runtime,
            dead_addr,
            Family::A,
            Instant::now() - Duration::from_secs(1),
        );
        runtime
            .turn(Some(Duration::from_millis(1)))
            .expect("owner turn");
    }
    assert_eq!(
        runtime.serving.storage().dns().current_resolver_index(),
        Some(1),
        "three counted failures must relocate the active resolver to 1"
    );

    let (responder_addr, responder) = spawn_responder_keep_alive();
    std::thread::sleep(Duration::from_millis(1200));
    drive_recovery_until_published(&mut runtime, responder_addr);
    assert!(
        name_published(&runtime, 0, Family::A),
        "the real validated answer must publish ordinal 0 family A"
    );
    assert_eq!(
        runtime
            .serving
            .storage()
            .dns()
            .last_failure_origin(0, Family::A),
        Some(0),
        "the saved last-failed origin must survive the recovery"
    );
    drop(responder);

    let text = drain_sink_text(&mut file);
    assert_failover_origin_frames(&text);
}

enum SessionGate {
    Answer(Box<dyn FnMut(Vec<u8>) -> Option<Vec<u8>>>),
    AnswerThenSilent(Box<dyn FnMut(Vec<u8>) -> Option<Vec<u8>>>),
    Silent,
}

fn drain_silently(sock: &mut TcpStream, stop: &std::sync::atomic::AtomicBool) {
    sock.set_nonblocking(true)
        .expect("silent session nonblocking");
    let mut sink = [0u8; 64];
    loop {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        match sock.read(&mut sink) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => break,
        }
    }
}

fn answer_until_silent(
    sock: &mut TcpStream,
    answer: &mut dyn FnMut(Vec<u8>) -> Option<Vec<u8>>,
    stop: &std::sync::atomic::AtomicBool,
) -> bool {
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        let Some(query) = read_query_interruptible(sock, stop) else {
            return false;
        };
        let Some(reply) = answer(query) else {
            return true;
        };
        if write_response_interruptible(sock, &reply, stop).is_err() {
            return false;
        }
    }
    false
}

fn run_session_gate(sock: &mut TcpStream, gate: SessionGate, stop: &std::sync::atomic::AtomicBool) {
    match gate {
        SessionGate::Answer(mut answer) => {
            sock.set_nonblocking(true)
                .expect("answer session nonblocking");
            answer_until_silent(sock, &mut *answer, stop);
        }
        SessionGate::AnswerThenSilent(mut answer) => {
            sock.set_nonblocking(true)
                .expect("answer-then-silent session nonblocking");
            if answer_until_silent(sock, &mut *answer, stop) {
                drain_silently(sock, stop);
            }
        }
        SessionGate::Silent => drain_silently(sock, stop),
    }
}

fn spawn_supervised_responder(
    on_session: impl FnMut(usize) -> SessionGate + Send + 'static,
) -> (
    SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = StdListener::bind("127.0.0.1:0").expect("bind responder");
    let addr = listener.local_addr().expect("responder addr");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_for_thread = stop.clone();
    let handle = thread::spawn(move || {
        let mut on_session = on_session;
        let mut session = 0usize;
        loop {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            session += 1;
            if stop_for_thread.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            run_session_gate(&mut sock, on_session(session), &stop_for_thread);
        }
    });
    (addr, stop, handle)
}

fn spawn_supervised_positive_with_count() -> (
    SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    thread::JoinHandle<()>,
) {
    let queries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let queries_in_responder = queries.clone();
    let (addr, stop, handle) = spawn_supervised_responder(move |_session| {
        let queries_for_query = queries_in_responder.clone();
        SessionGate::Answer(Box::new(move |query| {
            queries_for_query.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            positive_response(&query)
        }))
    });
    (addr, stop, queries, handle)
}

fn spawn_supervised_first_session_positive_then_silent_with_count() -> (
    SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    thread::JoinHandle<()>,
) {
    let sessions = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sessions_for_thread = sessions.clone();
    let (addr, stop, handle) = spawn_supervised_responder(move |session| {
        sessions_for_thread.store(session, std::sync::atomic::Ordering::SeqCst);
        if session == 1 {
            // Serve the startup exchanges (A + AAAA on the retained transport),
            // then go silent so the first serving refresh — which reuses this
            // retained session under F1 retention — fails and exercises the
            // owner's backoff retry path instead of being answered positively.
            let mut served = 0usize;
            SessionGate::AnswerThenSilent(Box::new(move |query| {
                served += 1;
                if served <= 2 {
                    positive_response(&query)
                } else {
                    None
                }
            }))
        } else {
            SessionGate::Silent
        }
    });
    (addr, stop, sessions, handle)
}

fn stop_and_join_responder(
    addr: SocketAddr,
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: thread::JoinHandle<()>,
) {
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut last_err = None;
    while !handle.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "responder did not stop within the 2s teardown deadline; last unblock connect error: \
             {last_err:?}"
        );
        match std::net::TcpStream::connect(addr) {
            Ok(sock) => {
                sock.shutdown(std::net::Shutdown::Both).ok();
                break;
            }
            Err(err) => {
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
    handle.join().expect("join responder thread");
}

fn idle_refresh_body() {
    let (responder_addr, stop, queries, responder) = spawn_supervised_positive_with_count();
    let mut owner = preallocated_owner();
    let outcome = serving_outcome(&mut owner, responder_addr);
    assert_eq!(
        outcome.decision(),
        StartupDecision::Serve(ServingMode::Full),
        "the startup window must resolve the allowlist name"
    );
    let mut runtime = attach_serving(owner, outcome);

    let queries_at_attach = queries.load(std::sync::atomic::Ordering::SeqCst);
    let secs = runtime.serving().storage().dns().now_u64();
    set_due(&mut runtime, Family::A, secs);
    assert!(
        !runtime.serving().storage().dns().has_active_exchange(),
        "the retained transport must be idle before the due probe"
    );

    let probe_start = Instant::now();
    let started = turn_until(&mut runtime, None, 200, |runtime| {
        runtime.serving().storage().dns().has_active_exchange()
    });
    assert!(
        probe_start.elapsed() < Duration::from_secs(10),
        "the indefinite production poll must wake on its own fold to start a due refresh"
    );
    assert!(
        started,
        "an idle serving owner must auto-start a due refresh under the production \
         indefinite poll, woken by its own poll fold rather than a test-supplied timeout"
    );

    let pre_refresh_due = due_time_of(&runtime, Family::A);
    let renewed = turn_until(&mut runtime, None, 200, |runtime| {
        !runtime.serving().storage().dns().has_active_exchange()
            && matches!(
                runtime.serving().storage().schedules().due_time(0, Family::A),
                Ok(Some(due)) if due > pre_refresh_due
            )
    });
    let queries_after = queries.load(std::sync::atomic::Ordering::SeqCst);
    stop_and_join_responder(responder_addr, &stop, responder);
    assert!(
        renewed,
        "the auto-initiated refresh must publish a positive and reschedule the family \
         ahead of its pre-refresh due"
    );
    assert!(
        queries_after > queries_at_attach,
        "the auto-initiated refresh must issue a real query on the live responder"
    );
    assert!(
        name_published(&runtime, 0, Family::A),
        "a published renewal leaves the family usable"
    );
}

fn multicycle_body() {
    let (responder_addr, stop, queries, responder) = spawn_supervised_positive_with_count();
    let mut owner = preallocated_owner();
    let outcome = serving_outcome(&mut owner, responder_addr);
    assert_eq!(
        outcome.decision(),
        StartupDecision::Serve(ServingMode::Full),
        "startup must resolve the allowlist name"
    );
    let mut runtime = attach_serving(owner, outcome);

    let mut completed_cycles = 0usize;
    for _ in 0..2 {
        let queries_before = queries.load(std::sync::atomic::Ordering::SeqCst);
        let secs = runtime.serving().storage().dns().now_u64();
        set_due(&mut runtime, Family::A, secs);
        loop {
            runtime
                .turn(None)
                .expect("owner turn on the production indefinite poll");
            if !runtime.serving().storage().dns().has_active_exchange()
                && due_time_of(&runtime, Family::A) > secs
            {
                break;
            }
            assert!(
                queries.load(std::sync::atomic::Ordering::SeqCst) < queries_before + 64,
                "refresh cycle must not stall on the resolver"
            );
        }
        let queries_after = queries.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            queries_after > queries_before,
            "each refresh cycle must issue a real query on the live responder \
             (cycle {})",
            completed_cycles + 1
        );
        assert!(
            name_published(&runtime, 0, Family::A),
            "the family must stay usable across refresh cycles"
        );
        completed_cycles += 1;
    }
    stop_and_join_responder(responder_addr, &stop, responder);
    assert_eq!(
        completed_cycles, 2,
        "the production indefinite poll must drive two complete real-query refresh cycles"
    );
}

fn attach_serving(
    owner: Preallocated,
    outcome: crate::runtime::storage::StartupOutcome,
) -> Runtime {
    owner
        .attach(outcome.into_listener().expect("serving listener"))
        .expect("attach")
}

fn due_time_of(runtime: &Runtime, family: Family) -> u64 {
    runtime
        .serving()
        .storage()
        .schedules()
        .due_time(0, family)
        .expect("due-time query")
        .expect("family scheduled")
}

fn fresh_session_opened(sessions: &std::sync::atomic::AtomicUsize) -> bool {
    for _ in 0..200 {
        if sessions.load(std::sync::atomic::Ordering::SeqCst) >= 2 {
            return true;
        }
        thread::sleep(Duration::from_millis(1));
    }
    false
}

fn preallocated_owner() -> Preallocated {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    Preallocated::preallocate(storage, traffic).expect("preallocate")
}

fn serving_outcome(
    owner: &mut Preallocated,
    responder: SocketAddr,
) -> crate::runtime::storage::StartupOutcome {
    owner
        .run_startup_within(responder, 1000, Duration::from_secs(3))
        .expect("startup window")
}

fn set_due(runtime: &mut Runtime, family: Family, secs: u64) {
    runtime
        .serving
        .storage_mut()
        .schedules_mut()
        .overwrite_due_at(0, family, secs)
        .expect("due the family now");
}

fn turn_until(
    runtime: &mut Runtime,
    poll: Option<Duration>,
    attempts: usize,
    mut done: impl FnMut(&Runtime) -> bool,
) -> bool {
    for _ in 0..attempts {
        runtime.turn(poll).expect("owner turn");
        if done(runtime) {
            return true;
        }
    }
    false
}

fn start_serving_exchange(runtime: &mut Runtime, peer: SocketAddr, family: Family, due: Instant) {
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(peer);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(0, family, due, ExchangeClass::Serving)
        .expect("start serving exchange");
}

fn boot_peer_runtime(
    port: u16,
    config: &crate::config::Config,
) -> (Runtime, thread::JoinHandle<()>) {
    let storage = ServeStorage::boot(config).expect("boot storage");
    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
    let (responder_addr, responder) = spawn_stall_responder();
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(responder_addr);
    (runtime, responder)
}

fn boot_stalled_runtime(
    port: u16,
    config: &crate::config::Config,
    deadline: Duration,
) -> (Runtime, thread::JoinHandle<()>) {
    let (mut runtime, responder) = boot_peer_runtime(port, config);
    runtime
        .serving
        .storage_mut()
        .start_dns_exchange(
            0,
            Family::A,
            Instant::now() + deadline,
            ExchangeClass::Serving,
        )
        .expect("start exchange");
    (runtime, responder)
}

fn spin_until_dns_readable(serving: &ServingLoop, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while !serving.test_dns_fd_readable() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}

fn spin_until(deadline: Instant) {
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn exchange_deadline(serving: &ServingLoop) -> Instant {
    serving
        .storage()
        .dns()
        .exchange_deadline()
        .expect("the final exchange must still be active with a deadline")
}

fn refresh_retry_body() {
    let (responder_addr, stop, sessions, responder) =
        spawn_supervised_first_session_positive_then_silent_with_count();
    let mut owner = preallocated_owner();
    let outcome = serving_outcome(&mut owner, responder_addr);
    assert_eq!(
        outcome.decision(),
        StartupDecision::Serve(ServingMode::Full),
        "the first responder session must resolve the allowlist name"
    );
    let mut runtime = attach_serving(owner, outcome);

    let secs = runtime.serving().storage().dns().now_u64();
    set_due(&mut runtime, Family::A, secs);
    set_due(&mut runtime, Family::Aaaa, secs);

    let inflight = turn_until(&mut runtime, None, 200, |runtime| {
        runtime.serving().storage().dns().has_active_exchange()
    });
    assert!(
        inflight,
        "the owner must auto-start the first due refresh under the production indefinite poll"
    );

    let receiving = turn_until(&mut runtime, None, 200, |runtime| {
        matches!(
            runtime.serving().storage().dns().exchange_step(),
            Some(crate::dns::transport::ExchangeStep::Receiving)
        )
    });
    assert!(
        receiving,
        "the first refresh must reach the silent session and wait on the response"
    );
    assert!(
        !fresh_session_opened(&sessions),
        "the first refresh must reuse the retained session-1 transport (F1 retention), \
         not open a fresh session"
    );

    let probe_start = Instant::now();
    runtime.turn(None).expect("emission-free in-flight turn");
    let probe_elapsed = probe_start.elapsed();
    assert!(
        probe_elapsed >= Duration::from_secs(1),
        "the owner must wait out the real exchange deadline while an exchange is in flight \
         with a selectable-now sibling (no zero-wait busy-spin): {probe_elapsed:?}"
    );

    let retried_after_failure = turn_until(&mut runtime, None, 60, |_| {
        sessions.load(std::sync::atomic::Ordering::SeqCst) >= 3
    });
    stop_and_join_responder(responder_addr, &stop, responder);
    assert!(
        retried_after_failure,
        "after a silent refresh session fails, the owner must wake on the due/backoff and \
         re-initiate on its own (session count never reached 3)"
    );
    assert!(
        !runtime.serving().is_shutdown(),
        "the refresh owner stays serving while background retries continue"
    );
}

fn sigterm_suppression_body() {
    let (responder_addr, stop, _queries, responder) = spawn_supervised_positive_with_count();
    let mut owner = preallocated_owner();
    let outcome = serving_outcome(&mut owner, responder_addr);
    assert_eq!(
        outcome.decision(),
        StartupDecision::Serve(ServingMode::Full),
        "the startup window must resolve the allowlist name"
    );
    let mut runtime = attach_serving(owner, outcome);

    let secs = runtime.serving().storage().dns().now_u64();
    set_due(&mut runtime, Family::A, secs);

    let started = turn_until(&mut runtime, None, 200, |runtime| {
        runtime.serving().storage().dns().has_active_exchange()
    });
    assert!(
        started,
        "a due refresh must start before the signal so the suppression probe is meaningful"
    );
    assert!(
        !runtime.serving().is_shutdown(),
        "the owner is still serving before the signal byte lands"
    );

    runtime
        .serving
        .signal_wake_mut()
        .expect("self-pipe test write end")
        .write_all(&[1])
        .expect("queue a SIGTERM byte through the real self-pipe");
    let secs = runtime.serving().storage().dns().now_u64();
    set_due(&mut runtime, Family::A, secs);
    set_due(&mut runtime, Family::Aaaa, secs);
    for _ in 0..20 {
        runtime
            .turn(Some(Duration::from_millis(5)))
            .expect("owner turn during shutdown");
        assert!(
            runtime.serving().is_shutdown(),
            "the first observed SIGTERM enters the draining phase"
        );
        assert!(
            !runtime.serving().storage().dns().has_active_exchange(),
            "no new DNS initiation may occur after the first SIGTERM even with due refresh work"
        );
    }
    stop_and_join_responder(responder_addr, &stop, responder);
}

#[cfg(feature = "alloc-witness")]
fn refresh_alloc_witness_body() {
    let (responder_addr, stop, _queries, responder) = spawn_supervised_positive_with_count();
    let mut owner = preallocated_owner();
    let outcome = serving_outcome(&mut owner, responder_addr);
    assert_eq!(
        outcome.decision(),
        StartupDecision::Serve(ServingMode::Full),
        "startup resolves before the witness"
    );
    let mut runtime = attach_serving(owner, outcome);
    let secs = runtime.serving().storage().dns().now_u64();
    set_due(&mut runtime, Family::A, secs);

    let runtime = {
        let (runtime, counts) =
            crate::alloc::run_phase(crate::alloc::Phase::BackgroundRefresh, || {
                let mut runtime = runtime;
                let pre_due = due_time_of(&runtime, Family::A);
                let mut published = false;
                for _ in 0..200 {
                    runtime
                        .turn(Some(Duration::from_millis(5)))
                        .expect("witness owner turn");
                    if !runtime.serving().storage().dns().has_active_exchange()
                        && let Ok(Some(due)) = runtime
                            .serving()
                            .storage()
                            .schedules()
                            .due_time(0, Family::A)
                        && due > pre_due
                    {
                        published = true;
                        break;
                    }
                }
                assert!(
                    published,
                    "the due-initiated refresh must publish a positive renewal in the witness"
                );
                runtime
            });
        assert!(
            counts.all_zero(),
            "the actual refresh owner path must allocate/deallocate nothing: {counts:?}"
        );
        runtime
    };

    stop_and_join_responder(responder_addr, &stop, responder);
    std::mem::forget(runtime);
}

fn shutdown_finishing_body() {
    let port = ephemeral_port();
    let mut storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut file = test_sink_file();
    *storage.logs_mut() = crate::log::LogStore::with_fd(&file).expect("file sink store");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("preallocate serving");

    let mut previous_len = 0usize;

    owner.emit_shutdown_and_drain();
    let pre_attach = drain_sink_text(&mut file);
    verify_shutdown_drain(&pre_attach, previous_len, "drained");
    previous_len = pre_attach.len();

    let listener =
        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind the listener");
    let mut runtime = owner.attach(listener).expect("attach the listener");
    runtime.emit_shutdown_record_and_drain(crate::runtime::reactor::ShutdownExit::Forced);
    let forced = drain_sink_text(&mut file);
    verify_shutdown_drain(&forced, previous_len, "forced");
    previous_len = forced.len();
    runtime.emit_shutdown_record_and_drain(crate::runtime::reactor::ShutdownExit::Drained);
    let drained = drain_sink_text(&mut file);
    verify_shutdown_drain(&drained, previous_len, "drained");
}

fn secs_of_line(line: &str) -> &str {
    line.split_once("secs=")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or("")
}

fn verify_shutdown_drain(text: &str, previous_len: usize, status: &str) {
    let frame = &text[previous_len..];
    assert_eq!(
        frame.matches("kind=shutdown_final ").count(),
        1,
        "each emit must append exactly one shutdown_final record: {frame}"
    );
    assert_eq!(
        frame.matches("kind=monitor ").count(),
        1,
        "each emit must append exactly one monitor summary: {frame}"
    );
    let final_ix = frame
        .find("kind=shutdown_final ")
        .expect("a shutdown_final record within the read frame");
    let monitor_ix = frame
        .find("kind=monitor ")
        .expect("a monitor summary within the read frame");
    assert!(
        final_ix < monitor_ix,
        "shutdown_final must precede the forced monitor summary in the same emit: {frame}"
    );
    let final_line = frame[final_ix..].lines().next().unwrap_or("");
    let monitor_line = frame[monitor_ix..].lines().next().unwrap_or("");
    assert!(
        final_line.contains(&format!("status=\"{status}\"")) && final_line.contains("dropped=0"),
        "the shutdown record must carry the caller {status} verdict and the raw dropped tally: {final_line}"
    );
    assert!(
        final_line.contains("secs=") && monitor_line.contains("secs="),
        "both the shutdown and monitor records must carry the sampled clock field: {frame}"
    );
    assert_eq!(
        secs_of_line(final_line),
        secs_of_line(monitor_line),
        "one emit samples one clock: shutdown_final and the forced monitor summary must share secs: {frame}"
    );
}

mod cooperative_dns {
    use super::*;

    #[test]
    fn single_poll_wait_advances_stalled_dns_and_accepts_traffic_together() {
        let t = thread::Builder::new()
            .name("runtime-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(falsifier_body)
            .expect("spawn falsifier thread");
        t.join().expect("falsifier thread");
    }
    #[test]
    fn sendable_exchange_advances_without_a_peer_event() {
        let t = thread::Builder::new()
            .name("runtime-sendable-quiet".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(sendable_quiet_body)
            .expect("spawn sendable-quiet thread");
        t.join().expect("sendable-quiet thread");
    }
    #[test]
    fn serving_loop_exchange_failure_emits_exchange_failed_record() {
        let t = thread::Builder::new()
            .name("runtime-exchange-failed".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(exchange_failed_body)
            .expect("spawn exchange-failed thread");
        t.join().expect("exchange-failed thread");
    }
    #[test]
    #[cfg(all(test, feature = "alloc-witness"))]
    fn hot_relay_turns_compose_with_bounded_stalled_dns() {
        let t = std::thread::Builder::new()
            .name("runtime-hot-dns-many-slots".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(hot_relay_many_slots_body)
            .expect("spawn falsifier thread");
        t.join().expect("falsifier thread");
    }
}

mod probe_sweep {
    use super::*;

    #[test]
    fn natural_probe_sweep_completion_releases_due_refresh() {
        thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(natural_probe_sweep_completion_body)
            .expect("spawn sweep witness")
            .join()
            .expect("sweep witness");
    }

    fn natural_probe_sweep_completion_body() {
        use crate::dns::transport::tests::{Step, spawn_bounded_responder};

        let probe = spawn_bounded_responder(vec![vec![Step::PositiveA {
            ttl: 120,
            octets: [8, 8, 8, 8],
        }]]);
        let refresh = spawn_bounded_responder(vec![vec![Step::PositiveAaaa {
            ttl: 120,
            octets: [0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        }]]);
        let peers =
            [refresh.port(), probe.port()].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        let (mut runtime, mut sink) = sink_runtime(0);
        begin_two_resolver_window(&mut runtime, peers[0]);
        let storage = runtime.serving.storage_mut();
        storage.dns_mut().map_resolver_loopback_for_test(peers);
        storage
            .schedules_mut()
            .overwrite_due_at(0, Family::Aaaa, 0)
            .expect("due refresh");
        let before = *storage.schedules();

        runtime.turn(Some(Duration::ZERO)).expect("start sweep");
        assert!(
            runtime.serving.storage().dns().sweep_active(),
            "sweep must own the first turn"
        );
        let after_sweep_start = *runtime.serving.storage().schedules();
        let before_guard = before.start_guard_for_test(0, Family::A);
        assert!(
            after_sweep_start.start_guard_for_test(0, Family::A) > before_guard,
            "the sweep start claims the shared (0,A) whole-second start guard"
        );
        let mut normalized_after = after_sweep_start;
        normalized_after.restore_start_guard_for_test(0, Family::A, before_guard);
        assert_eq!(
            normalized_after, before,
            "sweep leaves due refresh, pending, backoff, rotation, incidents, next_due, and unrelated entries untouched apart from the expected (0,A) start-guard claim"
        );
        assert!(
            turn_until(&mut runtime, Some(Duration::from_millis(5)), 200, |r| {
                name_published(r, 0, Family::Aaaa)
            }),
            "the due refresh must publish after natural sweep completion"
        );
        let dns = runtime.serving.storage().dns();
        assert!(
            !dns.sweep_active() && !dns.has_active_exchange(),
            "no sweep or exchange remains"
        );
        assert!(
            !name_published(&runtime, 0, Family::A),
            "probe answer must not publish"
        );
        let logs = drain_sink_text(&mut sink);
        let mut verdicts = logs
            .lines()
            .filter(|line| line.contains("kind=resolver_probe "));
        let verdict = verdicts.next().expect("natural sweep emits its verdict");
        assert!(
            verdict.contains("verdict0=not_probed") && verdict.contains("verdict1=ok"),
            "unexpected sweep verdict: {verdict}"
        );
        assert!(
            verdicts.next().is_none(),
            "emit only one sweep verdict record"
        );
        probe.finish().expect("join probe responder");
        refresh.finish().expect("join refresh responder");
    }

    #[test]
    fn due_refresh_is_deferred_while_probe_sweep_owns_the_transport() {
        let t = std::thread::Builder::new()
            .name("runtime-sweep-deferral".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(due_refresh_is_deferred_while_probe_sweep_owns_the_transport_body)
            .expect("spawn sweep-deferral thread");
        t.join().expect("sweep-deferral thread");
    }
}

mod publishing {
    use super::*;

    #[test]
    fn idle_after_published_does_not_spin() {
        let t = thread::Builder::new()
            .name("runtime-idle-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(idle_falsifier_body)
            .expect("spawn idle falsifier thread");
        t.join().expect("idle falsifier thread");
    }
    #[test]
    fn peer_close_after_answer_then_reconnect_publishes() {
        let t = thread::Builder::new()
            .name("runtime-reconnect-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(reconnect_falsifier_body)
            .expect("spawn reconnect falsifier thread");
        t.join().expect("reconnect falsifier thread");
    }
}

mod main_wiring {
    use super::*;

    #[test]
    fn preallocate_then_startup_then_attach_accepts_in_main_order() {
        let t = thread::Builder::new()
            .name("runtime-main-wiring".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(main_wiring_body)
            .expect("spawn main-wiring falsifier");
        t.join().expect("main-wiring falsifier thread");
    }
}

mod startup_warning {
    use super::*;

    #[cfg(feature = "alloc-witness")]
    #[test]
    fn consuming_serve_fault_return_preserves_boot_owned_allocations() {
        thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                use crate::runtime::storage::AssuranceObservation;
                use std::os::unix::net::UnixStream;

                let config = config(1).with_kernel_assigned_test_listener();
                let mut storage = ServeStorage::boot(&config).unwrap();
                storage.publish_test_a(0);
                let (_reader, writer) = UnixStream::pair().unwrap();
                writer.set_nonblocking(true).unwrap();
                *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).unwrap();
                let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
                let mut owner = Preallocated::preallocate(storage, traffic).unwrap();
                let outcome = owner
                    .run_startup_within(SocketAddr::from(([127, 0, 0, 1], 9)), 1000, Duration::ZERO)
                    .unwrap();
                assert_eq!(
                    outcome.decision(),
                    StartupDecision::Serve(ServingMode::Full)
                );
                let mut runtime = owner.attach(outcome.into_listener().unwrap()).unwrap();
                let future =
                    runtime.serving.storage().dns().window_start() + Duration::from_secs(5);
                assert_eq!(
                    runtime.serving.storage_mut().emit_assurance(0, future),
                    Ok(AssuranceObservation::Unchanged)
                );
                let actual = Instant::now();
                assert!(future.saturating_duration_since(actual) >= Duration::from_secs(2));
                assert!(runtime.serving.storage().assurance_wake(actual).is_err());
                let (result, counts) =
                    crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
                        let result = runtime.serve();
                        assert!(
                            result.is_err(),
                            "the actual serving path must return the selected fault"
                        );
                        assert!(runtime.serving.test_slot_closed(0));
                        assert!(
                            runtime
                                .serving
                                .test_slot_closed(crate::inventory::TUNNEL_SLOTS - 1)
                        );
                        assert!(runtime.serving.storage().cache().name_index(0).is_some());
                        result
                    });
                assert!(
                    result.is_err(),
                    "the actual consuming serve path must return the selected fault"
                );
                println!("consuming_serve_fault_counts={counts:?}");
                assert!(
                    counts.all_zero(),
                    "consuming serve error must not deallocate boot-owned state: {counts:?}"
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn actual_serving_publication_emits_assurance_change_for_seeded_entry() {
        thread::Builder::new().stack_size(8 * 1024 * 1024).spawn(|| {
            use std::os::unix::net::UnixStream;
            let doc = concat!("listen = \"127.0.0.1:9\"\nstartup_unresolved_allowance = 1\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = { action = \"notify\", scope = \"connection\" }\nhost_not_allowlisted = { action = \"block\", scope = \"all\" }\ntls_profile = { action = \"block\", scope = \"all\" }\nech = { action = \"block\", scope = \"connection\" }\n[allowed_fqdn.\"sub.example.org:443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"resolver_trusted\"\n", "[allowed_fqdn.\"alpha.example.org:443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"resolver_trusted\"\n");
            let config = crate::config::parse_config_document(doc).unwrap().with_kernel_assigned_test_listener();
            let mut storage = ServeStorage::boot(&config).unwrap();
            storage.publish_test_a(0);
            let (mut reader, writer) = UnixStream::pair().unwrap();
            reader.set_nonblocking(true).unwrap();
            writer.set_nonblocking(true).unwrap();
            *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).unwrap();
            let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
            let mut owner = Preallocated::preallocate(storage, traffic).unwrap();
            let startup = owner.run_startup_within(SocketAddr::from(([127, 0, 0, 1], 9)), 1000, Duration::ZERO).unwrap();
            assert_eq!(startup.decision(), StartupDecision::Serve(ServingMode::Degraded));
            let mut buf = [0u8; 16384];
            let n = reader.read(&mut buf).unwrap();
            let boot = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(boot.contains("kind=dns_assurance") && boot.contains("phase=boot"), "{boot}");
            assert!(!boot.contains("phase=change"), "no intermediate boot events: {boot}");
            let listener = startup.into_listener().unwrap();
            let mut runtime = owner.attach(listener).unwrap();
            let (peer, _responder) = spawn_responder_keep_alive();
            runtime.serving.storage_mut().dns_mut().set_peer_for_test(peer);
            runtime.serving.storage_mut().start_dns_exchange(1, Family::A,
                Instant::now() + Duration::from_secs(5), ExchangeClass::Serving).unwrap();
            let mut published = false;
            for _ in 0..200 {
                runtime.turn(Some(Duration::from_millis(5))).unwrap();
                if !runtime.serving.storage().dns().has_active_exchange() && name_published(&runtime, 1, Family::A) {
                    published = true;
                    break;
                }
            }
            assert!(published, "the real serving reply must publish");
            let n = match reader.read(&mut buf) {
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => 0,
                Err(err) => panic!("read log sink: {err}"),
            };
            let text = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(text.lines().any(|line| line.contains("kind=dns_assurance") && line.contains("seq=1 phase=change")), "real parsed serving publication must emit its change: {text}");
        }).unwrap().join().unwrap();
    }

    #[cfg(feature = "alloc-witness")]
    fn boot_status_document(mode: ServingMode) -> String {
        let allowance = u8::from(mode == ServingMode::Degraded);
        format!(
            "listen = \"127.0.0.1:9\"\nstartup_unresolved_allowance = {allowance}\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[allowed_fqdn.\"alpha.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n[allowed_fqdn.\"beta.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
        )
    }

    #[cfg(feature = "alloc-witness")]
    fn actual_boot_status(cooperative: bool, mode: ServingMode) {
        use crate::dns::cache::{Generation, StagedPositive};
        use crate::eligibility::NumericAddr;

        let config = crate::config::parse_config_document(&boot_status_document(mode))
            .expect("boot-status config parses")
            .with_kernel_assigned_test_listener();
        let mut storage = ServeStorage::boot(&config).expect("boot storage");
        let count = 1 + usize::from(mode == ServingMode::Full);
        for ordinal in 0..count {
            let name = storage.cache().name_index(ordinal).expect("ordinal");
            let staged = StagedPositive::stage(
                name,
                Family::A,
                Generation::INITIAL,
                &[NumericAddr::V4([8, 8, 8, 8].into())],
                1000,
                60,
            )
            .expect("staged positive");
            let cache = storage.cache_mut();
            cache.publish_positive(&staged).expect("published");
        }
        let (mut reader, writer) = std::os::unix::net::UnixStream::pair().expect("log socket pair");
        reader.set_nonblocking(true).expect("nonblocking reader");
        writer.set_nonblocking(true).expect("nonblocking writer");
        *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).expect("log sink");
        let addr = SocketAddr::from(([127, 0, 0, 1], 9));
        let outcome = run_startup_observing_assurance(cooperative, storage, addr);
        assert_eq!(outcome.decision(), StartupDecision::Serve(mode));
        assert_boot_status_frames(&mut reader, mode);
    }

    /// Runs the startup decision over `storage` — through the preallocated owner
    /// on the cooperative path — and confirms every configured assurance slot
    /// observes the decision as unchanged.
    #[cfg(feature = "alloc-witness")]
    fn run_startup_observing_assurance(
        cooperative: bool,
        mut storage: ServeStorage,
        addr: SocketAddr,
    ) -> StartupOutcome {
        if cooperative {
            let traffic = crate::inventory::TrafficStorage::allocate().expect("traffic");
            let mut owner = Preallocated::preallocate(storage, traffic).expect("owner");
            let outcome = owner
                .run_startup_within(addr, 1000, Duration::ZERO)
                .expect("startup decision");
            let observed = Instant::now();
            for ordinal in 0..2 {
                assert_eq!(
                    owner
                        .serving
                        .storage_mut()
                        .emit_assurance(ordinal, observed),
                    Ok(crate::runtime::storage::AssuranceObservation::Unchanged)
                );
            }
            outcome
        } else {
            let outcome = storage
                .run_startup_within(addr, 1000, Duration::ZERO)
                .expect("startup decision");
            let observed = Instant::now();
            for ordinal in 0..2 {
                assert_eq!(
                    storage.emit_assurance(ordinal, observed),
                    Ok(crate::runtime::storage::AssuranceObservation::Unchanged)
                );
            }
            outcome
        }
    }

    #[cfg(feature = "alloc-witness")]
    fn assert_boot_status_frames(reader: &mut std::os::unix::net::UnixStream, mode: ServingMode) {
        let mut bytes = [0u8; 16384];
        let n = reader.read(&mut bytes).expect("boot-status records");
        let text = std::str::from_utf8(&bytes[..n]).expect("log text");
        let frames: Vec<_> = text
            .lines()
            .filter(|line| line.contains("kind=dns_assurance"))
            .collect();
        assert_eq!(frames.len(), 2, "{text}");
        let status = if mode == ServingMode::Full {
            "full"
        } else {
            "degraded"
        };
        assert!(
            frames
                .iter()
                .all(|frame| frame.contains(&format!("boot_status=\"{status}\""))),
            "{text}"
        );
        assert!(
            frames
                .iter()
                .any(|frame| frame.contains("a_outcome=\"positive\"")),
            "{text}"
        );
        assert!(
            frames
                .iter()
                .all(|frame| frame.contains("a_attempted=0 a_last=\"none\"")
                    && frame.contains("aaaa_attempted=0 aaaa_last=\"none\"")),
            "{text}"
        );
        if mode == ServingMode::Degraded {
            assert!(
                frames
                    .iter()
                    .any(|frame| frame.contains("a_outcome=\"unknown\"")),
                "{text}"
            );
        }
    }

    #[cfg(feature = "alloc-witness")]
    #[test]
    fn both_real_owners_report_full_and_degraded_boot() {
        thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                for cooperative in [false, true] {
                    for mode in [ServingMode::Full, ServingMode::Degraded] {
                        actual_boot_status(cooperative, mode);
                    }
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn actual_failure_boot(cooperative: bool) {
        use std::os::unix::net::UnixStream;
        let config = config_two_names(ephemeral_port());
        let mut storage = ServeStorage::boot(&config).expect("boot storage");
        let (mut reader, writer) = UnixStream::pair().expect("log socket pair");
        reader.set_nonblocking(true).expect("nonblocking reader");
        writer.set_nonblocking(true).expect("nonblocking writer");
        *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).expect("log sink");
        let addr = SocketAddr::from(([127, 0, 0, 1], ephemeral_port()));
        let outcome = if cooperative {
            let traffic = crate::inventory::TrafficStorage::allocate().expect("traffic");
            let mut owner = Preallocated::preallocate(storage, traffic).expect("owner");
            owner.run_startup_within(addr, 1000, Duration::from_millis(300))
        } else {
            storage.run_startup_within(addr, 1000, Duration::from_millis(300))
        }
        .expect("startup decision");
        assert!(matches!(
            outcome.decision(),
            StartupDecision::Exit75 { unresolved: 2 }
        ));
        assert!(outcome.report.failed > 0);
        let mut bytes = [0u8; 16384];
        let n = reader.read(&mut bytes).expect("failure boot records");
        let text = std::str::from_utf8(&bytes[..n]).expect("log text");
        let frames: Vec<_> = text
            .lines()
            .filter(|line| line.contains("kind=dns_assurance"))
            .collect();
        assert_eq!(frames.len(), 2, "{text}");
        for (ordinal, name) in config.allowlist().iter().enumerate() {
            let frame = frames
                .iter()
                .find(|frame| frame.contains(name.as_str()))
                .expect("frame per allowlisted name");
            assert!(frame.contains("boot_status=\"failure\""));
            for (index, family) in ["a", "aaaa"].iter().enumerate() {
                assert!(
                    frame.contains(&format!(
                        "{family}_attempted={}",
                        u8::from(outcome.report.attempted[ordinal][index])
                    )),
                    "{frame}"
                );
                if let Some(Err(reason)) = outcome.report.family_results[ordinal][index] {
                    assert!(
                        frame.contains(&format!(
                            "{family}_last=\"failed\" {family}_reason=\"{}\"",
                            reason.as_str()
                        )),
                        "{frame}"
                    );
                }
            }
        }
    }

    #[test]
    fn both_real_owners_report_concluded_failure() {
        thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                actual_failure_boot(false);
                actual_failure_boot(true);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn assert_initial_assurance_frames(reader: &mut std::os::unix::net::UnixStream) {
        let mut buf = [0u8; 16384];
        let len = reader.read(&mut buf).expect("startup records");
        let text = std::str::from_utf8(&buf[..len]).expect("log text");
        let frames: Vec<_> = text
            .lines()
            .filter(|line| line.contains("kind=dns_assurance"))
            .collect();
        assert_eq!(frames.len(), 2, "one boot frame per entry: {text}");
        for name in ["sub.example.org", "other.example.org"] {
            assert!(
                frames.iter().any(|frame| frame.contains(name)),
                "missing {name}: {text}"
            );
        }
        for frame in frames {
            assert!(
                frame.contains("secs=1000 seq=0 phase=boot"),
                "decision clock: {frame}"
            );
            assert!(
                frame.contains("boot_status=\"failure\""),
                "startup decision: {frame}"
            );
            assert!(
                frame.contains("a_attempted=0 a_last=\"none\""),
                "A unattempted: {frame}"
            );
            assert!(
                frame.contains("aaaa_attempted=0 aaaa_last=\"none\""),
                "AAAA unattempted: {frame}"
            );
            assert!(
                frame.contains("a_outcome=\"unknown\"")
                    && frame.contains("aaaa_outcome=\"unknown\""),
                "unresolved cache: {frame}"
            );
        }
    }

    fn initial_assurance_from_real_owner(cooperative: bool) {
        use crate::runtime::storage::AssuranceObservation;
        use std::os::unix::net::UnixStream;

        let config = config_two_names(ephemeral_port());
        let mut storage = ServeStorage::boot(&config).expect("boot storage");
        let (mut reader, writer) = UnixStream::pair().expect("log socket pair");
        reader.set_nonblocking(true).expect("nonblocking reader");
        *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).expect("log sink");
        let dead_addr = SocketAddr::from(([127, 0, 0, 1], ephemeral_port()));
        let outcome = if cooperative {
            let traffic = crate::inventory::TrafficStorage::allocate().expect("traffic");
            let mut owner = Preallocated::preallocate(storage, traffic).expect("owner");
            let outcome = owner
                .run_startup_within(dead_addr, 1000, Duration::ZERO)
                .expect("startup decision");
            let observed = Instant::now();
            for ordinal in 0..2 {
                assert_eq!(
                    owner
                        .serving
                        .storage_mut()
                        .emit_assurance(ordinal, observed),
                    Ok(AssuranceObservation::Unchanged)
                );
            }
            outcome
        } else {
            let outcome = storage
                .run_startup_within(dead_addr, 1000, Duration::ZERO)
                .expect("startup decision");
            let observed = Instant::now();
            for ordinal in 0..2 {
                assert_eq!(
                    storage.emit_assurance(ordinal, observed),
                    Ok(AssuranceObservation::Unchanged)
                );
            }
            outcome
        };
        assert!(matches!(
            outcome.decision(),
            StartupDecision::Exit75 { unresolved: 2 }
        ));
        assert_initial_assurance_frames(&mut reader);
    }

    #[test]
    fn blocking_owner_emits_initial_assurance_for_every_entry() {
        thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| initial_assurance_from_real_owner(false))
            .expect("spawn")
            .join()
            .expect("blocking owner");
    }

    #[test]
    fn cooperative_owner_emits_initial_assurance_for_every_entry() {
        thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| initial_assurance_from_real_owner(true))
            .expect("spawn")
            .join()
            .expect("cooperative owner");
    }

    #[test]
    fn startup_queued_warning_still_observes_sigterm_and_never_binds() {
        let t = thread::Builder::new()
            .name("startup-starvation-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(startup_starvation_falsifier_body)
            .expect("spawn startup-starvation falsifier thread");
        t.join().expect("startup-starvation falsifier thread");
    }
    #[test]
    fn startup_warning_private_owner_reasons_observed_first_failure() {
        let t = thread::Builder::new()
            .name("startup-warning-private-owner".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(startup_warning_private_owner_body)
            .expect("spawn private-owner warning falsifier");
        t.join().expect("private-owner warning falsifier thread");
    }
    #[test]
    fn startup_warning_cooperative_owner_reasons_observed_first_failure() {
        let t = thread::Builder::new()
            .name("startup-warning-cooperative-owner".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(startup_warning_cooperative_owner_body)
            .expect("spawn cooperative-owner warning falsifier");
        t.join()
            .expect("cooperative-owner warning falsifier thread");
    }
}

mod startup_window {
    use super::*;

    #[test]
    fn startup_window_reuses_one_connection_across_names() {
        let t = thread::Builder::new()
            .name("reuse-window-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(startup_reuse_window_body)
            .expect("spawn reuse-window falsifier thread");
        t.join().expect("reuse-window falsifier thread");
    }
    #[test]
    fn startup_window_zeroes_wait_for_deferred_handshake_and_resolves_promptly() {
        let t = thread::Builder::new()
            .name("startup-zero-wait-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(startup_zero_wait_body)
            .expect("spawn startup zero-wait falsifier thread");
        t.join().expect("startup zero-wait falsifier thread");
    }
}

mod sigterm_shutdown {
    use super::*;

    #[test]
    fn runtime_skips_cooperative_dns_and_stays_draining_after_sigterm() {
        let t = thread::Builder::new()
            .name("runtime-shutdown-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(shutdown_falsifier_body)
            .expect("spawn shutdown falsifier thread");
        t.join().expect("shutdown falsifier thread");
    }
    #[test]
    fn runtime_self_pipe_sigterm_cancels_active_receiving() {
        let t = thread::Builder::new()
            .name("selfpipe-receiving-cancellation-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(selfpipe_receiving_cancellation_body)
            .expect("spawn self-pipe receiving-cancellation witness thread");
        t.join()
            .expect("self-pipe receiving-cancellation witness thread");
    }
    #[test]
    fn run_startup_post_all_resolved_sigterm_settles_terminated() {
        let t = thread::Builder::new()
            .name("post-settlement-sigterm-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(post_all_resolved_settlement_body)
            .expect("spawn post-all-resolved settlement witness thread");
        t.join()
            .expect("post-all-resolved settlement witness thread");
    }
    #[test]
    fn run_startup_both_ready_sigterm_and_final_answer_settles_terminated() {
        let t = thread::Builder::new()
            .name("both-ready-same-batch-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(both_ready_settlement_body)
            .expect("spawn both-ready settlement witness thread");
        t.join().expect("both-ready settlement witness thread");
    }
    #[test]
    fn shutdown_finishing_records_raw_statuses_shared_clock_and_monitor() {
        let t = thread::Builder::new()
            .name("shutdown-finishing-characterize".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(shutdown_finishing_body)
            .expect("spawn shutdown-finishing characterize thread");
        t.join().expect("shutdown-finishing characterize thread");
    }
}

mod startup_exchange {
    use super::*;

    #[test]
    fn serving_refresh_survives_next_turn() {
        let t = thread::Builder::new()
            .name("serving-refresh-survives-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(serving_refresh_survives_next_turn_body)
            .expect("spawn serving-refresh-survives witness thread");
        t.join().expect("serving-refresh-survives witness thread");
    }
    #[test]
    fn startup_expiry_gates_already_readable_response() {
        let t = thread::Builder::new()
            .name("startup-expiry-readable-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(startup_expiry_gates_already_readable_response_body)
            .expect("spawn startup-expiry readable witness thread");
        t.join().expect("startup-expiry readable witness thread");
    }
    #[test]
    fn startup_expiry_gates_response_completing_during_final_turn() {
        let t = thread::Builder::new()
            .name("startup-expiry-final-turn-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(startup_expiry_gates_response_completing_during_final_turn_body)
            .expect("spawn startup-expiry final-turn witness thread");
        t.join().expect("startup-expiry final-turn witness thread");
    }
    #[test]
    fn retained_startup_exchange_cannot_advance() {
        let t = thread::Builder::new()
            .name("retained-startup-exchange-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(retained_startup_exchange_cannot_advance_body)
            .expect("spawn retained-startup-exchange witness thread");
        t.join().expect("retained-startup-exchange witness thread");
    }

    #[cfg(feature = "alloc-witness")]
    fn pump_drain(sink: &mut TcpStream, out: &mut Vec<u8>) {
        let mut tmp = [0u8; 256];
        loop {
            match sink.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&tmp[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    #[cfg(feature = "alloc-witness")]
    fn pump_until_relayed(
        runtime: &mut Runtime,
        sink: &mut TcpStream,
        expected: &[u8],
        attempts: usize,
    ) -> bool {
        let mut got = Vec::new();
        for _ in 0..attempts {
            runtime
                .turn(Some(Duration::from_millis(2)))
                .expect("owner turn pumping the relay");
            pump_drain(sink, &mut got);
            if got.windows(expected.len()).any(|window| window == expected) {
                return true;
            }
        }
        false
    }

    #[cfg(feature = "alloc-witness")]
    fn obsolete_negative_through_established_relay_survives_owner_turn_body() {
        const RELAY_SLOT: usize = 30;
        let port = ephemeral_port();
        let storage = ServeStorage::boot(&config_two_names(port)).expect("boot storage");
        let listener =
            TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind listener");
        let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
        let mut runtime = Runtime::new(storage, listener, traffic).expect("runtime");
        let responder = crate::dns::transport::tests::spawn_responder(vec![vec![
            crate::dns::transport::tests::Step::NxdomainWithSoa { ttl: 300, min: 60 },
        ]]);
        let responder_addr = SocketAddr::from(([127, 0, 0, 1], responder.port()));
        let (mut sink_stream, mut peer_stream) = install_relay(&mut runtime, RELAY_SLOT);

        let probe: &[u8] = b"pre-dns-established-peer";
        peer_stream.write_all(probe).expect("write client probe");
        assert!(
            pump_until_relayed(&mut runtime, &mut sink_stream, probe, 400),
            "established peers already relay before DNS starts"
        );

        runtime
            .serving
            .storage_mut()
            .dns_mut()
            .set_peer_for_test(responder_addr);
        runtime
            .serving
            .storage_mut()
            .start_dns_exchange(
                0,
                Family::A,
                Instant::now() + Duration::from_secs(10),
                ExchangeClass::Serving,
            )
            .expect("start serving exchange");
        let name_index = runtime
            .serving
            .storage()
            .cache()
            .name_index(0)
            .expect("ordinal zero name index");
        runtime
            .serving
            .storage_mut()
            .cache_mut()
            .evict_nodata(name_index, Family::Aaaa)
            .expect("advance only the other family after start");
        drive_until_exchange_settles(&mut runtime, 400, Duration::from_millis(2));
        assert!(
            !runtime.serving().storage().dns().has_active_exchange(),
            "the obsolete negative concludes through owner turns"
        );

        let after: &[u8] = b"post-completion-fresh-bytes";
        peer_stream
            .write_all(after)
            .expect("write fresh client bytes");
        assert!(
            pump_until_relayed(&mut runtime, &mut sink_stream, after, 200),
            "occupied tunnel relays fresh bytes on the same established peers"
        );
        drop(responder);
    }

    #[cfg(feature = "alloc-witness")]
    #[test]
    fn obsolete_negative_through_established_relay_survives_owner_turn() {
        let t = thread::Builder::new()
            .name("obsolete-negative-established-relay-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(obsolete_negative_through_established_relay_survives_owner_turn_body)
            .expect("spawn obsolete-negative established-relay witness");
        t.join()
            .expect("obsolete-negative established-relay witness thread");
    }
}

#[cfg(feature = "alloc-witness")]
fn populate_corroboration_incident(
    report: &mut crate::dns::incident_report::IncidentReport,
    secs: u64,
) {
    use crate::dns::transport::FailureReason;
    report.note_incident_open(
        0,
        secs,
        [Some((secs, FailureReason::Timeout.as_str(), None)), None],
    );
    report.note_exchange_attempt(0, Family::A, secs);
    report.note_exchange_attempt(0, Family::Aaaa, secs);
    report.note_exchange_failure(0, Family::A, secs, FailureReason::Timeout.as_str(), None);
    report.note_positive(0, Family::A, secs);
    report.note_positive(0, Family::Aaaa, secs);
    report.note_tunnel_bytes(0, 0, 7, 42, secs);
    report.note_stale_admission(0, secs);
}

#[cfg(feature = "alloc-witness")]
fn assert_corroboration_incident(
    runtime: &mut Runtime,
    mirror: &mut crate::dns::incident_report::IncidentReport,
    close: u64,
) {
    let expected = mirror
        .close_window(0, close)
        .expect("mirror incident window closes");
    assert_eq!(expected.per_type[0].attempts.value, 1);
    assert_eq!(expected.per_type[1].attempts.value, 1);
    assert_eq!(expected.per_type[0].failures.value, 1);
    assert_eq!(expected.activity.tunnels.value, 1);
    assert_eq!(expected.activity.bytes.value, 42);
    assert_eq!(expected.activity.stale.value, 1);
    assert_eq!(
        runtime
            .serving
            .storage_mut()
            .incident_report_mut()
            .close_window(0, close),
        Some(expected)
    );
}

#[cfg(feature = "alloc-witness")]
fn seed_populated_families(storage: &mut ServeStorage) -> crate::dns::cache::NameIndex {
    use crate::dns::cache::evidence::{Evidence, ResolverSource};

    let name = storage
        .cache()
        .name_index(0)
        .expect("ordinal-zero name index");
    let proof = Evidence::new(
        false,
        false,
        false,
        ResolverSource::index(0).expect("resolver zero"),
        Some(600),
        1000,
    )
    .expect("consistent evidence");
    storage
        .cache()
        .check_publication_requirement(name, Some(proof), 1000)
        .expect("publication requirement");
    let seed = crate::runtime::storage::tests::ExpirySeed {
        name,
        proof,
        ttl: 600,
    };
    for (family, address) in crate::runtime::storage::tests::expiry_family_matrix() {
        let staged = crate::runtime::storage::tests::stage_expiry_family(&seed, family, address)
            .expect("stage admissible positive");
        storage
            .cache_mut()
            .publish_positive(&staged)
            .expect("publish admissible positive");
        assert!(
            storage
                .cache()
                .is_peer_admissible(name, family, address, 1000)
                .unwrap()
        );
        assert!(
            storage
                .cache()
                .family_retained(name, family, 1000)
                .unwrap()
                .unwrap()
                .time_valid()
        );
    }
    name
}

#[cfg(feature = "alloc-witness")]
fn assert_single_boot_frame(boot: &str) {
    assert_eq!(
        boot.lines()
            .filter(|line| line.contains("kind=dns_assurance ") && line.contains("seq=0 phase=boot"))
            .count(),
        1,
        "{boot}"
    );
    assert!(
        !boot.contains("phase=change") && !boot.contains("kind=dns_assurance_fault"),
        "{boot}"
    );
}

#[cfg(feature = "alloc-witness")]
fn seed_open_incident(
    runtime: &mut Runtime,
    secs: u64,
    observed: Instant,
) -> crate::dns::incident_report::IncidentReport {
    use crate::dns::incident_report::IncidentReport;
    use crate::dns::transport::FailureReason;

    assert!(secs < 1600);
    runtime
        .serving
        .storage_mut()
        .schedules_mut()
        .note_exchange_failure(0, Family::A, secs, FailureReason::Timeout)
        .expect("note exchange failure");
    runtime
        .serving
        .storage_mut()
        .schedules_mut()
        .overwrite_due_at(0, Family::A, secs + 300)
        .expect("due after the failed exchange");
    runtime
        .serving
        .storage_mut()
        .report_incident_if_due(observed);
    populate_corroboration_incident(runtime.serving.storage_mut().incident_report_mut(), secs);
    let mut mirror = IncidentReport::new();
    populate_corroboration_incident(&mut mirror, secs);
    assert!(matches!(
        runtime.serving.storage().schedules().incident(0, Family::A),
        Some(crate::dns::schedule::TypeIncident::Open { .. })
    ));
    mirror
}

#[cfg(feature = "alloc-witness")]
fn seed_and_settle_corroboration_probe(
    runtime: &mut Runtime,
    peer: SocketAddr,
    fqdn: &crate::config::Fqdn,
) -> bool {
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .set_peer_for_test(peer);
    runtime
        .serving
        .storage_mut()
        .dns_mut()
        .seed_corroboration_for_test(fqdn)
        .expect("seed corroboration");
    assert!(runtime.serving.storage().dns().has_active_exchange());
    assert!(!runtime.serving.storage().dns().active_is_serving());
    let (done, counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
        for _ in 0..200 {
            runtime
                .turn(Some(Duration::from_millis(5)))
                .expect("probe owner turn");
            if !runtime.serving.storage().dns().has_active_exchange() {
                return true;
            }
        }
        false
    });
    assert!(counts.all_zero(), "owner probe turns allocated: {counts:?}");
    done
}

#[cfg(feature = "alloc-witness")]
fn boot_logged_runtime(
    storage: ServeStorage,
) -> (Runtime, std::os::unix::net::UnixStream, [u8; 16384]) {
    use std::os::unix::net::UnixStream;

    let (mut reader, writer) = UnixStream::pair().expect("log socket pair");
    reader.set_nonblocking(true).expect("nonblocking reader");
    writer.set_nonblocking(true).expect("nonblocking writer");
    let mut storage = storage;
    *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).expect("log sink");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("traffic");
    let mut owner = Preallocated::preallocate(storage, traffic).expect("owner");
    let startup = owner
        .run_startup_within(SocketAddr::from(([127, 0, 0, 1], 9)), 1000, Duration::ZERO)
        .expect("startup decision");
    assert_eq!(
        startup.decision(),
        StartupDecision::Serve(ServingMode::Full)
    );
    let mut buf = [0u8; 16384];
    let n = reader.read(&mut buf).expect("startup records");
    assert_single_boot_frame(std::str::from_utf8(&buf[..n]).expect("log text"));
    let runtime = owner
        .attach(startup.into_listener().expect("serving listener"))
        .expect("attach");
    (runtime, reader, buf)
}

#[cfg(feature = "alloc-witness")]
fn assert_probe_state_frozen(
    runtime: &Runtime,
    cache: crate::dns::cache::Cache,
    schedules: crate::dns::schedule::Schedules,
    dropped: u64,
) {
    assert_eq!(*runtime.serving.storage().cache(), cache);
    assert_eq!(*runtime.serving.storage().schedules(), schedules);
    assert_eq!(runtime.serving.storage().log_dropped(), dropped);
    assert_eq!(
        runtime.serving.storage().dns().current_resolver_index(),
        Some(0)
    );
    assert_eq!(
        runtime
            .serving
            .storage()
            .enforcement()
            .monitor()
            .facts_dns_anomaly(crate::enforcement::monitor::DnsAnomalyKind::CorroborationConflict),
        0
    );
}

#[cfg(feature = "alloc-witness")]
fn assert_families_retained(runtime: &Runtime, name: crate::dns::cache::NameIndex, secs: u64) {
    for family in Family::ALL {
        assert!(
            runtime
                .serving
                .storage()
                .cache()
                .family_retained(name, family, secs)
                .expect("retained lookup")
                .expect("retained family")
                .time_valid()
        );
    }
}

#[cfg(feature = "alloc-witness")]
#[test]
fn populated_seeded_owner_corroboration_probe_preserves_authorization_and_reporting() {
    use crate::dns::transport::tests::{Step, spawn_bounded_responder};
    use crate::runtime::storage::AssuranceObservation;

    let responder =
        spawn_bounded_responder(vec![vec![Step::NxdomainWithSoa { ttl: 300, min: 60 }]]);
    let config = config(1).with_kernel_assigned_test_listener();
    let fqdn = config.allowlist().get(0).unwrap().clone();
    let mut storage = ServeStorage::boot(&config).unwrap();
    let name = seed_populated_families(&mut storage);
    let (mut runtime, mut reader, mut buf) = boot_logged_runtime(storage);

    let observed = Instant::now();
    let secs = runtime.serving.storage().cache_secs(observed);
    let mut mirror = seed_open_incident(&mut runtime, secs, observed);
    let cache_before = *runtime.serving.storage().cache();
    let schedules_before = *runtime.serving.storage().schedules();
    let dropped_before = runtime.serving.storage().log_dropped();
    assert_eq!(dropped_before, 0);

    let peer = SocketAddr::from(([127, 0, 0, 1], responder.port()));
    assert!(
        seed_and_settle_corroboration_probe(&mut runtime, peer, &fqdn),
        "the seeded corroboration probe must conclude through real owner turns"
    );
    assert_probe_state_frozen(&runtime, cache_before, schedules_before, dropped_before);
    let close = runtime.serving.storage().cache_secs(Instant::now());
    assert_corroboration_incident(&mut runtime, &mut mirror, close);

    let now = Instant::now();
    assert_eq!(
        runtime.serving.storage_mut().emit_assurance(0, now),
        Ok(AssuranceObservation::Unchanged)
    );
    assert_families_retained(&runtime, name, runtime.serving.storage().cache_secs(now));
    let mut captured = Vec::new();
    for _ in 0..16 {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => captured.extend_from_slice(&buf[..n]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("log read: {error}"),
        }
    }
    assert!(
        matches!(reader.read(&mut buf), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "all probe log bytes must be inspected"
    );
    let logs = std::str::from_utf8(&captured).unwrap();
    assert!(
        !logs.contains("kind=dns_assurance ") && !logs.contains("kind=dns_assurance_fault"),
        "{logs}"
    );
    assert!(
        !logs.contains("kind=exchange_failed"),
        "the corroboration probe must succeed: {logs}"
    );
    responder.finish().unwrap();
}

mod probe_records {
    use super::*;

    #[test]
    fn corroboration_concludes_through_serving_turns() {
        let t = thread::Builder::new()
            .name("runtime-corroboration-concludes".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(corroboration_concludes_through_serving_turns_body)
            .expect("spawn corroboration-concludes thread");
        t.join().expect("corroboration-concludes thread");
    }
    #[test]
    fn probe_exchange_failed_reports_per_event_resolver() {
        let t = thread::Builder::new()
            .name("runtime-probe-exchange-failed-resolver".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(probe_exchange_failed_reports_per_event_resolver_body)
            .expect("spawn probe-exchange-failed-resolver thread");
        t.join().expect("probe-exchange-failed-resolver thread");
    }
    #[test]
    fn failover_and_recovery_emit_truthful_origin() {
        let t = thread::Builder::new()
            .name("runtime-failover-recovery-origin".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(failover_and_recovery_emit_truthful_origin_body)
            .expect("spawn failover-recovery-origin thread");
        t.join().expect("failover-recovery-origin thread");
    }
}

#[cfg(all(feature = "alloc-witness", any(target_os = "linux", debug_assertions)))]
#[test]
fn post_startup_listener_registration_failure_retains_boot_owner() {
    thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use std::os::unix::net::UnixStream;

            let config = config(1).with_kernel_assigned_test_listener();
            let mut storage = ServeStorage::boot(&config).unwrap();
            storage.publish_test_a(0);
            let (_reader, writer) = UnixStream::pair().unwrap();
            writer.set_nonblocking(true).unwrap();
            *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).unwrap();
            let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
            let mut owner = Preallocated::preallocate(storage, traffic).unwrap();
            let outcome = owner.run_startup_within(SocketAddr::from(([127, 0, 0, 1], 9)), 1000, Duration::ZERO).unwrap();
            assert_eq!(outcome.decision(), StartupDecision::Serve(ServingMode::Full));
            let mut listener = outcome.into_listener().unwrap();
            owner.serving().registry().register(&mut listener, mio::Token(9000), mio::Interest::READABLE).unwrap();
            let owner_pointer = std::ptr::from_ref(owner.serving());
            let (control, baseline) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
                owner.serving().registry().register(&mut listener, mio::Token(9000), mio::Interest::READABLE).map_err(ServeError::from)
            });
            assert!(format!("{:?}", control.unwrap_err()).contains("AlreadyExists"));
            let (result, counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || owner.attach(listener));
            let error = match result { Err(RuntimeBuildError::Attach(error)) => error, Err(error) => panic!("unexpected error: {error:?}"), Ok(_) => panic!("duplicate registration unexpectedly succeeded") };
            assert!(format!("{error:?}").contains("AlreadyExists"), "actual registration error: {error:?}");
            assert_eq!(std::ptr::from_ref(error.owner.serving()), owner_pointer);
            assert!(error.owner.serving.test_slot_closed(0));
            assert!(error.owner.serving.test_slot_closed(crate::inventory::TUNNEL_SLOTS - 1));
            assert!(error.owner.serving.storage().cache().name_index(0).is_some());
            println!("duplicate_registration_control={baseline:?} post_startup_attach_error_counts={counts:?}");
            assert_eq!(counts, baseline, "attachment error must add no first-party heap activity beyond the same actual Mio error path");
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn attachment_result_ownership_layout_is_measured() {
    use std::mem::{align_of, size_of};
    type Old = Result<Runtime, ServeError>;
    type New = Result<Runtime, RuntimeBuildError>;
    println!(
        "layout old_result={} old_align={} new_result={} new_align={} preallocated={} preallocated_align={} runtime={} runtime_align={} attach_failure={} attach_failure_align={} error={} error_align={} serving_payload={} serving_payload_align={} box_pointer={}",
        size_of::<Old>(),
        align_of::<Old>(),
        size_of::<New>(),
        align_of::<New>(),
        size_of::<Preallocated>(),
        align_of::<Preallocated>(),
        size_of::<Runtime>(),
        align_of::<Runtime>(),
        size_of::<AttachFailure>(),
        align_of::<AttachFailure>(),
        size_of::<RuntimeBuildError>(),
        align_of::<RuntimeBuildError>(),
        size_of::<ServingLoop>(),
        align_of::<ServingLoop>(),
        size_of::<Box<ServingLoop>>()
    );
    assert!(size_of::<Preallocated>() <= size_of::<(Box<ServingLoop>, mio::Token)>());
    assert!(size_of::<AttachFailure>() <= size_of::<(Box<ServingLoop>, mio::Token, ServeError)>());
}

#[test]
fn public_owner_accessors_remain_const_callable() {
    const fn preallocated(owner: &Preallocated) -> &ServingLoop {
        owner.serving()
    }
    const fn runtime(owner: &Runtime) -> &ServingLoop {
        owner.serving()
    }
    const fn shutdown(owner: &Runtime) -> Shutdown {
        owner.shutdown()
    }
    let _ = preallocated as fn(&Preallocated) -> &ServingLoop;
    let _ = runtime as fn(&Runtime) -> &ServingLoop;
    let _ = shutdown as fn(&Runtime) -> Shutdown;
}

#[cfg(feature = "alloc-witness")]
#[test]
fn post_startup_attachment_success_transfers_the_same_boot_owner() {
    thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use std::os::unix::net::UnixStream;

            let config = config(1).with_kernel_assigned_test_listener();
            let mut storage = ServeStorage::boot(&config).unwrap();
            storage.publish_test_a(0);
            let (_reader, writer) = UnixStream::pair().unwrap();
            writer.set_nonblocking(true).unwrap();
            *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).unwrap();
            let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
            let mut owner = Preallocated::preallocate(storage, traffic).unwrap();
            let outcome = owner
                .run_startup_within(SocketAddr::from(([127, 0, 0, 1], 9)), 1000, Duration::ZERO)
                .unwrap();
            assert_eq!(
                outcome.decision(),
                StartupDecision::Serve(ServingMode::Full)
            );
            let owner_pointer = std::ptr::from_ref(owner.serving());
            let (result, counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
                owner.attach(outcome.into_listener().unwrap())
            });
            let runtime = result.unwrap();
            assert_eq!(std::ptr::from_ref(runtime.serving()), owner_pointer);
            assert!(runtime.serving.test_slot_closed(0));
            assert!(
                runtime
                    .serving
                    .test_slot_closed(crate::inventory::TUNNEL_SLOTS - 1)
            );
            assert!(
                counts.all_zero(),
                "attachment success must move the same boot owner without heap activity: {counts:?}"
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

mod due_refresh {
    use super::*;

    #[test]
    fn idle_runtime_wakes_indefinite_poll_onto_due_refresh_and_renews() {
        let t = thread::Builder::new()
            .name("runtime-idle-refresh-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(idle_refresh_body)
            .expect("spawn idle-refresh falsifier thread");
        t.join().expect("idle-refresh falsifier thread");
    }
    #[test]
    fn due_refresh_renews_across_cycles_under_indefinite_poll() {
        let t = thread::Builder::new()
            .name("runtime-multicycle-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(multicycle_body)
            .expect("spawn multicycle falsifier thread");
        t.join().expect("multicycle falsifier thread");
    }
    #[test]
    fn idle_runtime_retries_failed_refresh_on_backoff() {
        let t = thread::Builder::new()
            .name("runtime-refresh-retry-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(refresh_retry_body)
            .expect("spawn refresh-retry falsifier thread");
        t.join().expect("refresh-retry falsifier thread");
    }
    #[test]
    fn sigterm_stops_due_refresh_flow() {
        let t = thread::Builder::new()
            .name("runtime-sigterm-suppression-falsifier".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(sigterm_suppression_body)
            .expect("spawn sigterm-suppression falsifier thread");
        t.join().expect("sigterm-suppression falsifier thread");
    }
    #[cfg(feature = "alloc-witness")]
    #[test]
    fn due_refresh_owner_path_spends_zero_allocations() {
        std::thread::Builder::new()
            .name("refresh-alloc-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(refresh_alloc_witness_body)
            .expect("spawn refresh alloc witness")
            .join()
            .expect("refresh alloc witness thread");
    }
}
