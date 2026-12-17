use super::*;
use std::net::{Ipv4Addr, TcpListener as StdListener, TcpStream};
use std::time::{Duration, Instant};

use crate::enforcement::policy::UnknownReason;
use crate::runtime::test_support::ephemeral_port;
use crate::runtime::tunnel::{MAX_PENDING_PER_PEER, MAX_PENDING_SETUPS, SETUP_DEADLINE_SECS};

const RETAINED_OFFSET: usize = 137;

fn config(port: u16) -> crate::config::Config {
    crate::config::parse_config_document(&config_document(port, "block"))
        .expect("valid test config")
}

fn config_document(port: u16, tls_action: &str) -> String {
    format!(
        "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"{tls_action}\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[bad_handshake]\nthreshold = 3\nwindow_secs = 60\n[illegal_fqdn]\nthreshold = 3\nwindow_secs = 60\n[ja4]\nthreshold = 3\nwindow_secs = 60\n[allowed_fqdn.\"sub.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
    )
}

fn with_serving_stack(port: u16, body: impl FnOnce(&mut ServingLoop) + Send + 'static) {
    with_serving_stack_within(port, SERVING_JOIN_DEADLINE, body);
}

fn with_serving_stack_within(
    port: u16,
    deadline: Duration,
    body: impl FnOnce(&mut ServingLoop) + Send + 'static,
) {
    run_serving_thread(deadline, move || serve_on(port), body);
}

/// Runs a serving body on its own thread and bounds the harness wait: a body
/// still running past `deadline` fails the test naming the thread and the
/// deadline instead of joining forever, while a body panic is re-raised
/// unchanged in the test thread. Both paths are planted by
/// `serving_body_past_the_join_deadline_fails_naming_the_thread` and
/// `serving_body_panic_still_reaches_the_test`.
fn run_serving_thread(
    deadline: Duration,
    build: impl FnOnce() -> ServingLoop + Send + 'static,
    body: impl FnOnce(&mut ServingLoop) + Send + 'static,
) {
    let (finished, done) = std::sync::mpsc::channel();
    let handle = std::thread::Builder::new()
        .name("serving-test".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut serving = build();
            body(&mut serving);
            let _ = finished.send(());
        })
        .expect("spawn serving thread");
    match done.recv_timeout(deadline) {
        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => match handle.join() {
            Ok(()) => {}
            Err(payload) => std::panic::resume_unwind(payload),
        },
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "serving-test thread still running after {deadline:?} (harness thread {}): a wedged serving body must fail the test by name instead of parking the suite",
            current_thread_name(),
        ),
    }
}

fn serve_on(port: u16) -> ServingLoop {
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4([127, 0, 0, 1].into()), port))
        .expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    ServingLoop::new(storage, listener, traffic).expect("serving")
}

fn transfer_body() {
    use crate::inventory::TrafficStorage;
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4([127, 0, 0, 1].into()), port))
        .expect("bind listener");
    let traffic = TrafficStorage::allocate().expect("boot traffic");
    let first_up = traffic.slots()[0].up.as_ptr();
    let last_down = traffic.slots()[MAX_TUNNELS - 1].down.as_ptr();
    let serving = ServingLoop::new(storage, listener, traffic).expect("serving");
    assert_eq!(
        serving.slots[0].buf.as_ptr(),
        first_up,
        "slot 0 hold buffer must transfer by value without a second allocation"
    );
    assert_eq!(
        serving.slots[MAX_TUNNELS - 1].down.as_ptr(),
        last_down,
        "slot 511 down buffer must transfer by value without a second allocation"
    );
}

/// One pump tick's readiness slice: a ready loop leaves the poll at once, so
/// this is the idle cost of a tick and never a floor on a wait.
const PUMP_SLICE: Duration = Duration::from_millis(2);

/// The wall-clock bound on waiting for work to arrive. A loopback arrival lands
/// within a millisecond or two on an idle host; a loaded host running the whole
/// lib suite can take tens of milliseconds. The bound absorbs that with room to
/// spare, and a loop that is genuinely stuck fails here by name long before the
/// 60 s serving join deadline could hide it.
const ARRIVAL_DEADLINE: Duration = Duration::from_secs(5);

/// Ticks the loop `times` times at [`PUMP_SLICE`] per idle poll: the fixed
/// budget for the sites whose claim is about elapsed loop time — a deadline
/// that must expire, or a window in which nothing may happen. A site whose
/// claim depends on work *arriving* ticks with [`pump_until`] instead, so a
/// loaded host waits out its own latency rather than a budget the call site
/// guessed on a quieter machine.
fn pump(serving: &mut ServingLoop, times: usize) {
    for _ in 0..times {
        serving.run_once(Some(PUMP_SLICE)).expect("pump poll");
    }
}

/// Ticks the loop until `arrived` holds, failing by name once
/// [`ARRIVAL_DEADLINE`] has passed: the honest "wait until the work arrives"
/// form. The condition is checked after every tick, so at least one tick always
/// runs and the loop advances even when the condition is already true.
fn pump_until(
    serving: &mut ServingLoop,
    what: &str,
    mut arrived: impl FnMut(&ServingLoop) -> bool,
) {
    let start = Instant::now();
    loop {
        serving.run_once(Some(PUMP_SLICE)).expect("pump poll");
        if arrived(serving) {
            return;
        }
        assert!(
            start.elapsed() < ARRIVAL_DEADLINE,
            "pump on thread {} waited {ARRIVAL_DEADLINE:?} for {what} and the loop never got there",
            current_thread_name(),
        );
    }
}

/// Ticks the loop until exactly `seats` setup seats are occupied.
fn pump_until_seats(serving: &mut ServingLoop, seats: usize, what: &str) {
    pump_until(serving, what, |serving| {
        serving.storage().occupied() == seats
    });
}

/// Ticks the loop until the just-connected client is admitted into its one
/// setup seat: `connect` returns once the client handshake completes, which can
/// precede the server side reaching the accept queue.
fn pump_until_admitted(serving: &mut ServingLoop, what: &str) {
    pump_until_seats(serving, 1, what);
}

/// Ticks the loop until it has written to `client` (or closed it), leaving the
/// bytes queued for the caller's own read: `peek` is non-destructive, so the
/// wire-body assertions after this still see exactly what the loop wrote. The
/// probe flips the socket to non-blocking for its own peeks and back to the
/// blocking mode this module's `connect` leaves it in; every read helper here
/// re-arms its own timeout.
fn pump_until_client_ready(serving: &mut ServingLoop, client: &TcpStream, what: &str) {
    client
        .set_nonblocking(true)
        .expect("arm the readiness probe");
    let mut probe = [0u8; 1];
    pump_until(serving, what, |_| {
        !matches!(
            client.peek(&mut probe),
            Err(ref err) if err.kind() == io::ErrorKind::WouldBlock
        )
    });
    client
        .set_nonblocking(false)
        .expect("restore the client's blocking reads");
}

/// Waits until `arrived` holds for a socket the test owns, outside the serving
/// loop, failing by name once [`ARRIVAL_DEADLINE`] has passed: the arrival owes
/// nothing to the loop, so this yields the CPU instead of ticking it.
fn wait_until(what: &str, mut arrived: impl FnMut() -> bool) {
    let start = Instant::now();
    loop {
        if arrived() {
            return;
        }
        assert!(
            start.elapsed() < ARRIVAL_DEADLINE,
            "thread {} waited {ARRIVAL_DEADLINE:?} for {what}",
            current_thread_name(),
        );
        std::thread::sleep(MIN_READ_WAIT);
    }
}

#[expect(
    clippy::large_stack_arrays,
    reason = "test staging buffer, not runtime path"
)]
fn spawn_sink_collector(
    mut sink_stream: TcpStream,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    got: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut tmp = [0u8; 65536];
        loop {
            if stop.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            match sink_stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => got.lock().unwrap().extend_from_slice(&tmp[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    })
}

#[cfg(all(test, feature = "alloc-witness"))]
fn turn_pump(runtime: &mut crate::runtime::owner::Runtime, times: usize) {
    for _ in 0..times {
        runtime
            .turn(Some(Duration::from_millis(2)))
            .expect("an owner turn inside the witnessed shutdown may not error and stay silent");
    }
}

fn connect(port: u16) -> TcpStream {
    TcpStream::connect(SocketAddr::new(IpAddr::V4([127, 0, 0, 1].into()), port))
        .expect("client connect")
}

fn wait_upstream_connected(up: &mio::net::TcpStream) {
    wait_until("the nonblocking upstream connect to resolve", || {
        up.peer_addr().is_ok()
    });
}

/// A normal reactor test finishes far under a second, so 30 s is more than 100x
/// a normal test, and 60 s is ~10x below the 600 s gate budget measured against
/// the full lib suite's 22.67 s / 38.49 s green runs. The read deadline stays
/// below the join deadline so a silent listener fails inside `read_until`,
/// naming the marker and the bytes received, rather than being masked by the
/// outer serving-thread join.
const READ_DEADLINE: Duration = Duration::from_secs(30);
const SERVING_JOIN_DEADLINE: Duration = Duration::from_secs(60);
const QUIET_WINDOW: Duration = Duration::from_millis(50);
const MIN_READ_WAIT: Duration = Duration::from_millis(1);

/// Reads until `marker` arrives or the peer closes. Expiry is a failure, not an
/// answer: a silent listener panics naming the marker, the bytes received, the
/// deadline and the thread, so a wedged conversation cannot return empty and
/// park the suite. EOF and non-timeout I/O errors remain domain answers that
/// return the bytes read so far.
fn read_until(stream: &mut TcpStream, marker: &[u8]) -> Vec<u8> {
    read_until_within(stream, marker, READ_DEADLINE)
}

fn read_until_within(stream: &mut TcpStream, marker: &[u8], deadline: Duration) -> Vec<u8> {
    let start = Instant::now();
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    loop {
        let remaining = deadline.saturating_sub(start.elapsed());
        assert!(
            !remaining.is_zero(),
            "read_until on thread {} timed out after {:?} waiting for marker {:?}: received {} bytes {:?}",
            current_thread_name(),
            deadline,
            String::from_utf8_lossy(marker),
            out.len(),
            String::from_utf8_lossy(&out[out.len().saturating_sub(64)..]),
        );
        stream
            .set_read_timeout(Some(remaining.max(MIN_READ_WAIT)))
            .expect("arm read deadline");
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.windows(marker.len()).any(|w| w == marker) {
                    break;
                }
            }
            Err(ref err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }
    out
}

/// Reads for a fixed quiet window and returns whatever arrived: the explicit
/// form for negative assertions whose answer is "no bytes", where expiry is the
/// expected domain outcome rather than a failure.
fn read_quiet_window(stream: &mut TcpStream, window: Duration) -> Vec<u8> {
    stream
        .set_read_timeout(Some(window))
        .expect("arm quiet window");
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

/// Reads the last log record as the reject record for `reason`, asserting the
/// record kind and reason, and returns the record text so the caller can pin
/// the fields it owns (requested hostname, ordinals, and so on).
fn last_reject_record(serving: &ServingLoop, reason: &str) -> String {
    let record = serving
        .storage()
        .logs()
        .last_record_bytes()
        .expect("reject record");
    let text = String::from_utf8_lossy(record).into_owned();
    let needle = format!("reason=\"{reason}\"");
    assert!(
        text.contains("kind=reject") && text.contains(&needle),
        "the {reason} refusal must emit a reject record: {text}"
    );
    text
}

/// Connects one client and ticks until it holds exactly one admitted setup
/// seat; returns the client for the caller's exchange.
fn admitted_client(serving: &mut ServingLoop, port: u16) -> TcpStream {
    let client = connect(port);
    pump_until_admitted(serving, "the connecting client must be admitted");
    client
}

/// Feeds one complete CONNECT head into `slot`'s parser, asserting the head
/// parses to completion.
fn feed_connect_head(serving: &mut ServingLoop, slot: usize, head: &[u8]) {
    use crate::inspection::connect::ConnectParseStep;
    match serving.slots[slot].parser.feed(head).expect("head feed") {
        ConnectParseStep::Complete { .. } => {}
        ConnectParseStep::Incomplete => panic!("head should parse to completion"),
    }
}

/// Puts the slot into an open-gate relay with a typed head/hello boundary,
/// so focused relay tests can drive real sockets through the actual owner.
fn open_relay(serving: &mut ServingLoop, index: usize) {
    let ws = &mut serving.slots[index];
    ws.stage = SlotStage::Relay;
    ws.gate.on_connect_head(4);
    ws.gate.on_authorized();
    ws.gate.on_upstream_connected();
    ws.gate.on_response_ok();
    ws.gate.on_hello_validated(ValidatedHello::test_new(10));
    ws.gate.upstream_write(6);
}

fn hello_wire(sni: &[u8], ech_only: bool) -> Vec<u8> {
    hello_wire_ext(sni, ech_only, &[])
}

/// Builds a `ClientHello` wire frame with optional extra extensions appended
/// after the supported-versions/SNI pair, so fixtures can vary a fingerprint
/// input (e.g. an ALPN value) while keeping the rest of the hello identical.
fn hello_wire_ext(sni: &[u8], ech_only: bool, extra_ext: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x2a; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    let ext = hello_ext_block(sni, ech_only, extra_ext);
    body.extend_from_slice(
        &u16::try_from(ext.len())
            .expect("extensions length fits u16")
            .to_be_bytes(),
    );
    body.extend_from_slice(&ext);

    let mut hs = vec![0x01];
    hs.extend_from_slice(
        &u32::try_from(body.len())
            .expect("client hello body fits u32")
            .to_be_bytes()[1..],
    );
    hs.extend_from_slice(&body);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x03]);
    record.extend_from_slice(
        &u16::try_from(hs.len())
            .expect("handshake length fits u16")
            .to_be_bytes(),
    );
    record.extend_from_slice(&hs);
    record
}

fn hello_ext_block(sni: &[u8], ech_only: bool, extra_ext: &[(u16, &[u8])]) -> Vec<u8> {
    let mut ext = Vec::new();
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    if ech_only {
        ext.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x00]);
    } else {
        let list_len = 3 + sni.len();
        ext.extend_from_slice(&[0x00, 0x00]);
        let len = 2 + list_len;
        ext.extend_from_slice(
            &u16::try_from(len)
                .expect("server name extension length fits u16")
                .to_be_bytes(),
        );
        ext.extend_from_slice(
            &u16::try_from(list_len)
                .expect("server name list length fits u16")
                .to_be_bytes(),
        );
        ext.push(0x00);
        ext.extend_from_slice(
            &u16::try_from(sni.len())
                .expect("sni name length fits u16")
                .to_be_bytes(),
        );
        ext.extend_from_slice(sni);
    }
    for &(ext_type, data) in extra_ext {
        ext.extend_from_slice(&ext_type.to_be_bytes());
        ext.extend_from_slice(
            &u16::try_from(data.len())
                .expect("extra extension length fits u16")
                .to_be_bytes(),
        );
        ext.extend_from_slice(data);
    }
    ext
}

fn hello_wire_no_sni() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x2a; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    let ext = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
    body.extend_from_slice(
        &u16::try_from(ext.len())
            .expect("extensions length fits u16")
            .to_be_bytes(),
    );
    body.extend_from_slice(&ext);

    let mut hs = vec![0x01];
    hs.extend_from_slice(
        &u32::try_from(body.len())
            .expect("client hello body fits u32")
            .to_be_bytes()[1..],
    );
    hs.extend_from_slice(&body);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x03]);
    record.extend_from_slice(
        &u16::try_from(hs.len())
            .expect("handshake length fits u16")
            .to_be_bytes(),
    );
    record.extend_from_slice(&hs);
    record
}

fn drive_hello(serving: &mut ServingLoop, wire: &[u8], approved: &str) {
    let index = 0;
    let approved = ApprovedHostname::normalize(approved.as_bytes()).expect("approved hostname");
    {
        let ws = &mut serving.slots[index];
        ws.buf_base = 0;
        ws.buf_len = wire.len();
        ws.buf[..wire.len()].copy_from_slice(wire);
        ws.parse_rel = 0;
        ws.insp_rel = 0;
        ws.head_len = 0;
        ws.hello_consumed = 0;
        ws.fwd = 0;
        ws.approved = Some(approved);
        ws.stage = SlotStage::ValidatingHello;
        ws.gate.on_connect_head(0);
        ws.gate.on_authorized();
        ws.gate.on_upstream_connected();
        ws.gate.on_response_ok();
    }
    let committed = serving
        .storage()
        .ordinal_for_pair(&approved, serving.slots[index].approved_port)
        .map(crate::enforcement::action::DomainOrdinal::get);
    serving.slots[index].report_name = committed;
    serving.buffer_and_validate(index, &[]);
}

fn spawn_sink_reader(
    mut sink_stream: TcpStream,
    received: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut tmp = [0u8; 16384];
        loop {
            match sink_stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => received.lock().unwrap().extend_from_slice(&tmp[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    })
}

fn wait_for_queued_burst(serving: &ServingLoop, index: usize, peek_target: usize) {
    let mut peekbuf = vec![0u8; 32 * 1024];
    let avail_start = Instant::now();
    loop {
        let peeked = serving.slots[index]
            .client
            .as_ref()
            .expect("client present")
            .peek(&mut peekbuf);
        assert!(
            !matches!(
                peeked,
                Err(ref error) if error.kind() != io::ErrorKind::WouldBlock
            ),
            "client peek failed: {peeked:?}"
        );
        let queued = peeked.unwrap_or(0);
        if queued >= peek_target {
            break;
        }
        assert!(
            avail_start.elapsed() < Duration::from_secs(2),
            "the client burst never queued {peek_target} bytes before the visit (peek showed {queued})"
        );
        std::thread::yield_now();
    }
}

fn armed_budget_relay(
    serving: &mut ServingLoop,
    index: usize,
) -> (
    TcpStream,
    std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    std::thread::JoinHandle<()>,
) {
    let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
    let sink_addr = sink.local_addr().expect("sink addr");
    let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
    let sink_stream = sink.accept().expect("accept sink side").0;
    sink_stream.set_nonblocking(true).expect("sink nonblocking");

    let peer = StdListener::bind("127.0.0.1:0").expect("peer bind");
    let peer_addr = peer.local_addr().expect("peer addr");
    let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
    let peer_stream = peer.accept().expect("accept peer side").0;

    {
        let ws = &mut serving.slots[index];
        ws.upstream = Some(up);
        ws.client = Some(client);
        ws.stage = SlotStage::Relay;
        ws.head_len = 4;
        ws.buf_base = 0;
    }
    open_relay(serving, index);
    serving.register_upstream(index).expect("register up");
    serving.register_client(index).expect("register client");

    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink_reader = spawn_sink_reader(sink_stream, std::sync::Arc::clone(&received));
    (peer_stream, received, sink_reader)
}

fn drain_rescheduled_visit(
    serving: &mut ServingLoop,
    token: Token,
    received: &std::sync::Mutex<Vec<u8>>,
    payload_len: usize,
) {
    let start = Instant::now();
    while received.lock().unwrap().len() < payload_len {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the rescheduled client burst never fully relayed"
        );
        serving
            .dispatch_readiness(
                token,
                Readiness {
                    readable: true,
                    ..Readiness::none()
                },
            )
            .expect("resume client visit");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn run_budget_visit_fixture(
    port: u16,
    first_n: usize,
    peek_target: usize,
    assert_first_visit: impl FnOnce(&mut ServingLoop, usize) + Send + 'static,
) {
    with_serving_stack(port, move |serving| {
        let index = 0;
        let (mut peer_stream, received, sink_reader) = armed_budget_relay(serving, index);

        let payload = test_offset_pattern(96 * 1024, 10);
        let token = client_token(serving.slots[index].slot_gen, index);
        assert!(
            first_n <= payload.len(),
            "pre-visit slice must fit the payload"
        );
        peer_stream
            .write_all(&payload[..first_n])
            .expect("pre-visit burst");

        wait_for_queued_burst(serving, index, peek_target);

        let arms_before = serving.reschedule_client_arms;
        serving
            .dispatch_readiness(
                token,
                Readiness {
                    readable: true,
                    ..Readiness::none()
                },
            )
            .expect("one client-readable visit");
        let armed = serving.reschedule_client_arms.saturating_sub(arms_before);
        assert_first_visit(serving, index);

        peer_stream
            .write_all(&payload[first_n..])
            .expect("post-visit burst");

        drain_rescheduled_visit(serving, token, &received, payload.len());
        let got = received.lock().unwrap();
        assert_eq!(
            got.len(),
            payload.len(),
            "relayed length must match the payload"
        );
        assert_eq!(
            &got[..],
            &payload[..],
            "relayed bytes must match the offset pattern byte-for-byte"
        );
        assert!(
            armed > 0,
            "the first visit must have re-armed its owner for unfinished work"
        );

        drop(peer_stream);
        serving.close_slot(index);
        sink_reader.join().expect("sink reader");
    });
}

#[cfg(feature = "alloc-witness")]
#[expect(
    clippy::too_many_lines,
    reason = "long alloc-witness shutdown composition body"
)]
fn shutdown_alloc_witness_body() {
    let port = ephemeral_port();
    let storage = ServeStorage::boot(&config(port)).expect("boot storage");
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4([127, 0, 0, 1].into()), port))
        .expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    let mut runtime = crate::runtime::owner::Runtime::new(storage, listener, traffic)
        .expect("runtime owner (preallocate + attach)");

    let pending_client = connect(port);
    turn_pump(&mut runtime, 40);
    assert_eq!(
        runtime.serving().storage().occupied(),
        1,
        "the pending setup occupies the first storage slot before the signal"
    );

    let mut relay_client = connect(port);
    turn_pump(&mut runtime, 40);
    assert_eq!(
        runtime.serving().storage().occupied(),
        2,
        "two real admitted setups occupy storage before the signal: one pending, one promoted below"
    );

    let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
    let sink_addr = sink.local_addr().expect("sink addr");
    let upstream = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
    let _sink_stream = sink.accept().expect("accept sink side").0;
    wait_upstream_connected(&upstream);
    let index = 1;
    let wire = hello_wire(b"sub.example.org", false);
    relay_client
        .write_all(&wire)
        .expect("hello bytes available on the real admitted client socket");
    let drain_reader = {
        let mut drain = relay_client
            .try_clone()
            .expect("clone the relay client for the CONNECT-response drain reader");
        std::thread::Builder::new()
            .name("relay-client-drain".into())
            .spawn(move || {
                let mut buf = [0u8; 256];
                while matches!(drain.read(&mut buf), Ok(n) if n > 0) {}
            })
            .expect("spawn the CONNECT-response drain reader")
    };
    {
        let serving = runtime.serving_mut();
        let ws = &mut serving.slots[index];
        ws.approved = ApprovedHostname::normalize(b"sub.example.org");
        ws.gate.on_connect_head(0);
        ws.gate.on_authorized();
        ws.stage = SlotStage::Dialing;
        ws.upstream = Some(upstream);
        ws.head_len = 0;
        ws.buf_base = 0;
        ws.buf_len = 0;
        ws.fwd = 0;
        ws.insp_rel = 0;
        ws.hello_consumed = 0;
    }
    runtime
        .serving_mut()
        .register_upstream(index)
        .expect("register the real upstream socket");
    runtime
        .serving_mut()
        .upstream_writable(index)
        .expect("dial-connected promotion through the production owner path");
    turn_pump(&mut runtime, 40);
    assert!(
        runtime.serving().slots[index].tunnel.is_some(),
        "the promoted relay must graduate to a real storage tunnel handle"
    );
    assert!(
        matches!(runtime.serving().slots[index].stage, SlotStage::Relay),
        "an established relay holds the second slot before the signal"
    );
    assert!(
        runtime.serving().slots[index].client.is_some()
            && runtime.serving().slots[index].upstream.is_some(),
        "the relay owns live client and upstream sockets before the signal"
    );

    let ((), counts) = crate::alloc::run_phase(crate::alloc::Phase::Shutdown, || {
        runtime
            .serving_mut()
            .signal_wake_mut()
            .expect("the owner holds the self-pipe write end")
            .write_all(&[1])
            .expect("write the signal byte into the self-pipe");
        turn_pump(&mut runtime, 40);
        assert!(
            runtime.serving().is_shutdown(),
            "a real self-pipe signal must enter draining through Runtime::turn"
        );
        assert_eq!(
            runtime.serving().storage().occupied(),
            1,
            "the pending setup is closed at the first signal; the established relay keeps draining"
        );
        assert!(
            matches!(runtime.serving().slots[index].stage, SlotStage::Relay),
            "the established relay keeps draining past the first signal"
        );
        assert_eq!(
            runtime.serving_mut().shutdown_exit(),
            None,
            "while the relay still occupies a slot before the deadline, the drain does not settle"
        );
        runtime
            .serving_mut()
            .set_shutdown_deadline(Instant::now() - Duration::from_millis(1));
        turn_pump(&mut runtime, 40);
        let exit = runtime
            .serving_mut()
            .shutdown_exit()
            .expect("a drain past the fixed deadline must settle");
        assert_eq!(exit.code(), 70, "a forced closure exit is EX_SOFTWARE");
        assert!(
            runtime.serving().slots[index].client.is_none()
                && runtime.serving().slots[index].upstream.is_none(),
            "forced closure releases the relay sockets exactly once"
        );
        assert_eq!(
            runtime.serving().storage().occupied(),
            0,
            "forced closure releases the real storage tunnel through release_tunnel: occupied 2 -> 1 -> 0"
        );
        runtime.emit_shutdown_record_and_drain(exit);
        assert!(
            runtime.serving().is_shutdown(),
            "the typed shutdown record and final bounded drain keep the owner draining"
        );
    });
    assert!(
        counts.all_zero(),
        "the real-signal shutdown through Runtime::turn must allocate/deallocate nothing: {counts:?}"
    );
    drain_reader
        .join()
        .expect("the CONNECT-response drain reader exits after the forced close");
    drop(relay_client);
    drop(pending_client);
}

/// Compile-time pin of the fixed serving buffer profile: each
/// tunnel carries two reused 128 KiB buffers across the 512-slot budget, and
/// pending setups stay within the 128-slot cap. These are true compile-time
/// guards, not runtime assertions over a constant.
const _: () = assert!(
    HOLD_CAP == 128 * 1024,
    "client->upstream buffer must be 128 KiB"
);
const _: () = assert!(
    DOWN_CAP == 128 * 1024,
    "upstream->client buffer must be 128 KiB"
);
const _: () = assert!(MAX_TUNNELS == 512, "the fixed tunnel budget is 512 slots");
const _: () = assert!(MAX_PENDING_SETUPS <= 128, "at most 128 pending setups");
const _: () = assert!(
    (HOLD_CAP + DOWN_CAP) * MAX_TUNNELS == 128 * 1024 * 1024,
    "two 128 KiB buffers per tunnel across 512 slots is the 128 MiB traffic profile"
);

fn serve_on_cfg(port: u16, cfg: &crate::config::Config) -> ServingLoop {
    let storage = ServeStorage::boot(cfg).expect("boot storage");
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4([127, 0, 0, 1].into()), port))
        .expect("bind listener");
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic");
    ServingLoop::new(storage, listener, traffic).expect("serving")
}

fn cfg_doc1(port: u16, any_scope: &str, kind: &str, action_scope: &str) -> crate::config::Config {
    let doc = format!(
        "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"block\", scope = \"{any_scope}\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"{any_scope}\" }}\ntls_profile = {{ action = \"block\", scope = \"{any_scope}\" }}\nech = {{ action = \"block\", scope = \"{any_scope}\" }}\n[bad_handshake]\nthreshold = 3\nwindow_secs = 60\n[illegal_fqdn]\nthreshold = 3\nwindow_secs = 60\n[ja4]\nthreshold = 3\nwindow_secs = 60\n[allowed_fqdn.\"sub.example.org:443\"]\nearly_data = {{ action = \"{kind}\", scope = \"{action_scope}\" }}\nja4 = {{ action = \"{kind}\", scope = \"{action_scope}\" }}\ndns_assurance = \"resolver_trusted\"\n"
    );
    crate::config::parse_config_document(&doc).expect("valid enforcement test config")
}

/// Two allowlist entries for the same hostname on different ports, each with
/// its own per-entry action: the pair-aware enforcement-attribution fixture.
fn cfg_two_ports(port: u16, kind: &str, action_scope: &str) -> crate::config::Config {
    let doc = format!(
        "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"block\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[allowed_fqdn.\"a.example:443\"]\nearly_data = {{ action = \"{kind}\", scope = \"{action_scope}\" }}\nja4 = {{ action = \"{kind}\", scope = \"{action_scope}\" }}\ndns_assurance = \"resolver_trusted\"\n[allowed_fqdn.\"a.example:8443\"]\nearly_data = {{ action = \"{kind}\", scope = \"{action_scope}\" }}\nja4 = {{ action = \"{kind}\", scope = \"{action_scope}\" }}\ndns_assurance = \"resolver_trusted\"\n"
    );
    crate::config::parse_config_document(&doc).expect("valid two-port enforcement test config")
}

fn with_serving_stack_cfg(
    port: u16,
    cfg: crate::config::Config,
    body: impl FnOnce(&mut ServingLoop) + Send + 'static,
) {
    with_serving_stack_cfg_within(port, cfg, SERVING_JOIN_DEADLINE, body);
}

fn with_serving_stack_cfg_within(
    port: u16,
    cfg: crate::config::Config,
    deadline: Duration,
    body: impl FnOnce(&mut ServingLoop) + Send + 'static,
) {
    run_serving_thread(deadline, move || serve_on_cfg(port, &cfg), body);
}

fn fabric_validated_early_data(serving: &mut ServingLoop, test_data: Option<usize>) {
    fabric_validated_early_data_at(serving, 0, test_data);
}

fn fabric_validated_early_data_at(
    serving: &mut ServingLoop,
    index: usize,
    test_data: Option<usize>,
) {
    let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin addr");
    let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
    let _origin_stream = origin.accept().expect("accept origin side").0;
    {
        let ws = &mut serving.slots[index];
        ws.approved = ApprovedHostname::normalize(b"sub.example.org");
        let head_len = b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n".len();
        ws.head_len = head_len;
        ws.gate.on_connect_head(head_len);
        ws.gate.on_authorized();
        ws.gate.on_upstream_connected();
        ws.stage = SlotStage::Dialing;
        ws.upstream = Some(up);
    }
    let committed = serving
        .storage()
        .ordinal_for_pair(
            &ApprovedHostname::normalize(b"sub.example.org").expect("approved hostname"),
            serving.slots[index].approved_port,
        )
        .map(crate::enforcement::action::DomainOrdinal::get);
    serving.slots[index].report_name = committed;
    serving.register_upstream(index).expect("register upstream");
    if let Some(n) = test_data {
        serving.slots[index].test_reads = Vec::new();
        serving.slots[index].test_reads = vec![Ok(n)];
    }
}

fn fabric_relay_slot(
    serving: &mut ServingLoop,
    index: usize,
    approved: &[u8],
    pending_down: &[u8],
) {
    let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
    let sink_addr = sink.local_addr().expect("sink addr");
    let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
    let _sink_stream = sink.accept().expect("accept sink side").0;
    {
        let ws = &mut serving.slots[index];
        ws.approved = ApprovedHostname::normalize(approved);
        ws.upstream = Some(up);
        ws.head_len = 4;
        ws.buf_base = 0;
        ws.buf_len = 0;
        ws.down_off = 0;
        ws.down[..pending_down.len()].copy_from_slice(pending_down);
        ws.down_len = pending_down.len();
        ws.stage = SlotStage::Relay;
        ws.gate.on_connect_head(4);
        ws.gate.on_authorized();
        ws.gate.on_upstream_connected();
        ws.gate.on_response_ok();
        ws.gate.on_hello_validated(ValidatedHello::test_new(10));
    }
    serving.register_upstream(index).expect("register upstream");
}

/// `fabric_validated_early_data_at` plus an explicit `approved_port`: the
/// pair-aware attribution fixture.
fn fabric_validated_early_data_pair(
    serving: &mut ServingLoop,
    index: usize,
    host: &[u8],
    port: u16,
    test_data: Option<usize>,
) {
    let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin addr");
    let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
    let _origin_stream = origin.accept().expect("accept origin side").0;
    {
        let ws = &mut serving.slots[index];
        ws.approved = ApprovedHostname::normalize(host);
        ws.approved_port = port;
        let head_len = format!(
            "CONNECT {}:{} HTTP/1.1\r\n\r\n",
            core::str::from_utf8(host).expect("ascii host"),
            port
        )
        .len();
        ws.head_len = head_len;
        ws.gate.on_connect_head(head_len);
        ws.gate.on_authorized();
        ws.gate.on_upstream_connected();
        ws.stage = SlotStage::Dialing;
        ws.upstream = Some(up);
    }
    serving.register_upstream(index).expect("register upstream");
    if let Some(n) = test_data {
        serving.slots[index].test_reads = Vec::new();
        serving.slots[index].test_reads = vec![Ok(n)];
    }
}

/// A fresh loopback socket pair; returns the server-accepted side.
fn fresh_client_source() -> mio::net::TcpStream {
    let listener = StdListener::bind("127.0.0.1:0").expect("client-source bind");
    let peer_addr = listener.local_addr().expect("client-source addr");
    let _client = mio::net::TcpStream::connect(peer_addr).expect("client-source connect");
    mio::net::TcpStream::from_std(listener.accept().expect("client-source accept").0)
}

/// Fire one validated-early-data event on the given slot.
fn fire_early_data(serving: &mut ServingLoop, index: usize, test_data: Option<usize>) {
    serving.slots[index].client = Some(fresh_client_source());
    fabric_validated_early_data_at(serving, index, test_data);
    {
        let ws = &mut serving.slots[index];
        ws.gate.on_response_ok();
        ws.gate.on_hello_validated(ValidatedHello::test_new(10));
    }
    let token = upstream_token(serving.slots[index].slot_gen, index);
    serving
        .dispatch_readiness(
            token,
            Readiness {
                readable: true,
                writable: false,
                ..Readiness::none()
            },
        )
        .expect("early origin data");
}

#[cfg(feature = "alloc-witness")]
fn enforcement_witness_thread(body: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name("enforcement-alloc-witness".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(body)
        .expect("spawn enforcement alloc witness")
        .join()
        .expect("enforcement alloc witness thread");
}

fn read_all(stream: &mut TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("read timeout");
    let mut out = Vec::new();
    let mut buf = [0u8; 128];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

fn drain_prefix(stream: &mut TcpStream, want: usize) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("read timeout");
    let mut got = Vec::new();
    let mut buf = [0u8; 512];
    while got.len() < want {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    got
}

/// Blocks until `stream` (a proxy-side socket) has at least one byte buffered,
/// so a synthetic readiness dispatch never races loopback delivery.
fn wait_readable(stream: &mio::net::TcpStream, label: &str) {
    let mut probe = [0u8; 1];
    wait_until(label, || matches!(stream.peek(&mut probe), Ok(n) if n > 0));
}

fn stage_relay_slot(
    serving: &mut ServingLoop,
    up: mio::net::TcpStream,
    client: mio::net::TcpStream,
) {
    {
        let ws = &mut serving.slots[0];
        ws.upstream = Some(up);
        ws.client = Some(client);
        ws.stage = SlotStage::Relay;
        ws.head_len = 4;
        ws.buf_base = 0;
    }
    open_relay(serving, 0);
    serving.register_upstream(0).expect("register up");
    serving.register_client(0).expect("register client");
}

fn shutdown_upstream_write(sink_stream: &mut TcpStream) {
    let _ = sink_stream.set_write_timeout(Some(Duration::from_millis(100)));
    sink_stream
        .shutdown(std::net::Shutdown::Write)
        .expect("upstream fin");
}

fn sink_pair() -> (TcpStream, mio::net::TcpStream) {
    let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
    let sink_addr = sink.local_addr().expect("sink addr");
    let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
    let sink_stream = sink.accept().expect("accept sink side").0;
    (sink_stream, up)
}

fn relay_peer_pair() -> (mio::net::TcpStream, TcpStream) {
    let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
    let peer_addr = peer_l.local_addr().expect("peer addr");
    let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
    let peer_stream = peer_l.accept().expect("accept peer side").0;
    (client, peer_stream)
}

fn await_relay_payload_readable(serving: &ServingLoop, index: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while serving.slots[index]
        .client
        .as_ref()
        .expect("client present")
        .peek(&mut [0u8; 1])
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "the relay payload never became readable"
        );
        std::thread::yield_now();
    }
}

fn await_client_fin_readable(serving: &ServingLoop, index: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while serving.slots[index]
        .client
        .as_ref()
        .expect("client present")
        .peek(&mut [0u8; 1])
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "client FIN never became readable"
        );
        std::thread::yield_now();
    }
}

fn await_upstream_fin_readable(serving: &ServingLoop, index: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while serving.slots[index]
        .upstream
        .as_ref()
        .expect("upstream present")
        .peek(&mut [0u8; 1])
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "upstream FIN never became readable"
        );
        std::thread::yield_now();
    }
}

/// A test config allowlisting `sub.example.org:<upstream_port>` behind a
/// 127.0.0.1 entry listener, for retry/deadline tests that must target a
/// controllable (possibly closed) upstream port.
fn config_pair(port: u16, upstream_port: u16) -> crate::config::Config {
    let doc = format!(
        "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[allowed_fqdn.\"sub.example.org:{upstream_port}\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
    );
    crate::config::parse_config_document(&doc).expect("valid retry test config")
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&'static str>()
                .map(|text| (*text).to_string())
        })
        .unwrap_or_else(|| "<non-string panic payload>".to_string())
}

fn current_thread_name() -> String {
    std::thread::current()
        .name()
        .unwrap_or("<unnamed>")
        .to_string()
}

#[test]
fn silent_listener_fails_read_until_by_name() {
    let listener = StdListener::bind("127.0.0.1:0").expect("silent listener bind");
    let addr = listener.local_addr().expect("silent listener addr");
    let mut client = TcpStream::connect(addr).expect("client connect");
    let (_silent, _) = listener.accept().expect("accept silent peer");
    let thread = current_thread_name();
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        read_until_within(&mut client, b"READY", Duration::from_millis(50))
    }))
    .expect_err("a silent listener must fail read_until by name, not return empty");
    let message = panic_text(payload.as_ref());
    assert!(
        message.contains("READY") && message.contains("50ms"),
        "the failure must name the marker and the deadline: {message}"
    );
    assert!(
        message.contains("0 bytes") && message.contains(&thread),
        "the failure must name the bytes received and the thread: {message}"
    );
}

#[test]
fn serving_body_past_the_join_deadline_fails_naming_the_thread() {
    let payload = std::panic::catch_unwind(|| {
        with_serving_stack_within(ephemeral_port(), Duration::from_millis(20), |_serving| {
            std::thread::sleep(Duration::from_millis(300));
        });
    })
    .expect_err("a serving body past the join deadline must fail the test, not park the suite");
    let message = panic_text(payload.as_ref());
    assert!(
        message.contains("serving-test") && message.contains("20ms"),
        "the join failure must name the wedged thread and the deadline: {message}"
    );
}

#[test]
fn serving_body_panic_still_reaches_the_test() {
    let payload = std::panic::catch_unwind(|| {
        with_serving_stack_within(ephemeral_port(), Duration::from_secs(5), |_serving| {
            panic!("planted serving-body panic")
        });
    })
    .expect_err("a serving body panic must fail the test");
    let message = panic_text(payload.as_ref());
    assert!(
        message.contains("planted serving-body panic"),
        "the body panic payload must reach the test unchanged: {message}"
    );
}

mod poll_timeout {
    use super::*;

    #[test]
    fn serving_poll_timeout_folds_queued_log_drain_into_earliest_wait() {
        with_serving_stack(ephemeral_port(), |serving| {
            assert_eq!(
                serving.poll_timeout(),
                None,
                "no slots, no dns deadline, empty log queue: idle serving has no wait"
            );
            serving.storage_mut().logs_mut().startup_warning_ctx(
                1,
                "sub.example.org",
                crate::dns::cache::Family::A,
                "timeout",
                None,
            );
            assert_eq!(
                serving.poll_timeout(),
                Some(Duration::ZERO),
                "a queued runnable log folds to an immediate wake with no traffic (T3)"
            );
        });
    }

    #[test]
    fn serving_poll_timeout_folds_zero_for_idle_selectable_now_due_not_sweeping() {
        with_serving_stack(ephemeral_port(), |serving| {
            let secs = serving.storage().dns().now_u64();
            serving
                .storage_mut()
                .schedules_mut()
                .overwrite_due_at(0, crate::dns::cache::Family::A, secs)
                .expect("due the A family now");
            let wait = serving.poll_timeout();
            assert_eq!(
                wait,
                Some(Duration::ZERO),
                "an idle transport with a selectable-now due slot and no probe sweep folds an \
             immediate wake so a genuinely-due refresh starts on the next turn without the \
             100ms anti-spin floor: {wait:?}"
            );
        });
    }

    #[test]
    fn serving_poll_timeout_keeps_bounded_floor_while_probe_sweep_active() {
        with_serving_stack(ephemeral_port(), |serving| {
            serving.storage_mut().dns_mut().seed_probe_sweep_for_test();
            let secs = serving.storage().dns().now_u64();
            serving
                .storage_mut()
                .schedules_mut()
                .overwrite_due_at(0, crate::dns::cache::Family::A, secs)
                .expect("due the A family now");
            let wait = serving.poll_timeout();
            assert!(
                matches!(wait, Some(d) if d >= Duration::from_millis(50) && d <= Duration::from_millis(200)),
                "while the post-boot probe sweep is active, a selectable-now due slot still folds \
             a bounded floor wake so an indefinite production poll initiates the refresh \
             without busy-spinning: {wait:?}"
            );
        });
    }

    #[test]
    fn serving_poll_timeout_keeps_bounded_floor_while_draining_due_slot() {
        with_serving_stack(ephemeral_port(), |serving| {
            let secs = serving.storage().dns().now_u64();
            serving
                .storage_mut()
                .schedules_mut()
                .overwrite_due_at(0, crate::dns::cache::Family::A, secs)
                .expect("due the A family now");
            serving.on_sigterm().expect("first SIGTERM observation");
            let wait = serving.poll_timeout();
            assert!(
                matches!(wait, Some(d) if d >= Duration::from_millis(50) && d <= Duration::from_millis(200)),
                "a selectable-now due slot during draining must fold a bounded floor wake, NOT ZERO: \
             cancel_for_shutdown has cleared the active exchange and probe sweep, and \
             is_shutdown() suppresses start_due_serving_refresh, so no refresh can start; folding \
             now would busy-spin the poll for the whole drain window: {wait:?}"
            );
        });
    }

    #[test]
    fn serving_poll_timeout_returns_exact_future_due_wake_not_a_floor() {
        with_serving_stack_cfg(0, config(1), |serving| {
            let secs = serving.storage().dns().now_u64();
            serving
                .storage_mut()
                .schedules_mut()
                .overwrite_due_at(0, crate::dns::cache::Family::A, secs + 4)
                .expect("due the A family four seconds ahead");
            let wait = serving.poll_timeout();
            assert!(
                matches!(wait, Some(d) if d > Duration::from_secs(3) && d <= Duration::from_secs(4)),
                "a future due must fold its exact mapped wake, never the 100ms anti-spin floor or \
             ZERO: the refresh is only genuinely due at the mapped instant: {wait:?}"
            );
        });
    }

    #[test]
    fn serving_poll_timeout_keeps_exact_future_due_wake_not_floor_while_probe_sweep_active() {
        with_serving_stack_cfg(0, config(1), |serving| {
            serving.storage_mut().dns_mut().seed_probe_sweep_for_test();
            let secs = serving.storage().dns().now_u64();
            serving
                .storage_mut()
                .schedules_mut()
                .overwrite_due_at(0, crate::dns::cache::Family::A, secs + 4)
                .expect("due the A family four seconds ahead");
            let wait = serving.poll_timeout();
            assert!(
                matches!(wait, Some(d) if d > Duration::from_secs(3) && d <= Duration::from_secs(4)),
                "the probe sweep must floor only an overdue wake; a future due still folds its exact \
             mapped wake so the refresh starts no earlier and no later than due: {wait:?}"
            );
        });
    }

    #[test]
    fn serving_poll_timeout_keeps_exact_future_due_wake_not_floor_while_draining_due_slot() {
        with_serving_stack_cfg(0, config(1), |serving| {
            let secs = serving.storage().dns().now_u64();
            serving
                .storage_mut()
                .schedules_mut()
                .overwrite_due_at(0, crate::dns::cache::Family::A, secs + 4)
                .expect("due the A family four seconds ahead");
            serving.on_sigterm().expect("first SIGTERM observation");
            let wait = serving.poll_timeout();
            assert!(
                matches!(wait, Some(d) if d > Duration::from_secs(3) && d <= Duration::from_secs(4)),
                "draining floors only an overdue wake; a future due still folds its exact mapped wake \
             so the poll never wakes early before the refresh is due: {wait:?}"
            );
        });
    }

    #[test]
    fn serving_poll_timeout_folds_earliest_globally_between_slot_deadline_and_due_wake() {
        with_serving_stack_cfg(0, config(1), |serving| {
            let now = Instant::now();
            serving.slots[0].idle_deadline = Some(now + Duration::from_secs(2));
            serving.sync_live_deadline(0);
            let secs = serving.storage().dns().now_u64();
            serving
                .storage_mut()
                .schedules_mut()
                .overwrite_due_at(0, crate::dns::cache::Family::A, secs + 4)
                .expect("due the A family four seconds ahead");
            let wait = serving.poll_timeout();
            assert!(
                matches!(wait, Some(d) if d > Duration::from_secs(1) && d <= Duration::from_secs(2)),
                "the globally earliest deadline must win across every folded source: the 2s slot \
             deadline precedes the 4s due wake and must bound the poll, never the reverse: {wait:?}"
            );
        });
    }

    #[test]
    fn serving_poll_timeout_keeps_slot_deadline_wake_when_no_due_selectable() {
        with_serving_stack_cfg(0, config(1), |serving| {
            let now = Instant::now();
            serving.slots[0].idle_deadline = Some(now + Duration::from_secs(2));
            serving.sync_live_deadline(0);
            let wait = serving.poll_timeout();
            assert!(
                matches!(wait, Some(d) if d > Duration::from_secs(1) && d <= Duration::from_secs(2)),
                "a live slot deadline must keep folding its own wake even when no refresh due is \
             selectable, so the slot-bound work still wakes the poll on time: {wait:?}"
            );
        });
    }
}

mod run_once {
    use super::*;

    #[test]
    fn run_once_bounds_interrupted_poll_storm_yields_promptly_and_stays_healthy() {
        with_serving_stack(ephemeral_port(), |serving| {
            serving.poll_interrupts_remaining = 64;
            serving.poll_attempts = 0;
            serving
                .run_once(Some(Duration::from_millis(2)))
                .expect("an interrupted poll storm is a bounded yield, never a fatal serve error");
            assert_eq!(
                serving.poll_attempts,
                ServingLoop::SERVING_POLL_INTERRUPT_ALLOWANCE as u64,
                "a sustained interrupted poll storm must cap at the allowance, not spin (got {})",
                serving.poll_attempts
            );
            assert!(
                serving.events.is_empty(),
                "exhaustion must leave an empty batch so no stale events are replayed"
            );
            serving.poll_interrupts_remaining = 0;
            serving
                .run_once(Some(Duration::from_millis(2)))
                .expect("a clean poll turn after the storm still succeeds");
        });
    }

    #[test]
    fn run_once_interrupted_storm_leaves_draining_timer_floor_intact() {
        with_serving_stack(ephemeral_port(), |serving| {
            let secs = serving.storage().dns().now_u64();
            serving
                .storage_mut()
                .schedules_mut()
                .overwrite_due_at(0, crate::dns::cache::Family::A, secs)
                .expect("due the A family now");
            serving.on_sigterm().expect("first SIGTERM observation");
            serving.poll_interrupts_remaining = 64;
            serving
                .run_once(Some(Duration::from_millis(2)))
                .expect("storm yields; the draining timer floor stays armed");
            let wait = serving.poll_timeout();
            assert!(
                matches!(wait, Some(d) if d >= Duration::from_millis(50) && d <= Duration::from_millis(200)),
                "a due slot's bounded floor wake must survive an interrupted storm, not be lost: {wait:?}"
            );
        });
    }
}

mod serving {
    use super::*;

    #[test]
    fn serving_consumes_boot_traffic_buffers_by_value_not_reallocation() {
        std::thread::Builder::new()
            .name("serving-transfer-test".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(transfer_body)
            .expect("spawn transfer test")
            .join()
            .expect("transfer test thread");
    }

    #[test]
    fn expiry_never_reinjects_after_a_begun_response() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("client read timeout");
            pump_until_admitted(serving, "silent client must be admitted");

            {
                let ws = &mut serving.slots[0];
                ws.down[..BODY_200.len()].copy_from_slice(BODY_200);
                ws.down_len = BODY_200.len();
                ws.down_off = 0;
                ws.stage = SlotStage::SendingConnected;
            }
            let start = Instant::now();
            while serving.storage().occupied() > 0 {
                serving.run_once(None).expect("block to expiry");
                assert!(
                    start.elapsed()
                        <= Duration::from_secs(crate::runtime::tunnel::SETUP_DEADLINE_SECS + 5),
                    "a begun-response slot must be released at its deadline"
                );
            }
            let mut tail = Vec::new();
            let tail_deadline = Instant::now();
            loop {
                if tail_deadline.elapsed() > Duration::from_secs(2) {
                    break;
                }
                let mut tmp = [0u8; 256];
                match client.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => tail.extend_from_slice(&tmp[..n]),
                }
            }
            assert!(
                tail.starts_with(b"HTTP/1.1 200"),
                "the begun 200 must not be overwritten on expiry, got {:?}",
                &tail[..tail.len().min(24)]
            );
            assert!(
                !tail.windows(12).any(|w| w == b"HTTP/1.1 504"),
                "no 504 may be spliced after a begun response on expiry"
            );
        });
    }

    #[test]
    fn slot_reset_bounds_stale_bytes_without_zero_fill() {
        with_serving_stack(ephemeral_port(), |serving| {
            let ws = &mut serving.slots[0];
            // Simulate a spent connection (RT-004): both relay buffers hold a full
            // non-zero payload that must provably never span connections.
            ws.buf.copy_from_slice(&test_offset_pattern(HOLD_CAP, 0x5a));
            ws.down
                .copy_from_slice(&test_offset_pattern(DOWN_CAP, 0xa5));
            assert!(
                ws.buf.iter().any(|&b| b != 0),
                "precondition: hold buffer is non-zero before reset"
            );
            assert!(
                ws.down.iter().any(|&b| b != 0),
                "precondition: down buffer is non-zero before reset"
            );

            ws.reset();

            // The read cursors are cleared, so no stale byte can be observed across
            // connections even though the reused buffers are no longer zeroed.
            assert_eq!(ws.buf_len, 0, "reset must clear the hold read length");
            assert_eq!(ws.down_len, 0, "reset must clear the down read length");
            assert_eq!(ws.fwd, 0, "reset must clear the forward cursor");
            assert_eq!(ws.down_off, 0, "reset must clear the down offset");
            assert_eq!(ws.buf_base, 0, "reset must clear the hold base offset");
            assert!(
                ws.buf.iter().any(|&b| b != 0),
                "reset no longer zero-fills the hold buffer (dead memset removed)"
            );
            assert!(
                ws.down.iter().any(|&b| b != 0),
                "reset no longer zero-fills the down buffer (dead memset removed)"
            );
        });
    }
}

mod connect_setup {
    use super::*;

    #[test]
    fn forbidden_connect_gets_403_and_releases_the_slot() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client
                .write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("write head");
            pump_until_client_ready(serving, &client, "the 403 body for a forbidden CONNECT");
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 403"),
                "forbidden CONNECT must receive 403, got {body:?}"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the refused slot must be released"
            );
        });
    }

    #[test]
    fn refused_slot_is_reusable_after_release() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut c1 = connect(port);
            c1.write_all(b"CONNECT nope.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("write head");
            pump_until_client_ready(serving, &c1, "the 403 body for the first forbidden CONNECT");
            let b1 = read_until(&mut c1, b"\r\n\r\n");
            assert!(b1.starts_with(b"HTTP/1.1 403"));

            let mut c2 = connect(port);
            c2.write_all(b"CONNECT also-not.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("write head");
            pump_until_client_ready(
                serving,
                &c2,
                "the 403 body for the second forbidden CONNECT",
            );
            let b2 = read_until(&mut c2, b"\r\n\r\n");
            assert!(b2.starts_with(b"HTTP/1.1 403"));
            assert_eq!(
                serving.storage().occupied(),
                0,
                "both refused slots must be released"
            );
        });
    }

    #[test]
    fn client_fin_during_reading_connect_releases_the_setup_slot() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client
                .write_all(b"CONNECT sub.example.org:443 HTTP/1.1\r\n")
                .expect("write partial head");
            client
                .shutdown(std::net::Shutdown::Write)
                .expect("client fin during reading connect");
            pump_until_admitted(
                serving,
                "the client FIN during ReadingConnect to be admitted first",
            );
            pump_until_seats(
                serving,
                0,
                "a client FIN during ReadingConnect to release the setup seat immediately",
            );
        });
    }

    #[test]
    fn hello_with_sni_mismatch_is_rejected_without_forwarding() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let wire = hello_wire(b"evil.example.net", false);
            let mut insp = ClientHelloInspector::new();
            assert!(matches!(
                insp.feed(&wire),
                Ok(HelloParseStep::Complete { .. })
            ));
            let approved = ApprovedHostname::normalize(b"sub.example.org");
            assert_eq!(
                client_hello::validate(
                    insp.hello().expect("parsed hello"),
                    &approved.unwrap(),
                    false
                ),
                Err(client_hello::ClientHelloError::ServerNameMismatch),
                "the fixture must fail validation only on the SNI, not on parsing"
            );
            drive_hello(serving, &wire, "sub.example.org");
            assert_eq!(
                serving.slots[0].fwd, 0,
                "no client byte may be forwarded upstream"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the rejected connection is closed and its seat released"
            );
        });
    }

    #[test]
    fn hello_with_ech_is_rejected_without_forwarding() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let wire = hello_wire(b"sub.example.org", true);
            let mut insp = ClientHelloInspector::new();
            assert!(matches!(
                insp.feed(&wire),
                Ok(HelloParseStep::Complete { .. })
            ));
            let approved = ApprovedHostname::normalize(b"sub.example.org");
            assert_eq!(
                client_hello::validate(
                    insp.hello().expect("parsed hello"),
                    &approved.unwrap(),
                    false
                ),
                Err(client_hello::ClientHelloError::EchPresent),
                "the fixture must fail validation on ECH"
            );
            drive_hello(serving, &wire, "sub.example.org");
            assert_eq!(serving.slots[0].fwd, 0);
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the ECH connection is closed without forwarding"
            );
        });
    }

    #[test]
    fn hello_without_sni_identity_is_rejected_without_forwarding() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let wire = hello_wire_no_sni();
            let mut insp = ClientHelloInspector::new();
            assert!(
                matches!(insp.feed(&wire), Ok(HelloParseStep::Complete { .. })),
                "the absent-SNI fixture must parse so validation is what denies it"
            );
            let approved = ApprovedHostname::normalize(b"sub.example.org");
            assert_eq!(
                client_hello::validate(
                    insp.hello().expect("parsed hello"),
                    &approved.unwrap(),
                    false
                ),
                Err(client_hello::ClientHelloError::InvalidServerName {
                    detail: "requires exactly one host_name entry",
                }),
                "an absent SNI is a missing-identity denial, not a mismatch"
            );
            drive_hello(serving, &wire, "sub.example.org");
            assert_eq!(
                serving.slots[0].fwd, 0,
                "no client byte may be forwarded upstream for a hello with no SNI identity"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the missing-identity connection is closed and its seat released"
            );
        });
    }

    #[test]
    fn hello_with_illegal_sni_name_is_rejected_without_forwarding() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let wire = hello_wire(b"!bad", false);
            let mut insp = ClientHelloInspector::new();
            assert!(
                matches!(
                    insp.feed(&wire),
                    Err(client_hello::ClientHelloError::InvalidServerName { .. })
                ),
                "an illegal FQDN host_name must fail parsing as malformed identity"
            );
            drive_hello(serving, &wire, "sub.example.org");
            assert_eq!(
                serving.slots[0].fwd, 0,
                "no client byte may be forwarded upstream for a malformed SNI identity"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the malformed-identity connection is closed and its seat released"
            );
        });
    }

    #[test]
    fn matching_hello_is_accepted_and_enters_the_hello_write() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let wire = hello_wire(b"sub.example.org", false);
            drive_hello(serving, &wire, "sub.example.org");
            let ws = &serving.slots[0];
            assert!(matches!(ws.stage, SlotStage::WritingHello));
            assert_eq!(ws.gate.hello_end(), Some(wire.len()));
            assert_eq!(ws.fwd, 0, "no upstream socket yet; nothing forwarded");
        });
    }

    #[test]
    fn configured_pqc_offer_gates_the_actual_hello_write() {
        let port = ephemeral_port();
        let doc = format!(
            "require_pqc_offer = true\n{}",
            config_document(port, "notify")
        );
        let cfg = crate::config::parse_config_document(&doc).unwrap();
        with_serving_stack_cfg(port, cfg, |serving| {
            let host = "sub.example.org";
            let ip = NumericAddr::V4(Ipv4Addr::LOCALHOST);
            let (mut rejected_peer, upstream) = sink_pair();
            wait_upstream_connected(&upstream);
            rejected_peer
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            serving.slots[0].upstream = Some(upstream);
            serving.slots[0].dest_ip = Some(ip);
            drive_hello(serving, &hello_wire(host.as_bytes(), false), host);
            assert!(matches!(serving.slots[0].stage, SlotStage::Idle));
            assert_eq!(
                rejected_peer.read(&mut [0; 1]).unwrap(),
                0,
                "EOF before any tunnel byte"
            );
            assert_eq!(
                serving.storage().enforcement().counters().facts_ja4_seed(),
                0
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_any_illegal(crate::enforcement::policy::AnyIllegalCause::TlsProfile(
                        HelloRejectReason::Profile
                    )),
                1
            );

            let mut share = vec![0x04, 0xc4, 0x11, 0xec, 0x04, 0xc0];
            share.resize(6 + 1216, 0x5a);
            let wire = hello_wire_ext(
                host.as_bytes(),
                false,
                &[(10, &[0, 2, 0x11, 0xec]), (51, &share)],
            );
            let (mut admitted_peer, upstream) = sink_pair();
            wait_upstream_connected(&upstream);
            admitted_peer
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            serving.slots[0].upstream = Some(upstream);
            serving.slots[0].dest_ip = Some(ip);
            drive_hello(serving, &wire, host);
            let mut received = vec![0; wire.len()];
            admitted_peer.read_exact(&mut received).unwrap();
            assert_eq!(received, wire);
            assert!(serving.slots[0].gate.is_open());
            assert_eq!(
                serving.storage().enforcement().counters().facts_ja4_seed(),
                1
            );
        });
    }

    #[test]
    fn pipelined_clienthello_pre200_is_drained_on_validating_hello_entry() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
            let peer_addr = peer_l.local_addr().expect("peer addr");
            let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
            let mut peer_stream = peer_l.accept().expect("accept peer side").0;
            wait_upstream_connected(&client);
            let _ = peer_stream.set_nodelay(true);

            let wire = hello_wire(b"sub.example.org", false);
            peer_stream
                .write_all(&wire)
                .expect("clienthello pipelined before the CONNECT response completes");
            let mut delivered = [0u8; 128];
            let hello_delivered = loop {
                match client.peek(&mut delivered) {
                    Ok(n) if n == wire.len() => break true,
                    Ok(_) => break false,
                    Err(_) => std::thread::yield_now(),
                }
            };
            assert!(
                hello_delivered,
                "the pipelined hello must be receivable (into the kernel buffer) before the phase entry"
            );

            let index = 0;
            {
                let ws = &mut serving.slots[index];
                ws.client = Some(client);
                ws.approved = ApprovedHostname::normalize(b"sub.example.org");
                ws.stage = SlotStage::SendingConnected;
                ws.head_len = 0;
                ws.buf_base = 0;
                ws.buf_len = 0;
                ws.fwd = 0;
                ws.insp_rel = 0;
                ws.hello_consumed = 0;
                ws.gate.on_connect_head(0);
                ws.gate.on_authorized();
                ws.gate.on_upstream_connected();
            }
            serving
                .client_writable(index)
                .expect("200 sent and the validating-hello entry runs");

            assert!(
                serving.slots[index].gate.hello_end().is_some(),
                "a ClientHello pipelined before the CONNECT response must be validated on the phase entry without a new readable edge"
            );
            assert!(
                matches!(serving.slots[index].stage, SlotStage::WritingHello),
                "the validated hello advances into the hello write"
            );
        });
    }

    #[test]
    fn head_spanning_multiple_reads_reaches_403() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            let mut head = Vec::new();
            head.extend_from_slice(b"CONNECT evil.example.net:443 HTTP/1.1\r\n");
            head.extend_from_slice(b"Padding: ");
            while head.len() < 6000 {
                head.push(b'x');
            }
            head.extend_from_slice(b"\r\n\r\n");
            client
                .write_all(&head)
                .expect("write 6 KiB head in one write");
            pump_until_client_ready(serving, &client, "the 403 body for a multi-read head");
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 403"),
                "multi-read head must drain to the 403 decision, got {:?} (len {})",
                &body[..body.len().min(24)],
                body.len()
            );
        });
    }

    #[test]
    fn malformed_head_gets_400() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client.write_all(b"\r\n\r\n").expect("write malformed head");
            pump_until_client_ready(serving, &client, "the 400 body for a malformed CONNECT");
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 400"),
                "malformed CONNECT must receive 400, got {body:?}"
            );
        });
    }

    #[test]
    fn per_peer_pending_capacity_refuses_with_503() {
        let cfg = config(1).with_kernel_assigned_test_listener();
        with_serving_stack_cfg(0, cfg, |serving| {
            let port = serving
                .listener
                .as_ref()
                .expect("proxy listener")
                .local_addr()
                .expect("bound proxy address")
                .port();
            let clients: Vec<_> = (0..31).map(|_| connect(port)).collect();
            pump_until_seats(serving, 31, "admit the first 31 pending setups");
            let accepted = connect(port);
            pump_until_seats(serving, 32, "admit the literal 32nd setup");
            let peer = accepted.local_addr().expect("32nd client address");
            assert!(
                serving.slots.iter().any(|slot| {
                    slot.stage == SlotStage::ReadingConnect
                        && slot.handle.is_some()
                        && slot
                            .client
                            .as_ref()
                            .and_then(|client| client.peer_addr().ok())
                            == Some(peer)
                }),
                "the literal 32nd client must own a live pending setup"
            );
            let mut refused = connect(port);
            pump_until_client_ready(serving, &refused, "the literal 33rd client's capacity 503");
            let wire = read_until(&mut refused, b"no capacity\n");
            assert_eq!(
                wire,
                b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 12\r\n\r\nno capacity\n",
                "the literal 33rd same-peer setup must receive the existing capacity 503"
            );
            assert_eq!(
                (serving.storage().pending(), serving.storage().occupied()),
                (32, 32),
                "all 32 setups must remain pending and occupied, below the global cap"
            );
            drop((clients, accepted));
        });
    }

    #[test]
    fn setup_deadline_frees_silent_seats_with_504() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut socks = Vec::new();
            for i in 0..MAX_PENDING_PER_PEER {
                socks.push(connect(port));
                if i % 16 == 15 {
                    pump(serving, 4);
                }
            }
            pump_until_seats(
                serving,
                MAX_PENDING_PER_PEER,
                "the silent setups fill one peer's pending seats",
            );
            let start = Instant::now();
            while serving.storage().occupied() > 0 {
                serving
                    .run_once(None)
                    .expect("block past the next setup deadline");
                assert!(
                    start.elapsed() <= Duration::from_secs(SETUP_DEADLINE_SECS + 5),
                    "setups were admitted with individually spread absolute deadlines; a single poll turn only ever reaches the earliest one (fdtt H2), and the sweep must keep blocking until every deadline has expired, not assert the spread covers all slots in one wake"
                );
            }
            for (i, sock) in socks.iter().enumerate() {
                let mut clone = sock.try_clone().expect("clone");
                let expired = read_until(&mut clone, b"\r\n\r\n");
                assert!(
                    expired.starts_with(b"HTTP/1.1 504"),
                    "a silent setup must receive 504 after its deadline, slot {i} got {expired:?}"
                );
            }
            assert_eq!(
                serving.storage().occupied(),
                0,
                "all silent setups must be released after the deadline"
            );
        });
    }

    #[test]
    fn setup_deadline_frees_partial_hello_pseudo_handshake_seat() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let client = connect(port);
            pump_until_admitted(
                serving,
                "precondition: the connecting client is admitted into one setup seat",
            );

            // A slow-client pseudo-handshake: one validly-framed TLS record whose
            // claimed 5-byte payload is only partially delivered, so the inspector
            // retains the bytes and never completes a ClientHello.
            let partial: &[u8] = &[0x16, 0x03, 0x03, 0x00, 0x05, 0x01, 0x00];
            {
                let ws = &mut serving.slots[0];
                ws.buf_base = 0;
                ws.buf_len = partial.len();
                ws.buf[..partial.len()].copy_from_slice(partial);
                ws.parse_rel = 0;
                ws.insp_rel = 0;
                ws.head_len = 0;
                ws.hello_consumed = 0;
                ws.fwd = 0;
                ws.approved = ApprovedHostname::normalize(b"sub.example.org");
                ws.stage = SlotStage::ValidatingHello;
                ws.gate.on_connect_head(0);
                ws.gate.on_authorized();
                ws.gate.on_upstream_connected();
                ws.gate.on_response_ok();
            }
            serving.buffer_and_validate(0, &[]);
            assert!(
                matches!(serving.slots[0].stage, SlotStage::ValidatingHello),
                "a validly-framed but incomplete TLS record must keep the slot in ValidatingHello"
            );
            assert_eq!(
                serving.storage().occupied(),
                1,
                "the partial-hello pseudo-handshake holds its setup seat"
            );

            let start = Instant::now();
            while serving.storage().occupied() > 0 {
                serving
                    .run_once(None)
                    .expect("block past the next setup deadline");
                assert!(
                    start.elapsed() <= Duration::from_secs(SETUP_DEADLINE_SECS + 5),
                    "the absolute setup deadline must free the partial-hello seat, not hold it past the bound"
                );
            }
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the setup deadline frees the partial-hello pseudo-handshake seat"
            );
            drop(client);
        });
    }

    #[test]
    /// An allowlisted CONNECT against an unpopulated DNS cache must flow through
    /// the real `run_once`/`run_decision` path to a 502 refusal pinned to the
    /// exact no-resolved-addresses wire body, and release the admitted slot.
    fn allowlisted_unresolved_connect_refusal_is_wire_pinned_through_run_once() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client
                .write_all(b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n")
                .expect("allowlisted connect head queued");
            pump_until_client_ready(serving, &client, "the refusal body");
            let body = read_all(&mut client);
            assert_eq!(
            &body[..],
            b"HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 22\r\n\r\nno resolved addresses\n",
            "allowlisted-but-unresolved CONNECT must refuse with the pinned 502 body"
        );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the refused slot must be released back to the pool"
            );
        });
    }

    #[test]
    /// A `WritingHello` slot whose C15 setup snapshot already elapsed must close
    /// at the graduation transition, never become `Relay` with a fresh idle
    /// deadline: the snapshot keeps its authority instead of being replaced.
    fn expired_setup_snapshot_closes_at_hello_graduation() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let sink_addr = sink.local_addr().expect("sink addr");
            let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
            let _sink_stream = sink.accept().expect("accept sink side").0;

            let index = 0;
            {
                let ws = &mut serving.slots[index];
                ws.upstream = Some(up);
                ws.stage = SlotStage::WritingHello;
                ws.head_len = 4;
                ws.buf_base = 0;
                ws.gate.on_connect_head(4);
                ws.gate.on_authorized();
                ws.gate.on_upstream_connected();
                ws.gate.on_response_ok();
                ws.gate.on_hello_validated(ValidatedHello::test_new(10));
                ws.buf[..4].copy_from_slice(b"HEAD");
                ws.buf[4..16].copy_from_slice(b"hello-relay!");
                ws.buf_len = 16;
                ws.fwd = 4;
                ws.setup_deadline = Some(Instant::now() - Duration::from_millis(1));
            }

            // The crossing write that would open the gate and graduate the slot.
            serving.flush_client_upstream(index);

            let ws = &serving.slots[index];
            assert!(
                ws.stage != SlotStage::Relay,
                "an expired setup snapshot must not graduate to Relay"
            );
            assert!(
                ws.idle_deadline.is_none(),
                "no fresh idle deadline may be armed once the setup snapshot expired"
            );
            assert!(
                ws.setup_deadline.is_none(),
                "the expired snapshot must not survive the transition"
            );
            assert!(
                ws.client.is_none() && ws.upstream.is_none(),
                "the expired setup must close both ends rather than splice a begun response"
            );
        });
    }
}

mod deadlines {
    use super::*;

    #[test]
    fn future_deadline_only_skips_expire_sweep() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let client = connect(port);
            pump_until_admitted(
                serving,
                "the connecting client must be admitted into one setup seat",
            );
            assert_eq!(
                serving.sweeps, 0,
                "C16: the O(512) expiry sweep must be skipped while the only live deadline (setup +10 s) is still in the future"
            );
            pump(serving, 1);
            assert_eq!(
                serving.sweeps, 0,
                "C16: the sweep must stay skipped with a live, unexpired deadline"
            );
            assert_eq!(
                serving.storage().occupied(),
                1,
                "the future-dated setup must still hold its seat"
            );
            drop(client);
        });
    }

    #[test]
    fn expired_idle_deadline_still_closes_slot_through_gate() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");
            serving.slots[0].idle_deadline = Some(Instant::now() - Duration::from_millis(1));
            pump_until_seats(
                serving,
                0,
                "a deadline already elapsed must still be enforced by the C16-gated sweep",
            );
            assert!(
                serving.sweeps >= 1,
                "the C16 early-exit gate must still fire the sweep once the deadline has elapsed"
            );
            drop(client);
        });
    }

    #[test]
    /// C50 lockstep: the per-slot deadline-presence bitmap and its O(1) emptiness
    /// gate must track every armed deadline source (setup snapshot, connect, idle,
    /// drain) through `sync_live_deadline`, so a fold-relevant deadline can never
    /// be skipped on the C50 poll-timeout fold regardless of which source arms or
    /// clears it. Also proves the highest-index slot reaches the final bitmap word.
    fn c50_live_deadline_bitmap_tracks_slot_four_sources_in_lockstep() {
        use crate::runtime::tunnel::Deadline;
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            assert!(
                serving.live_deadline.is_empty(),
                "a fresh serving must carry no live deadline bits"
            );
            assert!(
                !serving.live_deadline.get(0),
                "a free slot must not be marked live"
            );
            let now = Instant::now();
            let setup = Deadline::setup(now);
            serving.slots[0].setup_deadline = Some(setup.limit());
            serving.sync_live_deadline(0);
            assert!(
                serving.live_deadline.get(0) && !serving.live_deadline.is_empty(),
                "the C15 setup snapshot must mark the slot live"
            );
            serving.slots[0].connect_deadline = Some(Deadline::connect_attempt(
                now + Duration::from_secs(5),
                setup,
            ));
            serving.sync_live_deadline(0);
            assert!(
                serving.live_deadline.get(0),
                "the connect deadline must keep the bit live"
            );
            serving.slots[0].idle_deadline = Some(now + Duration::from_secs(7));
            serving.slots[0].drain_deadline = Some(now + Duration::from_secs(3));
            serving.sync_live_deadline(0);
            assert!(
                serving.live_deadline.get(0),
                "idle/drain arms must keep the bit live"
            );
            // Each source can disappear one at a time: only clearing the last one
            // drops the bit. The connect deadline is the conservatively-sticky one
            // (cleared only on reset), mirroring its fold guard.
            serving.slots[0].setup_deadline = None;
            serving.slots[0].idle_deadline = None;
            serving.slots[0].drain_deadline = None;
            serving.sync_live_deadline(0);
            assert!(
                serving.live_deadline.get(0),
                "the remaining connect deadline must keep the slot live"
            );
            serving.slots[0].connect_deadline = None;
            serving.sync_live_deadline(0);
            assert!(
                !serving.live_deadline.get(0) && serving.live_deadline.is_empty(),
                "clearing the last source must clear the bit and restore emptiness"
            );
            // The final slot exercises the last bitmap word (511 in word 7).
            serving.slots[MAX_TUNNELS - 1].idle_deadline = Some(now + Duration::from_secs(9));
            serving.sync_live_deadline(MAX_TUNNELS - 1);
            assert!(
                serving.live_deadline.get(MAX_TUNNELS - 1)
                    && serving.live_deadline.iter_live().eq([MAX_TUNNELS - 1]),
                "bit {} must be reachable through the final word",
                MAX_TUNNELS - 1
            );
            serving.slots[MAX_TUNNELS - 1].idle_deadline = None;
            serving.sync_live_deadline(MAX_TUNNELS - 1);
            assert!(
                serving.live_deadline.is_empty(),
                "cleanup must restore emptiness"
            );
        });
    }

    #[test]
    /// S1: the poll-timeout fold over the C50-live slot must be the exact minimum
    /// across every armed deadline source — the C15 setup snapshot, the
    /// connect (Dialing-guarded), idle, and drain — mirroring the four
    /// `expire_sweep` arms (§Architecture). The slot stays live in the
    /// bitmap while multi-armed, so no armed deadline can silently fall out of the
    /// C16/C50 poll fold.
    fn s1_fold_min_is_exact_min_over_all_four_arm_sources() {
        use crate::runtime::tunnel::Deadline;
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let _client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");
            let now = Instant::now();
            let handle = serving.slots[0].handle.as_ref().expect("admitted handle");
            let setup = serving
                .storage()
                .setup_deadline(handle)
                .expect("admitted setup deadline");
            let setup_limit = setup.limit();
            let connect_limit = now + Duration::from_secs(6);
            let idle_limit = now + Duration::from_secs(9);
            let drain_limit = now + Duration::from_secs(3);
            serving.slots[0].stage = SlotStage::Dialing;
            serving.slots[0].connect_deadline =
                Some(Deadline::connect_attempt(connect_limit, setup));
            serving.slots[0].idle_deadline = Some(idle_limit);
            serving.slots[0].drain_deadline = Some(drain_limit);
            serving.sync_live_deadline(0);
            serving.poll_timeout();
            let expected = [setup_limit, connect_limit, idle_limit, drain_limit]
                .into_iter()
                .min()
                .expect("min over four armed sources");
            assert_eq!(
                serving.next_expiry,
                Some(expected),
                "the fold must be the exact minimum over setup, connect, idle and drain"
            );
            assert!(
                serving.live_deadline.get(0),
                "a multi-armed slot must be marked live in the C50 bitmap"
            );
            // Shedding the connect source must not change the fold: setup+idle+drain
            // still produce the same minimum.
            serving.slots[0].connect_deadline = None;
            serving.slots[0].stage = SlotStage::ReadingConnect;
            serving.sync_live_deadline(0);
            serving.poll_timeout();
            assert_eq!(
                serving.next_expiry,
                Some(expected),
                "dropping the connect source (now the setup snapshot, idle and drain remain) \
             must not change the exact minimum fold"
            );
        });
    }

    #[test]
    /// The C50 bit for an admitted setup must couple with the C16 gate so an
    /// elapsed drain deadline still closes the slot through `run_once`, proving
    /// the drain arm is folded (and enforced) off the lockstep bitmap, not lost.
    fn drain_deadline_expired_still_closes_slot_through_gate() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");
            serving.slots[0].drain_deadline = Some(Instant::now() - Duration::from_millis(1));
            serving.sync_live_deadline(0);
            pump_until_seats(
                serving,
                0,
                "an elapsed drain deadline must still be enforced by the C16-gated sweep",
            );
            assert!(
                serving.sweeps >= 1,
                "the C16 early-exit gate must still fire the sweep once the drain deadline has elapsed"
            );
            drop(client);
        });
    }

    #[test]
    /// The connect deadline, folded only while the slot is Dialing, must also run
    /// its retry enforcement through the real `run_once` gate (C16 + C50 coupling)
    /// — not only via direct `expire_sweep` — so the connect arm is proven present
    /// in the poll fold from an admitted, bitmap-live slot.
    fn connect_deadline_expired_still_retries_through_gate() {
        use crate::dns::cache::Family;
        use crate::eligibility::NumericAddr;
        use crate::inspection::connect::ConnectParseStep;
        use std::net::Ipv4Addr;
        let port = ephemeral_port();
        let upstream_port = ephemeral_port();
        let cfg = config_pair(port, upstream_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            serving.storage_mut().publish_test_addr(
                0,
                NumericAddr::V4(Ipv4Addr::from([127, 0, 0, 1])),
                Family::A,
            );
            let mut client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");
            let head = format!("CONNECT sub.example.org:{upstream_port} HTTP/1.1\r\n\r\n");
            match serving.slots[0]
                .parser
                .feed(head.as_bytes())
                .expect("head feed")
            {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("head should parse to completion"),
            }
            let handle = serving.slots[0].handle.as_ref().expect("admitted handle");
            let setup = serving
                .storage()
                .setup_deadline(handle)
                .expect("setup deadline");
            serving.slots[0].approved = ApprovedHostname::normalize(b"sub.example.org");
            serving.slots[0].approved_port = upstream_port;
            serving.slots[0].stage = SlotStage::Dialing;
            serving.slots[0].connect_family = Some(Family::A);
            serving.slots[0].connect_deadline =
                Some(crate::runtime::tunnel::Deadline::connect_attempt(
                    Instant::now() - Duration::from_secs(3),
                    setup,
                ));
            serving.sync_live_deadline(0);
            pump_until_seats(
                serving,
                0,
                "the expired-dial retry must re-decide to NoBinding and release the seat",
            );
            let body = read_all(&mut client);
            assert!(
                body.starts_with(b"HTTP/1.1 502 Bad Gateway"),
                "the expired-dial retry must end in a pre-200 502, got {body:?}"
            );
        });
    }
}

mod generation_tokens {
    use super::*;

    #[test]
    /// G1.R1 — a stale client token for a live slot index is dropped before any
    /// socket I/O through the real `dispatch_readiness` decode: the new
    /// connection's stage, buffered cursors, deadlines, and generation state are
    /// untouched and the seat is never released (test-matrix row G1.R1,
    /// REJECT class).
    fn stale_event_for_a_reused_slot_index_is_dropped() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let client = mio::net::TcpStream::connect(SocketAddr::new(
                IpAddr::V4([127, 0, 0, 1].into()),
                port,
            ))
            .expect("client connect");
            serving.admit(client, IpAddr::V4([127, 0, 0, 1].into()));
            assert_eq!(serving.storage().occupied(), 1);
            let current = serving.slots[0].slot_gen;
            assert_eq!(current, 1, "the first admission owns generation 1");
            let stale_gen = current.wrapping_sub(1);
            let stale = Token(
                (usize::try_from(stale_gen).expect("slot generation fits usize") << GEN_SHIFT) | 1,
            );
            let before_stage = serving.slots[0].stage;
            let visits_before = serving.slots[0].visits;
            let before = (
                serving.slots[0].buf_len,
                serving.slots[0].fwd,
                serving.slots[0].buf_base,
                serving.slots[0].slot_gen,
                serving.slots[0].setup_deadline,
                serving.slots[0].idle_deadline,
            );
            serving
                .dispatch_readiness(
                    stale,
                    Readiness {
                        readable: true,
                        writable: true,
                        ..Readiness::none()
                    },
                )
                .expect("dispatch stale event");
            assert_eq!(
                serving.storage().occupied(),
                1,
                "a stale event for the reused slot index must not close the new connection"
            );
            assert!(
                serving.slots[0].stage == before_stage,
                "a stale client token must not advance or change the connection stage"
            );
            assert_eq!(
                (
                    serving.slots[0].buf_len,
                    serving.slots[0].fwd,
                    serving.slots[0].buf_base,
                    serving.slots[0].slot_gen,
                    serving.slots[0].setup_deadline,
                    serving.slots[0].idle_deadline,
                ),
                before,
                "a stale client token must not mutate buffered cursors, deadlines, or generation state"
            );
            assert_eq!(
                serving.slots[0].visits - visits_before,
                0,
                "a stale client token opens no visit (dropped at the src/serving.rs:1473 generation guard)"
            );
        });
    }

    fn release_slot_once_without_double_accounting(serving: &mut ServingLoop) {
        serving.close_slot(0);
        assert_eq!(
            serving.storage().occupied(),
            0,
            "release frees the seat once"
        );
        assert_eq!(serving.storage().pending(), 0);
        serving.close_slot(0);
        assert_eq!(
            serving.storage().occupied(),
            0,
            "a second close of a released slot must not double-release (handle consumed)"
        );
        assert_eq!(serving.storage().pending(), 0);
    }

    fn arm_dialing_origin_early_data(serving: &mut ServingLoop) -> TcpStream {
        let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
        let origin_addr = origin.local_addr().expect("origin addr");
        let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
        let mut origin_stream = origin.accept().expect("accept origin side").0;
        {
            let ws = &mut serving.slots[0];
            ws.upstream = Some(up);
            ws.approved = ApprovedHostname::normalize(b"sub.example.org");
            ws.gate.on_connect_head(7);
            ws.gate.on_authorized();
            ws.stage = SlotStage::Dialing;
        }
        origin_stream
            .write_all(b"X")
            .expect("origin writes early data");
        origin_stream
    }

    fn dispatch_stale_upstream(serving: &mut ServingLoop, stale_up: Token, probe: &mut [u8; 1]) {
        let before = (
            serving.slots[0].buf_len,
            serving.slots[0].fwd,
            serving.slots[0].slot_gen,
        );
        serving
            .dispatch_readiness(
                stale_up,
                Readiness {
                    readable: true,
                    writable: true,
                    ..Readiness::none()
                },
            )
            .expect("dispatch stale upstream token");
        assert_eq!(
            serving.storage().occupied(),
            1,
            "the stale upstream token must not dispatch or release the new connection"
        );
        assert!(matches!(serving.slots[0].stage, SlotStage::Dialing));
        assert_eq!(
            (
                serving.slots[0].buf_len,
                serving.slots[0].fwd,
                serving.slots[0].slot_gen,
            ),
            before,
            "stale upstream readiness must not mutate cursors or generation state"
        );
        assert!(
            matches!(
                serving.slots[0]
                    .upstream
                    .as_ref()
                    .expect("upstream present")
                    .peek(&mut probe[..]),
                Ok(1)
            ),
            "the stale upstream token must be dropped before any socket read (early data still queued)"
        );
    }

    fn dispatch_live_upstream_tripwire(serving: &mut ServingLoop) {
        serving
            .dispatch_readiness(
                upstream_token(serving.slots[0].slot_gen, 0),
                Readiness {
                    readable: true,
                    writable: true,
                    ..Readiness::none()
                },
            )
            .expect("dispatch live upstream token");
        assert_eq!(
            serving.storage().occupied(),
            0,
            "the live-generation upstream token must dispatch the early-data tripwire"
        );
    }

    #[test]
    /// G1.R2 — a stale upstream token is dropped before any socket I/O: after a
    /// real release/reuse of slot 0 to a new generation, the previous generation's
    /// upstream token never dispatches onto the new connection, never opens an
    /// upstream read, and never mutates cursors or release accounting; release
    /// accounting runs exactly once (typed-handle consumption).
    /// Only the current-generation upstream token drives the upstream arm (matrix
    /// test-matrix row G1.R2, REJECT class).
    fn g1_r2_stale_upstream_token_after_reuse_is_dropped_before_socket_io() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let c1 = mio::net::TcpStream::connect(SocketAddr::new(
                IpAddr::V4([127, 0, 0, 1].into()),
                port,
            ))
            .expect("first client connect");
            serving.admit(c1, IpAddr::V4([127, 0, 0, 1].into()));
            assert_eq!(serving.storage().occupied(), 1);
            let first_gen = serving.slots[0].slot_gen;
            assert_eq!(first_gen, 1, "the first admission owns generation 1");
            let stale_up = upstream_token(first_gen.wrapping_sub(1), 0);

            release_slot_once_without_double_accounting(serving);

            let c2 = mio::net::TcpStream::connect(SocketAddr::new(
                IpAddr::V4([127, 0, 0, 1].into()),
                port,
            ))
            .expect("second client connect");
            serving.admit(c2, IpAddr::V4([127, 0, 0, 1].into()));
            assert_eq!(serving.storage().occupied(), 1);
            let new_gen = serving.slots[0].slot_gen;
            assert_eq!(
                new_gen,
                first_gen + 1,
                "the reused slot advanced exactly one generation"
            );
            assert_ne!(
                first_gen.wrapping_sub(1),
                new_gen,
                "the stale upstream token's generation is the prior epoch, never the live one"
            );

            let mut probe = [0u8; 1];
            let _origin = arm_dialing_origin_early_data(serving);
            wait_until(
                "the upstream early data to become readable on the socket",
                || match serving.slots[0]
                    .upstream
                    .as_ref()
                    .expect("upstream present")
                    .peek(&mut probe[..])
                {
                    Ok(1) => true,
                    Ok(_) => false,
                    Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => false,
                    Err(err) => panic!("peek upstream early data: {err}"),
                },
            );
            dispatch_stale_upstream(serving, stale_up, &mut probe);
            dispatch_live_upstream_tripwire(serving);
        });
    }

    /// Bounded re-dispatch of one freshly accepted generation's own token until
    /// the client's queued head lands in the receive buffer: the accept retry
    /// breaks the instant the slot is re-admitted, which can precede byte
    /// arrival. Covers socket-arrival latency only — never use it for a stale or
    /// pre-wrap token, whose inertness proof must stay a single dispatch.
    fn dispatch_new_generation_token_until_queued_head_read(
        serving: &mut ServingLoop,
        token: Token,
        expected_len: usize,
    ) {
        let start = Instant::now();
        while serving.slots[0].buf_len != expected_len {
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("dispatch the new-generation token");
            assert!(
                start.elapsed() < ARRIVAL_DEADLINE,
                "the new-generation token never read the queued head within {ARRIVAL_DEADLINE:?}"
            );
            std::thread::sleep(MIN_READ_WAIT);
        }
    }

    #[test]
    /// G1.R3 — one coalesced batch re-admits a released slot index mid-batch
    /// (`accept_all` between two same-slot tokens): the slot is still free
    /// (`SlotStage::Idle`) when the stale pre-reuse token folds, so it is dropped by
    /// the fold-time idle guard (src/serving.rs:1373) before it can claim the
    /// slot; only the new-generation token dispatches onto the reused connection.
    /// Proves batch dedup cannot resurrect a prior generation (matrix
    /// test-matrix row G1.R3, REJECT class).
    fn g1_r3_coalesced_batch_accept_between_tokens_drops_stale_gen_only_new_dispatches() {
        const PARTIAL: &[u8] = b"CONNECT sub.example.org:443 HTTP/1.1";
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            // Seed slot 0 with the prior released epoch (the slot itself is still
            // free); the mid-batch accept below re-admits it at epoch+1, exactly
            // the reuse shape a released seat takes between two tokens.
            serving.slots[0].slot_gen = 1;
            assert_eq!(serving.storage().occupied(), 0);
            let old_gen = serving.slots[0].slot_gen; // 1 — the released epoch
            let new_gen = old_gen + 1; // 2 — the generation the mid-batch accept assigns

            let mut second = connect(port);
            second
                .write_all(PARTIAL)
                .expect("write partial head before the batch");
            // The blocking client connect returns once the client handshake
            // completes, but the server-side connection can still lag into the
            // accept queue (unaccepted-backlog insertion follows the final ACK).
            // Retry the batch until the mid-batch accept lands: while the slot is
            // still free the stale and new tokens fold-skip harmlessly, so a
            // pre-landing run leaves nothing behind (bounded retry, no timers).
            let batch = [
                // First: stale pre-release generation token for slot 0.
                (
                    client_token(old_gen, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
                // Mid-batch reuse: accept_all re-admits slot 0 to new_gen.
                (Token(0), Readiness::none()),
                // The new-generation token is the only one that may dispatch.
                (
                    client_token(new_gen, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
            ];
            let start = Instant::now();
            loop {
                serving.batch_gen = serving.batch_gen.wrapping_add(1);
                serving.in_batch = true;
                serving
                    .dispatch_coalesced_batch(&batch)
                    .expect("coalesced batch with mid-batch reuse");
                assert!(!serving.in_batch, "the batch resets the in-batch marker");
                if serving.slots[0].slot_gen == new_gen {
                    break;
                }
                assert!(
                    start.elapsed() < ARRIVAL_DEADLINE,
                    "the mid-batch accept never reused slot 0 at the new generation within {ARRIVAL_DEADLINE:?}"
                );
                std::thread::sleep(MIN_READ_WAIT);
            }

            assert_eq!(
                serving.slots[0].slot_gen, new_gen,
                "the mid-batch accept reused slot 0 at the new generation"
            );
            dispatch_new_generation_token_until_queued_head_read(
                serving,
                client_token(new_gen, 0),
                PARTIAL.len(),
            );
            assert_eq!(
                serving.slots[0].buf_len,
                PARTIAL.len(),
                "only the new-generation token dispatched and read the queued head"
            );
            assert!(matches!(serving.slots[0].stage, SlotStage::ReadingConnect));
            assert_eq!(serving.storage().occupied(), 1);
        });
    }

    fn dispatch_accept_first_reuse_batch(
        serving: &mut ServingLoop,
        batch: &[(Token, Readiness)],
        new_gen: u64,
    ) {
        let start = Instant::now();
        loop {
            // Batch: [accept -> gen 2, stale(1), new(2)]. The stale token
            // reaches the fold-time generation guard at 1376 (live gen already 2).
            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving.in_batch = true;
            serving
                .dispatch_coalesced_batch(batch)
                .expect("coalesced batch with accept-first mid-batch reuse");
            assert!(!serving.in_batch);
            if serving.slots[0].slot_gen == new_gen {
                break;
            }
            assert!(
                start.elapsed() < ARRIVAL_DEADLINE,
                "the accept-first batch never reused slot 0 at the new generation within {ARRIVAL_DEADLINE:?}"
            );
            std::thread::sleep(MIN_READ_WAIT);
        }
    }

    fn assert_stale_pre_reuse_token_inert(
        serving: &mut ServingLoop,
        old_gen: u64,
        partial_len: usize,
    ) {
        // The stale pre-reuse token, re-dispatched after the batch, is still
        // inert (dirty work never resurrects the prior generation). The visit
        // count is the strong witness: an unguarded dispatch would pass the
        // generation guard, open a visit, and bump `visits` (src/serving.rs:1473
        // before :1498) even while the socket read WouldBlocks.
        let visits_before = serving.slots[0].visits;
        serving
            .dispatch_readiness(
                client_token(old_gen, 0),
                Readiness {
                    readable: true,
                    ..Readiness::none()
                },
            )
            .expect("re-dispatch the stale pre-reuse token");
        assert_eq!(
            serving.slots[0].visits - visits_before,
            0,
            "the stale post-batch re-dispatch opens no visit (generation guard held)"
        );
        assert_eq!(
            serving.slots[0].buf_len, partial_len,
            "even after the batch the stale token cannot mutate the reused slot"
        );
    }

    #[test]
    /// G1.R3 — with the mid-batch reuse accepted FIRST in the batch
    /// (`accept_all` before the same-slot tokens), the stale pre-reuse generation
    /// token is dropped by the fold-time generation guard (src/serving.rs:1376 —
    /// the live generation already advanced past it) and only the new-generation
    /// token dispatches. Proves batch dedup/dirty workflow cannot resurrect a
    /// prior generation even when the stale token arrives in the same poll batch
    /// as the reused connection (test-matrix row G1.R3, REJECT class).
    fn g1_r3_coalesced_batch_stale_gen_token_dropped_at_fold_guard_after_reuse() {
        const PARTIAL: &[u8] = b"CONNECT sub.example.org:443 HTTP/1.1";
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            // Seed slot 0 with the prior released epoch (slot still free); the
            // batch's leading accept re-admits it at epoch+1, so the same-slot
            // tokens that follow fold against the live generation.
            serving.slots[0].slot_gen = 1;
            assert_eq!(serving.storage().occupied(), 0);
            let old_gen = serving.slots[0].slot_gen; // 1
            let new_gen = old_gen + 1; // 2

            let mut second = connect(port);
            second
                .write_all(PARTIAL)
                .expect("write partial head before the batch");
            // Retry the batch until the leading accept lands: before it does the
            // slot is still free and the same-slot tokens fold-skip harmlessly, so
            // a pre-landing run leaves nothing behind (bounded retry, no timers).
            let batch = [
                (Token(0), Readiness::none()),
                (
                    client_token(old_gen, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
                (
                    client_token(new_gen, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
            ];
            dispatch_accept_first_reuse_batch(serving, &batch, new_gen);

            assert_eq!(serving.slots[0].slot_gen, new_gen);
            dispatch_new_generation_token_until_queued_head_read(
                serving,
                client_token(new_gen, 0),
                PARTIAL.len(),
            );
            assert_eq!(
                serving.slots[0].buf_len,
                PARTIAL.len(),
                "only the new-generation token dispatched and read the queued head"
            );
            assert!(matches!(serving.slots[0].stage, SlotStage::ReadingConnect));
            assert_eq!(serving.storage().occupied(), 1);

            assert_stale_pre_reuse_token_inert(serving, old_gen, PARTIAL.len());
        });
    }

    fn accept_wrapped_generation(serving: &mut ServingLoop, port: u16) -> (TcpStream, TcpStream) {
        serving.slots[0].slot_gen = u64::MAX;
        let mut client = connect(port);
        let reader = client.try_clone().expect("clone client socket");
        client.write_all(b"\r\n\r\n").expect("write malformed head");
        // Bounded accept retry (no timers): until the accept lands, accept_all
        // WouldBlocks and the batch is a no-op, so re-running is idempotent.
        let accept_batch = [(Token(0), Readiness::none())];
        let start = Instant::now();
        loop {
            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving.in_batch = true;
            serving
                .dispatch_coalesced_batch(&accept_batch)
                .expect("accept the wrapped connection");
            if serving.slots[0].slot_gen == 0 {
                break;
            }
            assert!(
                start.elapsed() < ARRIVAL_DEADLINE,
                "the wrapped-generation connection was never accepted within {ARRIVAL_DEADLINE:?}"
            );
            std::thread::sleep(MIN_READ_WAIT);
        }
        assert_eq!(
            serving.slots[0].slot_gen, 0,
            "the accepted slot wrapped to generation 0 via wrapping_add(1)"
        );
        (client, reader)
    }

    fn assert_pre_wrap_token_inert(serving: &mut ServingLoop, pre_wrap: Token) {
        assert_ne!(
            (pre_wrap.0 >> GEN_SHIFT) as u64,
            0,
            "the pre-wrap token's saturated generation must not decode to the wrapped live generation"
        );

        // The pre-wrap stale token is dropped before any socket read.
        serving
            .dispatch_readiness(
                pre_wrap,
                Readiness {
                    readable: true,
                    ..Readiness::none()
                },
            )
            .expect("dispatch pre-wrap stale token");
        assert_eq!(serving.storage().occupied(), 1);
        assert!(matches!(serving.slots[0].stage, SlotStage::ReadingConnect));
        assert_eq!(
            serving.slots[0].buf_len, 0,
            "the pre-wrap stale token must not read from the wrapped connection"
        );
    }

    /// Bounded re-dispatch of a freshly accepted connection's own token until
    /// its queued malformed head is read and the seat is released: the accept
    /// retry breaks the instant the slot is re-admitted, which can precede byte
    /// arrival, so the first dispatch may `WouldBlock`. Re-dispatch is inert once
    /// the slot returns to `SlotStage::Idle` (an idle slot cannot progress), making
    /// the retry idempotent and the released-seat post-condition sticky. Covers
    /// socket-arrival latency only — never use it for a stale or pre-wrap token,
    /// whose inertness proof must stay a single dispatch. `released` is the
    /// per-site post-condition failure message.
    fn dispatch_own_token_until_released(serving: &mut ServingLoop, token: Token, released: &str) {
        let start = Instant::now();
        loop {
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("dispatch the connection's own token");
            if serving.storage().occupied() == 0 {
                return;
            }
            assert!(
                start.elapsed() < ARRIVAL_DEADLINE,
                "{released} (waited {ARRIVAL_DEADLINE:?})"
            );
            std::thread::sleep(MIN_READ_WAIT);
        }
    }

    fn dispatch_own_wrapped_token(serving: &mut ServingLoop) {
        // The wrapped connection's own token (generation 0, exactly what
        // register_client encoded at admit) dispatches and drives the full
        // read -> parse -> decision -> release path.
        dispatch_own_token_until_released(
            serving,
            client_token(0, 0),
            "the wrapped connection's own token dispatched — the malformed head was read, refused, and the seat released",
        );
        assert!(matches!(serving.slots[0].stage, SlotStage::Idle));
    }

    #[test]
    /// G1.R4 — after a full u64 wrap (slot seeded to `u64::MAX`, admit wraps the
    /// generation to 0), the wrapped connection's own generation-0 token dispatches
    /// and drives the real read/parse/decision path, while a pre-wrap `u64::MAX`
    /// epoch token is dropped before socket I/O — no false-live dispatch onto the
    /// wrapped connection. Near-wrap exhaustion, executed end-to-end through the
    /// real token encode/decode and dispatch paths (test-matrix row G1.R4,
    /// EXHAUST/REJECT — reachable and falsifiable).
    fn g1_r4_wrapped_generation_drops_pre_wrap_token_and_dispatches_own() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (_client, mut reader) = accept_wrapped_generation(serving, port);

            let pre_wrap = client_token(u64::MAX, 0);
            assert_pre_wrap_token_inert(serving, pre_wrap);

            dispatch_own_wrapped_token(serving);
            reader.set_nonblocking(true).expect("nonblocking reader");
            let mut body = [0u8; 64];
            let mut got = 0usize;
            let read_start = Instant::now();
            loop {
                match reader.read(&mut body[got..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        got += n;
                        if got > 0 {
                            break;
                        }
                    }
                    Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            read_start.elapsed() < Duration::from_secs(5),
                            "the wrapped connection's 400 response never became readable"
                        );
                        std::thread::yield_now();
                    }
                    Err(err) => panic!("read the wrapped connection's response: {err}"),
                }
            }
            assert!(
                body[..got].starts_with(b"HTTP/1.1 400"),
                "the wrapped connection's own token drove a real decision (400), got {:?}",
                &body[..got.min(24)]
            );
        });
    }

    fn accept_field_ceiling_connection(
        serving: &mut ServingLoop,
        port: u16,
        field_ceiling: u64,
    ) -> (TcpStream, TcpStream, u64) {
        serving.slots[0].slot_gen = field_ceiling;
        // Established client flow (mirrors malformed_head_gets_400): the
        // blocking connect completes the handshake, the malformed head is
        // written inbound to the server end, and the accept admits the server
        // end so admit's single increment wraps the generation inside the field.
        let mut client = connect(port);
        let reader = client.try_clone().expect("clone client socket");
        client.write_all(b"\r\n\r\n").expect("write malformed head");
        // Bounded accept retry (no timers): until the accept lands, accept_all
        // WouldBlocks and the batch is a no-op, so re-running is idempotent.
        let accept_batch = [(Token(0), Readiness::none())];
        let start = Instant::now();
        loop {
            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving.in_batch = true;
            serving
                .dispatch_coalesced_batch(&accept_batch)
                .expect("accept the field-boundary connection");
            if serving.slots[0].slot_gen != field_ceiling {
                break;
            }
            assert!(
                start.elapsed() < ARRIVAL_DEADLINE,
                "the field-boundary connection was never accepted within {ARRIVAL_DEADLINE:?}"
            );
            std::thread::sleep(MIN_READ_WAIT);
        }
        let live = serving.slots[0].slot_gen;
        (client, reader, live)
    }

    fn dispatch_field_ceiling_own_token(serving: &mut ServingLoop, live: u64) {
        let own = client_token(live, 0); // identical to what register_client encoded
        assert_eq!(
            own.0 & LOCAL_MASK,
            1,
            "the token must keep the client local id decodable (never a wrap into the local-id range)"
        );

        dispatch_own_token_until_released(
            serving,
            own,
            "the connection's own token must dispatch — the malformed head is read, refused, and the seat released",
        );
        assert!(matches!(serving.slots[0].stage, SlotStage::Idle));
        assert_eq!(
            live, 0,
            "the field-ceiling generation wraps to 0 at the single canonical increment"
        );
    }

    #[test]
    /// G1.E1 (rewritten to the derived-field invariant) — the stored generation
    /// increments modulo the token's generation field, so the field boundary is a
    /// clean wrap: a slot seeded at the field ceiling is admitted at generation 0,
    /// and the connection's own token (packed at that wrapped generation) still
    /// dispatches and drives the real read -> parse -> refusal path. At HEAD the
    /// unmasked counter advanced to 2^53, whose packed field truncated to 0, so the
    /// connection's own token was dropped as stale and the queued head was never
    /// read.
    fn g1_e1_field_ceiling_generation_wraps_and_dispatches_own_token() {
        // The host pointer width's generation field ceiling, derived exactly as
        // production derives its canonical field mask.
        let field_ceiling = (1u64 << (usize::BITS - GEN_SHIFT)) - 1;
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (_client, mut reader, live) =
                accept_field_ceiling_connection(serving, port, field_ceiling);

            dispatch_field_ceiling_own_token(serving, live);
            reader.set_nonblocking(true).expect("nonblocking reader");
            let mut body = [0u8; 64];
            let mut got = 0usize;
            let read_start = Instant::now();
            loop {
                match reader.read(&mut body[got..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        got += n;
                        if got > 0 {
                            break;
                        }
                    }
                    Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            read_start.elapsed() < Duration::from_secs(5),
                            "the field-boundary connection's 400 response never became readable"
                        );
                        std::thread::yield_now();
                    }
                    Err(err) => panic!("read the field-boundary connection's response: {err}"),
                }
            }
            assert!(
                body[..got].starts_with(b"HTTP/1.1 400"),
                "the field-boundary connection's own token drove a real decision (400), got {:?}",
                &body[..got.min(24)]
            );
        });
    }

    #[test]
    /// §1 domain separation lemmas (and the cross-slot lemma G1.R5 cites) — the
    /// client (1..=`MAX_TUNNELS`) and upstream (`UPSTREAM_BASE`..) local-id ranges
    /// can never alias the listener (0), `DNS_LOCAL`, or `SIGNAL_LOCAL` reserved
    /// sources, and two slots never share a local id, even at a saturated
    /// generation. This is the static (encode-side) complement of the decode map
    /// (src/serving.rs:1456-1469: local id -> slot index is a bijection, so disjoint
    /// encode ids never decode to another slot's arm); decode-side routing of real
    /// client/upstream tokens through `dispatch_readiness` is exercised end-to-end
    /// by G1.R1–G1.R4. This closes only the cross-slot/cross-source lemmas; the
    /// full u64-cycle same-slot reuse row G1.R5 stays BLOCKED/Unknown and is
    /// not invented here (test-matrix row G1.R5, §5.1).
    fn g1_local_id_ranges_cannot_alias_reserved_sources_or_other_slots() {
        const _: () = assert!(
            SIGNAL_LOCAL <= LOCAL_MASK,
            "reserved sources fit the local-id mask"
        );
        for index in 0..MAX_TUNNELS {
            let client_local = client_token(0, index).0 & LOCAL_MASK;
            let up_local = upstream_token(0, index).0 & LOCAL_MASK;
            assert!(
                (1..=MAX_TUNNELS).contains(&client_local),
                "client local ids live in 1..=MAX_TUNNELS"
            );
            assert!(
                (UPSTREAM_BASE..DNS_LOCAL).contains(&up_local),
                "upstream local ids live strictly between the client range and DNS_LOCAL"
            );
            for reserved in [0usize, DNS_LOCAL, SIGNAL_LOCAL] {
                assert_ne!(client_local, reserved);
                assert_ne!(up_local, reserved);
            }
            assert_ne!(
                client_local, up_local,
                "the two arms of one slot never alias"
            );
        }
        for index in 0..MAX_TUNNELS {
            for other in 0..MAX_TUNNELS {
                if other == index {
                    continue;
                }
                assert_ne!(
                    client_token(0, index).0 & LOCAL_MASK,
                    client_token(0, other).0 & LOCAL_MASK,
                    "two slots never share a client local id"
                );
                assert_ne!(
                    upstream_token(0, index).0 & LOCAL_MASK,
                    upstream_token(0, other).0 & LOCAL_MASK,
                    "two slots never share an upstream local id"
                );
            }
        }
        // Even at a saturated generation the local id stays decodable and disjoint
        // from every reserved source (G1.E1 mechanism, no local-id wrap).
        for index in [0usize, MAX_TUNNELS - 1] {
            let ct = client_token(u64::MAX, index);
            assert_eq!(ct.0 & LOCAL_MASK, index + 1);
            assert_ne!(ct.0 & LOCAL_MASK, DNS_LOCAL);
            assert_ne!(ct.0 & LOCAL_MASK, SIGNAL_LOCAL);
            let ut = upstream_token(u64::MAX, index);
            assert_eq!(ut.0 & LOCAL_MASK, UPSTREAM_BASE + index);
            assert_ne!(ut.0 & LOCAL_MASK, DNS_LOCAL);
            assert_ne!(ut.0 & LOCAL_MASK, SIGNAL_LOCAL);
        }
    }

    #[test]
    /// A non-canonical (saturated) generation is reduced into the token field by
    /// the defensive encode mask: pack/decode stay exact inverses of the canonical
    /// `generation & GEN_FIELD_MASK`, the local id stays decodable, and no shift
    /// panic is reachable.
    fn saturated_generation_reduces_into_the_field_without_panic() {
        let idx = 3usize;
        let ct = client_token(u64::MAX, idx);
        assert_eq!(
            ct.0 & LOCAL_MASK,
            idx + 1,
            "the saturated client token must keep its local id decodable"
        );
        assert_eq!(
            decode_generation(ct.0, GEN_BITS),
            GEN_FIELD_MASK,
            "a saturated generation reduces into the same field the counter is masked to"
        );
        assert_eq!(
            pack_generation(u64::MAX, GEN_BITS),
            pack_generation(GEN_FIELD_MASK, GEN_BITS),
            "a saturated input encodes exactly like the field ceiling"
        );
        let ut = upstream_token(u64::MAX, idx);
        assert_eq!(
            ut.0 & LOCAL_MASK,
            UPSTREAM_BASE + idx,
            "the saturated upstream token must keep its local id decodable"
        );
        assert_eq!(
            decode_generation(ut.0, GEN_BITS),
            GEN_FIELD_MASK,
            "a saturated upstream generation reduces into the field"
        );
        let generation = 5u64;
        let ct = client_token(generation, idx);
        assert_eq!(
            decode_generation(ct.0, GEN_BITS),
            generation,
            "an ordinary client token decodes back to its generation"
        );
        assert_eq!(
            (ct.0 & LOCAL_MASK) - 1,
            idx,
            "an ordinary client token decodes back to its slot index"
        );
        let ut = upstream_token(generation, idx);
        assert_eq!(
            decode_generation(ut.0, GEN_BITS),
            generation,
            "an ordinary upstream token decodes back to its generation"
        );
        let local = ut.0 & LOCAL_MASK;
        assert!(
            local >= UPSTREAM_BASE,
            "an ordinary upstream token's local id lives in the upstream range"
        );
        assert_eq!(
            local - UPSTREAM_BASE,
            idx,
            "an ordinary upstream token decodes back to its slot index"
        );
    }

    #[test]
    /// The token layout derives one generation-field width from
    /// `usize::BITS - GEN_SHIFT`; the simulated 32-bit shape (21 bits) packs and
    /// decodes as exact inverses at and past its wrap, so a legitimate token never
    /// stops matching because the packed field is narrower than the counter.
    fn generation_field_round_trips_at_the_simulated_32_bit_shape() {
        const BITS: u32 = 21; // 32 - GEN_SHIFT: the 32-bit pointer shape
        let mask = generation_mask(BITS);
        assert_eq!(
            mask,
            (1u64 << BITS) - 1,
            "the field mask is the low BITS bits"
        );
        for generation in [mask, 1u64 << BITS, (1u64 << BITS) + 1, u64::MAX] {
            let packed = pack_generation(generation, BITS);
            assert_eq!(
                decode_generation(packed, BITS),
                generation & mask,
                "pack/decode must be exact inverses for generation {generation}"
            );
            assert_eq!(
                packed & LOCAL_MASK,
                0,
                "the generation field must never spill into the local-id bits"
            );
        }
        assert_eq!(
            GEN_BITS,
            usize::BITS - GEN_SHIFT,
            "the field width is derived from the token layout, never restated"
        );
        assert_eq!(
            GEN_FIELD_MASK,
            generation_mask(GEN_BITS),
            "the canonical stored mask is the same field the token packs into"
        );
    }

    #[test]
    /// Pins the packed token layout as literals. The decode round-trip cannot
    /// see a layout change because both sides share `GEN_SHIFT`: a generation
    /// shifted to any other bit would still decode back. These literals fix the
    /// generation field at `GEN_SHIFT` and slot 0 at local id 1 / `UPSTREAM_BASE`,
    /// so an unshifted generation or a moved local-id base fails here. The
    /// generation-spills-into-the-local-id case is not exercised here; it is
    /// pinned by `generation_field_round_trips_at_the_simulated_32_bit_shape`.
    fn packed_tokens_pin_the_generation_shift_and_local_id_base() {
        assert_eq!(
            client_token(1, 0).0,
            (1usize << GEN_SHIFT) | 1,
            "the client generation field starts at GEN_SHIFT and slot 0 is local id 1"
        );
        assert_eq!(
            client_token(1, 0).0,
            2049,
            "GEN_SHIFT is 11 (2048) and the client local id is index+1 by contract (1)"
        );
        assert_eq!(
            upstream_token(1, 0).0,
            (1usize << GEN_SHIFT) | UPSTREAM_BASE,
            "the upstream generation field starts at GEN_SHIFT and slot 0 is UPSTREAM_BASE"
        );
        assert_eq!(
            upstream_token(1, 0).0,
            2561,
            "GEN_SHIFT is 11 (2048) and slot 0 is UPSTREAM_BASE, which is MAX_TUNNELS + 1 = 513"
        );
    }
}

mod dialing {
    use super::*;

    fn arm_early_origin_data(
        serving: &mut ServingLoop,
        port: u16,
    ) -> (TcpStream, TcpStream, mio::net::TcpStream) {
        let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
        let origin_addr = origin.local_addr().expect("origin addr");
        let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
        let mut origin_stream = origin.accept().expect("accept origin side").0;

        let client = connect(port);
        pump_until_admitted(serving, "the connecting client must be admitted");

        let head_len = b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n".len();
        {
            let ws = &mut serving.slots[0];
            ws.approved = ApprovedHostname::normalize(b"sub.example.org");
            ws.gate.on_connect_head(head_len);
            ws.gate.on_authorized();
            ws.stage = SlotStage::Dialing;
        }
        origin_stream
            .write_all(b"X")
            .expect("origin writes early data");
        (client, origin_stream, up)
    }

    #[test]
    fn dialing_combined_readable_writable_rejects_early_origin_data() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (_client, _origin_stream, up) = arm_early_origin_data(serving, port);
            let index = 0;
            wait_until(
                "the origin early data to become readable on the upstream socket",
                || match up.peek(&mut [0u8; 1]) {
                    Ok(1) => true,
                    Ok(_) => false,
                    Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => false,
                    Err(err) => panic!("peek origin early data: {err}"),
                },
            );
            serving.slots[index].upstream = Some(up);

            let token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        writable: true,
                        ..Readiness::none()
                    },
                )
                .expect("combined dialing event");

            assert_eq!(
                serving.storage().occupied(),
                0,
                "early origin data during Dialing must release the admitted seat before any 200/forward"
            );
            let ws = &serving.slots[0];
            assert!(
                ws.stage == SlotStage::Idle,
                "the terminated setup must leave the workspace idle, never advanced to a 200-sending stage"
            );
            assert!(
                ws.client.is_none(),
                "the client socket must be closed so no 200/forward can be delivered"
            );
            assert!(
                ws.upstream.is_none(),
                "the upstream socket must be closed once early activity is observed"
            );
        });
    }

    #[test]
    fn dialing_readiness_without_origin_data_is_not_early_activity() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
            let origin_addr = origin.local_addr().expect("origin addr");
            let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
            let mut _origin_stream = origin.accept().expect("accept origin side").0;

            let _client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");

            let index = 0;
            let head_len = b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n".len();
            {
                let ws = &mut serving.slots[index];
                ws.approved = ApprovedHostname::normalize(b"sub.example.org");
                ws.gate.on_connect_head(head_len);
                ws.gate.on_authorized();
                ws.stage = SlotStage::Dialing;
                ws.upstream = Some(up);
            }

            let token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        writable: true,
                        ..Readiness::none()
                    },
                )
                .expect("combined dialing event");

            assert_eq!(
                serving.storage().occupied(),
                1,
                "a WouldBlock readiness with no origin data must not terminate the setup"
            );
            assert!(
                serving.slots[0].stage == SlotStage::ValidatingHello,
                "with no origin data the combined event must only advance the connection (200 sent, hello pending)"
            );
        });
    }

    /// One pre-gate dialing upstream slot with `test_data` queued for the next
    /// read. The gate stays closed: no upstream byte has been permitted
    /// through it, and the hello boundary is not validated, so a read projects
    /// `EvidenceInsufficient` exactly as a real dialing slot does.
    fn fabric_pre_gate_queued_upstream(serving: &mut ServingLoop, test_data: usize) {
        fabric_validated_early_data(serving, Some(test_data));
    }

    /// The same pre-gate slot with the validated hello boundary already
    /// committed, standing in for the `ValidatingHello` stage: an upstream data
    /// read there projects `EarlyUpstreamData` against the committed ordinal.
    fn fabric_validated_pre_gate_queued_upstream(serving: &mut ServingLoop, test_data: usize) {
        fabric_pre_gate_queued_upstream(serving, test_data);
        {
            let ws = &mut serving.slots[0];
            ws.gate.on_response_ok();
            ws.gate.on_hello_validated(ValidatedHello::test_new(10));
            ws.stage = SlotStage::ValidatingHello;
        }
    }

    /// The slot's committed domain ordinal, captured before a close resets the
    /// slot's approved pair.
    fn committed_ordinal(serving: &ServingLoop) -> crate::enforcement::action::DomainOrdinal {
        serving
            .storage()
            .ordinal_for_pair(
                &ApprovedHostname::normalize(b"sub.example.org").expect("approved hostname"),
                serving.slots[0].approved_port,
            )
            .expect("committed ordinal")
    }

    #[test]
    /// D18: one readiness event carrying **both** an error
    /// and readability on a pre-gate upstream must still record the activity the
    /// upstream already sent, and its tripwire projection, before the slot
    /// closes. The error alone closes the slot, but the fact lives only in the
    /// bytes, so the read must precede the close.
    fn combined_error_readable_pre_gate_upstream_records_early_activity() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("client read timeout");
            pump_until_admitted(serving, "the connecting client must be admitted");

            fabric_validated_pre_gate_queued_upstream(serving, 8);
            let ordinal = committed_ordinal(serving);
            let token = upstream_token(serving.slots[0].slot_gen, 0);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        error: true,
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("combined error+readable pre-gate event");

            let record = serving
                .storage()
                .logs()
                .last_record_bytes()
                .expect("the combined event must record the early-activity fact");
            let text = String::from_utf8_lossy(record);
            assert!(
                text.contains("kind=early_activity")
                    && text.contains("hostname=\"sub.example.org\"")
                    && text.contains("peer=\"127.0.0.1:")
                    && text.contains("activity=\"data\""),
                "the fact must name the observed activity kind and peer: {text}"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_early_data(ordinal),
                1,
                "the early-activity tripwire projection must still run on the combined event"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the slot must still release its admitted seat"
            );
            assert!(
                serving.slots[0].stage == SlotStage::Idle,
                "the slot must close after the pre-gate read"
            );
            assert!(
                read_quiet_window(&mut client, QUIET_WINDOW).is_empty(),
                "detection telemetry must never forward a byte to the client"
            );
        });
    }

    #[test]
    /// D18 on the Dialing classification path: a combined error+readable event
    /// on a connected, pre-gate dialing upstream must observe the queued origin
    /// bytes — and project its tripwire fact — before the
    /// `Connected -> upstream_writable` branch can flush the 200 for a slot that
    /// is about to close.
    fn dialing_combined_error_readable_records_early_activity_before_connected_flush() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("client read timeout");
            pump_until_admitted(serving, "the connecting client must be admitted");

            fabric_pre_gate_queued_upstream(serving, 8);
            let token = upstream_token(serving.slots[0].slot_gen, 0);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        error: true,
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("combined error+readable dialing event");

            let record = serving
                .storage()
                .logs()
                .last_record_bytes()
                .expect("the dialing combined event must record the early-activity fact");
            let text = String::from_utf8_lossy(record);
            assert!(
                text.contains("kind=early_activity") && text.contains("activity=\"data\""),
                "the dialing combined event must record the observed early activity: {text}"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_unknown(UnknownReason::NotYetValidated),
                1,
                "a dialing slot's unvalidated upstream data still projects its tripwire fact"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the observed early activity must release the admitted seat"
            );
            assert!(
                serving.slots[0].stage == SlotStage::Idle,
                "the slot must close on the observed activity, not advance to send the 200"
            );
            assert!(
                read_quiet_window(&mut client, QUIET_WINDOW).is_empty(),
                "the connected-dial flush must not emit a 200 for a slot that closes on the same event"
            );
        });
    }

    #[test]
    /// D18 guard: an error-only readiness event on the same pre-gate slot still
    /// closes it and must **not** fabricate an early-activity fact — nothing was
    /// readable, so the queued read is never consumed.
    fn error_only_pre_gate_upstream_closes_without_early_activity() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let _client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");

            fabric_validated_pre_gate_queued_upstream(serving, 8);
            let ordinal = committed_ordinal(serving);
            let token = upstream_token(serving.slots[0].slot_gen, 0);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        error: true,
                        ..Readiness::none()
                    },
                )
                .expect("error-only pre-gate event");

            assert_eq!(
                serving.storage().occupied(),
                0,
                "an error-only event must still close the pre-gate slot"
            );
            assert!(
                serving.slots[0].stage == SlotStage::Idle,
                "an error-only event must still close the pre-gate slot"
            );
            let last = serving
                .storage()
                .logs()
                .last_record_bytes()
                .map(String::from_utf8_lossy);
            assert!(
                last.as_deref()
                    .is_none_or(|text| !text.contains("kind=early_activity")),
                "no fact may be fabricated from a readiness event that observed nothing: {last:?}"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_early_data(ordinal),
                0,
                "the tripwire projection must not run without an observed activity"
            );
            assert_eq!(
                serving.slots[0].test_reads.len(),
                1,
                "the queued read must survive untouched: an error-only event reads nothing"
            );
        });
    }

    #[test]
    fn upstream_read_interrupted_exhaustion_rewires_and_terminates_on_pending_data() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
            let origin_addr = origin.local_addr().expect("origin addr");
            let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
            let mut origin_stream = origin.accept().expect("accept origin side").0;
            wait_upstream_connected(&up);

            let mut client = connect(port);
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("client read timeout");
            pump_until_admitted(serving, "the connecting client must be admitted");

            let index = 0;
            let head_len = b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n".len();
            {
                let ws = &mut serving.slots[index];
                ws.approved = ApprovedHostname::normalize(b"sub.example.org");
                ws.gate.on_connect_head(head_len);
                ws.gate.on_authorized();
                ws.stage = SlotStage::Dialing;
                ws.upstream = Some(up);
            }
            serving.register_upstream(index).expect("register upstream");

            let mut reads = vec![Ok(1)];
            reads.extend(
                (0..POLL_EVENTS_CAP).map(|_| Err(io::Error::from(io::ErrorKind::Interrupted))),
            );
            serving.slots[index].test_reads = reads;

            let token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("interrupted burst");

            assert_eq!(
                serving.storage().occupied(),
                1,
                "an interrupted read burst must neither release the seat nor wait silently"
            );
            assert!(
                serving.slots[index].stage == SlotStage::Dialing,
                "an interrupted burst must not advance or terminate the setup"
            );
            let early = read_quiet_window(&mut client, QUIET_WINDOW);
            assert!(
                early.is_empty(),
                "no 200/502/504 may be sent while the interrupted burst is still draining"
            );

            origin_stream.write_all(b"X").expect("origin writes data");
            let start = Instant::now();
            while serving.storage().occupied() > 0 {
                assert!(
                    start.elapsed() <= Duration::from_millis(2000),
                    "the rearmed upstream readable event was never delivered"
                );
                serving
                    .run_once(Some(Duration::from_millis(10)))
                    .expect("poll redelivers readiness");
            }

            assert_eq!(
                serving.storage().occupied(),
                0,
                "early data still pending after the interrupted burst must terminate on the rearmed event"
            );
        });
    }

    #[test]
    fn not_connected_upstream_read_after_200_closes_without_injected_502() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
            let origin_addr = origin.local_addr().expect("origin addr");
            let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
            let _origin_stream = origin.accept().expect("accept origin side").0;
            wait_upstream_connected(&up);

            let mut client = connect(port);
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("client read timeout");
            pump_until_admitted(serving, "the connecting client must be admitted");

            let index = 0;
            let head_len = b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n".len();
            {
                let ws = &mut serving.slots[index];
                ws.approved = ApprovedHostname::normalize(b"sub.example.org");
                ws.gate.on_connect_head(head_len);
                ws.gate.on_authorized();
                ws.stage = SlotStage::Dialing;
                ws.upstream = Some(up);
            }
            serving.register_upstream(index).expect("register upstream");

            let token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        writable: true,
                        ..Readiness::none()
                    },
                )
                .expect("connect the upstream and send 200");

            assert!(
                serving.slots[index].stage == SlotStage::ValidatingHello,
                "a connected, silent upstream advances past the 200 and waits for hello"
            );

            serving.slots[index].test_reads =
                vec![Err(io::Error::from(io::ErrorKind::NotConnected))];
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("not-connected read");

            assert_eq!(
                serving.storage().occupied(),
                0,
                "a not-yet-connected read is a confirmed setup failure once connectedness advanced"
            );
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 200"),
                "the completed connect already sent 200 and the failure must not inject a 502, got {body:?}"
            );
        });
    }

    #[test]
    fn upstream_error_readiness_during_dialing_refuses_502_not_silent_close() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("client read timeout");
            pump_until_admitted(serving, "the connecting client must be admitted");

            let index = 0;
            let head_len = b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n".len();
            {
                let ws = &mut serving.slots[index];
                ws.approved = ApprovedHostname::normalize(b"sub.example.org");
                ws.gate.on_connect_head(head_len);
                ws.gate.on_authorized();
                ws.stage = SlotStage::Dialing;
            }
            serving.register_upstream(index).expect("register upstream");

            let token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        error: true,
                        ..Readiness::none()
                    },
                )
                .expect("upstream error readiness");

            assert_eq!(
                serving.storage().occupied(),
                0,
                "a refused dial must release the admitted seat with a 502, not a silent close"
            );
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 502"),
                "refused dialing upstream must refuse the pre-200 502, got {body:?}"
            );
        });
    }

    #[test]
    fn dialing_upstream_read_failure_refuses_502_before_any_200() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
            let origin_addr = origin.local_addr().expect("origin addr");
            let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
            let _origin_stream = origin.accept().expect("accept origin side").0;
            wait_upstream_connected(&up);

            let mut client = connect(port);
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("client read timeout");
            pump_until_admitted(serving, "the connecting client must be admitted");

            let index = 0;
            let head_len = b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n".len();
            {
                let ws = &mut serving.slots[index];
                ws.approved = ApprovedHostname::normalize(b"sub.example.org");
                ws.gate.on_connect_head(head_len);
                ws.gate.on_authorized();
                ws.stage = SlotStage::Dialing;
                ws.upstream = Some(up);
            }
            serving.register_upstream(index).expect("register upstream");

            serving.slots[index].test_reads =
                vec![Err(io::Error::from(io::ErrorKind::Unsupported))];
            let token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        writable: true,
                        ..Readiness::none()
                    },
                )
                .expect("dialing read failure");

            assert_eq!(
                serving.storage().occupied(),
                0,
                "a dialing read failure must release the admitted seat"
            );
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 502"),
                "a non-200-stage setup failure must produce a pre-200 502, got {body:?}"
            );
        });
    }

    #[test]
    /// A non-443 CONNECT on an allowlisted `<fqdn>:<port>` entry must be
    /// authorized and dial the entry's own port — never the 443 default — and
    /// Pair-authorization is exact `(hostname, port)`: against an unpopulated
    /// cache a mismatched `:443` CONNECT is 403 (`HostNotAllowlisted`) while the
    /// entry's own `{dial_port}` passes pair-authorization and reaches the
    /// `NoBinding` 502. The pair-authorized slot then dials its entry port directly
    /// into a deterministic in-process loopback listener, and `close_slot`
    /// resets `approved_port` back to the 443 default.
    /// `ServingLoop::dial` itself does not re-check `V4_EXCLUSIONS` (only the DNS
    /// cache does), so the loopback dial is a legitimate seam; a hardcoded-443
    /// bug would instead dial the loopback's 443 and trip the capture assertions.
    fn non443_connect_dials_the_entry_port_then_resets_approved_port_on_close_slot() {
        let port = ephemeral_port();
        let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
        let dial_port = origin.local_addr().expect("origin addr").port();
        assert_ne!(
            dial_port, 443,
            "the loopback listener port must be non-443 for this regression"
        );
        let cfg_doc = format!(
            "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[bad_handshake]\nthreshold = 3\nwindow_secs = 60\n[illegal_fqdn]\nthreshold = 3\nwindow_secs = 60\n[ja4]\nthreshold = 3\nwindow_secs = 60\n[allowed_fqdn.\"sub.example.org:{dial_port}\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
        );
        let cfg = crate::config::parse_config_document(&cfg_doc).expect("valid non-443 config");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let mut mismatch = connect(port);
            mismatch
                .write_all(b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n")
                .expect("443 head");
            pump_until_client_ready(
                serving,
                &mismatch,
                "the 403 body for the port-mismatched pair",
            );
            let mb = read_until(&mut mismatch, b"\r\n\r\n");
            assert!(
                mb.starts_with(b"HTTP/1.1 403"),
                "the :443 CONNECT must be rejected by pair-authorization, got {mb:?}"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_any_illegal(AnyIllegalCause::HostNotAllowlisted),
                1,
                "the port-mismatched CONNECT counts one HostNotAllowlisted fact"
            );

            let mut entry = connect(port);
            entry
                .write_all(
                    format!("CONNECT sub.example.org:{dial_port} HTTP/1.1\r\n\r\n").as_bytes(),
                )
                .expect("entry head");
            pump_until_client_ready(serving, &entry, "the 502 body for the entry-port pair");
            let eb = read_until(&mut entry, b"\r\n\r\n");
            assert!(
                eb.starts_with(b"HTTP/1.1 502 Bad Gateway"),
                "the pair-authorized CONNECT against an unpopulated cache must 502, got {eb:?}"
            );
            assert!(
                eb.windows(b"no resolved addresses".len())
                    .any(|w| w == b"no resolved addresses"),
                "the 502 must be NoResolvedAddresses, not a refusal of the pair, got {eb:?}"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_any_illegal(AnyIllegalCause::HostNotAllowlisted),
                1,
                "the entry-port CONNECT passes pair-authorization and must not add a fact"
            );

            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ws = &mut serving.slots[0];
            ws.approved = Some(approved);
            ws.approved_port = dial_port;
            ws.stage = SlotStage::Dialing;
            serving
                .dial(
                    0,
                    crate::eligibility::NumericAddr::V4([127, 0, 0, 1].into()),
                )
                .expect("loopback dial");
            let _origin_stream = origin.accept().expect("accept origin side").0;
            let ws = &serving.slots[0];
            assert_eq!(
                ws.approved_port, dial_port,
                "the dial must target the entry port, not the 443 default"
            );
            assert!(
                ws.stage == SlotStage::Dialing,
                "the dialed slot must still hold Dialing"
            );
            serving.close_slot(0);
            let ws = &serving.slots[0];
            assert!(
                ws.stage == SlotStage::Idle,
                "close_slot must idle the workspace"
            );
            assert_eq!(
                ws.approved_port, 443,
                "close_slot must reset approved_port to the 443 default"
            );
            assert!(
                ws.approved.is_none(),
                "close_slot must clear the approved hostname"
            );
        });
    }

    fn admit_member_client(
        serving: &mut ServingLoop,
        port: u16,
        member: crate::eligibility::NumericAddr,
    ) -> TcpStream {
        serving
            .storage_mut()
            .publish_test_addr(0, member, Family::A);
        let client = connect(port);
        pump_until(
            serving,
            "the connected client to be accepted into slot 0 before the manual state is set",
            |serving| serving.slots[0].handle.is_some(),
        );
        client
    }

    fn arm_denied_loopback_dial(
        serving: &mut ServingLoop,
        dial_port: u16,
        member: crate::eligibility::NumericAddr,
    ) -> crate::eligibility::NumericAddr {
        let head = format!("CONNECT sub.example.org:{dial_port} HTTP/1.1\r\n\r\n");
        serving.slots[0]
            .parser
            .feed(head.as_bytes())
            .expect("valid head");
        serving.slots[0].approved =
            Some(ApprovedHostname::normalize(b"sub.example.org").expect("norm"));
        serving.slots[0].approved_port = dial_port;
        serving.slots[0].stage = SlotStage::Dialing;
        let req = serving.slots[0]
            .parser
            .result()
            .copied()
            .expect("parsed request")
            .expect("valid connect");
        let resolved = serving.storage().resolve_request(&req);
        let loopback = crate::eligibility::NumericAddr::V4([127, 0, 0, 1].into());
        let now = std::time::Instant::now();
        assert_eq!(
            resolved.dial_admits(member, now),
            Ok(true),
            "the eligible public binding must admit: the member context is present"
        );
        assert_eq!(
            resolved.dial_admits(loopback, now),
            Ok(false),
            "the loopback target must be inadmissible"
        );
        loopback
    }

    #[test]
    fn fresh_dial_admission_denies_loopback_before_any_upstream_socket() {
        let listener = StdListener::bind("127.0.0.1:0").expect("origin bind");
        let dial_port = listener.local_addr().expect("origin addr").port();
        let port = ephemeral_port();
        let cfg = config_pair(port, dial_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            let member = crate::eligibility::NumericAddr::V4([8, 8, 8, 8].into());
            let mut client = admit_member_client(serving, port, member);
            let loopback = arm_denied_loopback_dial(serving, dial_port, member);
            serving.dial_checked(0, loopback).expect("checked dial");
            assert!(
                serving.slots[0].upstream.is_none(),
                "the fresh guard must deny the loopback dial before any upstream socket"
            );
            pump_until_client_ready(serving, &client, "the NoResolvedAddresses refusal head");
            client.set_nonblocking(true).expect("nonblocking reader");
            let read_start = std::time::Instant::now();
            let mut buf = [0u8; 64];
            let mut body = Vec::new();
            loop {
                match client.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        body.extend_from_slice(&buf[..n]);
                        if body.windows(b"\r\n\r\n".len()).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            read_start.elapsed() < std::time::Duration::from_secs(5),
                            "the NoResolvedAddresses refusal head never became readable"
                        );
                        std::thread::yield_now();
                    }
                    Err(err) => panic!("read the NoResolvedAddresses refusal: {err}"),
                }
            }
            assert!(
                body.starts_with(b"HTTP/1.1 502"),
                "the denial must be a 502 refusal, got {body:?}"
            );
            assert!(
                body.windows(b"no resolved addresses".len())
                    .any(|w| w == b"no resolved addresses"),
                "the 502 must be NoResolvedAddresses — a DialFailed or silent drop must not pass, got {body:?}"
            );
        });
    }

    #[test]
    fn dialing_error_readiness_redecides_with_exactly_one_recorded_attempt() {
        use crate::inspection::connect::ConnectParseStep;
        use crate::runtime::tunnel::MAX_UPSTREAM_ATTEMPTS;

        let cfg = config(1).with_kernel_assigned_test_listener();
        with_serving_stack_cfg(0, cfg, |serving| {
            let no_binding = b"no resolved addresses\n".as_slice();
            let exhausted = b"upstream connection failed\n".as_slice();
            let port = serving
                .listener
                .as_ref()
                .expect("attached listener")
                .local_addr()
                .expect("assigned listener address")
                .port();
            for (prior_failures, expected_body) in [
                (0, no_binding),
                (MAX_UPSTREAM_ATTEMPTS - 2, no_binding),
                (MAX_UPSTREAM_ATTEMPTS - 1, exhausted),
            ] {
                let mut client = admit_retry_loop_client(serving, port);
                let head = b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n";
                let slot = &mut serving.slots[0];
                assert!(
                    matches!(
                        slot.parser.feed(head),
                        Ok(ConnectParseStep::Complete { .. })
                    ),
                    "the admitted client's CONNECT head must be complete"
                );
                slot.approved = ApprovedHostname::normalize(b"sub.example.org");
                slot.approved_port = 443;
                slot.gate.on_connect_head(head.len());
                slot.gate.on_authorized();
                slot.stage = SlotStage::Dialing;
                slot.connect_family = Some(Family::A);
                let handle = slot.handle.take().expect("admitted slot handle");
                for _ in 0..prior_failures {
                    serving
                        .storage_mut()
                        .record_attempt(&handle, Family::A)
                        .expect("seed a prior failed A attempt");
                }
                serving.slots[0].handle = Some(handle);

                let token = upstream_token(serving.slots[0].slot_gen, 0);
                serving
                    .dispatch_readiness(
                        token,
                        Readiness {
                            error: true,
                            ..Readiness::none()
                        },
                    )
                    .expect("dispatch synthetic upstream error readiness");
                pump_until_client_ready(serving, &client, "the pre-200 502 refusal body");
                let response = read_all(&mut client);
                assert!(
                    response.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"),
                    "{prior_failures} prior failures must end in a pre-200 502, got {response:?}"
                );
                let head_end = response
                    .windows(4)
                    .position(|bytes| bytes == b"\r\n\r\n")
                    .expect("complete refusal head");
                assert_eq!(
                    &response[head_end + 4..],
                    expected_body,
                    "{prior_failures} prior failures must consume exactly one attempt before re-decision"
                );
                assert_eq!(
                    serving.storage().occupied(),
                    0,
                    "the refused slot must be released back to the pool"
                );
            }
        });
    }

    #[test]
    /// `TCP_NODELAY` must be enabled on the upstream socket inside the production
    /// dial, before the socket is stored into the slot, so storm sessions never
    /// stall on the Linux delayed-ACK/Nagle first-segment window (e2-micro
    /// confound fix 1). The option is sender-side, so the honest assertion reads it
    /// back off the proxy's own upstream fd.
    fn dial_sets_tcp_nodelay_on_the_upstream_socket() {
        use crate::eligibility::NumericAddr;
        use std::net::Ipv4Addr;
        use std::os::fd::AsRawFd;
        let port = ephemeral_port();
        let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
        let upstream_port = origin.local_addr().expect("origin addr").port();
        let cfg = config_pair(port, upstream_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            let _client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ws = &mut serving.slots[0];
            ws.approved = Some(approved);
            ws.approved_port = upstream_port;
            ws.stage = SlotStage::Dialing;
            serving
                .dial(0, NumericAddr::V4(Ipv4Addr::from([127, 0, 0, 1])))
                .expect("loopback upstream dial");
            let upstream = serving.slots[0]
                .upstream
                .as_ref()
                .expect("the dialed slot must hold its upstream socket");
            let mut nodelay: libc::c_int = 0;
            let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                .expect("an int-sized TCP option length fits socklen_t");
            // SAFETY: `getsockopt` requires a valid open socket fd (the dialed
            // upstream socket) and a writable buffer of at least `len` bytes;
            // both hold for the `nodelay` int for the duration of the call.
            let rc = unsafe {
                libc::getsockopt(
                    upstream.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_NODELAY,
                    (&mut nodelay as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt(IPPROTO_TCP, TCP_NODELAY) must succeed");
            assert_ne!(
                nodelay, 0,
                "the upstream socket must have TCP_NODELAY enabled after the production dial \
             (Linux returns 1; macOS returns the option size 4 — both nonzero mean enabled)"
            );
            let _origin_stream = origin.accept().expect("accept origin side").0;
        });
    }

    fn record_alternation_round(
        serving: &mut ServingLoop,
        handle: &SlotIndex,
        family: Family,
    ) -> Family {
        let seen = serving.slots[0]
            .connect_family
            .expect("a live dial must carry its family");
        serving
            .storage_mut()
            .record_attempt(handle, family)
            .expect("record the failed establishment into the slot ledger");
        seen
    }

    fn assert_alternation_exhausted(seen: &[Family], body: &[u8], serving: &ServingLoop) {
        assert!(
            body.starts_with(b"HTTP/1.1 502 Bad Gateway"),
            "the exhausted budget must refuse a pre-200 502, got {body:?}"
        );
        assert!(
            body.windows(b"upstream connection failed".len())
                .any(|w| w == b"upstream connection failed"),
            "the budget-exhausted refusal must pin the DialFailed body, got {body:?}"
        );
        assert_eq!(
            seen,
            vec![Family::A, Family::Aaaa, Family::A, Family::Aaaa],
            "the four real dials must alternate A then the other family across the budget"
        );
        assert_eq!(
            serving.storage().occupied(),
            0,
            "the exhausted slot must be released back to the pool"
        );
    }

    #[test]
    /// The complete retry loop over four real dials, end to end, against live
    /// loopback listeners on `upstream_port` (the upstream-facing machine). Each
    /// round real-dials the listener for the round's family, and the test accepts
    /// that origin side immediately — bounded and nonblocking — to prove the dial
    /// genuinely reached the network; a failed establishment is then recorded into
    /// the slot ledger exactly where the retry seam would do so. Families alternate
    /// A, Aaaa, A, Aaaa across the budget as the worker's selection flips; the
    /// budget-exhausted seam then resolves to the fixed "upstream connection
    /// failed" 502 refusal and releases the seat. The family per round is chosen by
    /// the harness because destination eligibility excludes loopback
    /// from cache selection, so a hermetic served seam cannot select these
    /// addresses itself.
    fn full_family_alternation_retry_loop_exhausts_at_four_real_dials() {
        use crate::inspection::connect::ConnectParseStep;
        let port = ephemeral_port();
        let upstream_port = ephemeral_port();
        let (v4, v6) = live_dual_stack_listeners(upstream_port);
        let cfg = config_pair(port, upstream_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            let mut client = admit_retry_loop_client(serving, port);
            assert_eq!(
                serving.storage().occupied(),
                1,
                "the connecting client must be admitted"
            );
            let head = format!("CONNECT sub.example.org:{upstream_port} HTTP/1.1\r\n\r\n");
            match serving.slots[0]
                .parser
                .feed(head.as_bytes())
                .expect("head feed")
            {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("head should parse to completion"),
            }
            let handle = enter_retry_seam_dialing(serving, upstream_port);
            let plan = retry_plan(&v4, &v6);
            let mut seen = Vec::new();
            for (family, addr, listener) in plan {
                serving
                    .dial(0, addr)
                    .expect("the dial must initiate toward the live listener");
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    match listener.accept() {
                        Ok((_origin, _)) => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                Instant::now() < deadline,
                                "the real dial must reach this origin within the window"
                            );
                            std::thread::yield_now();
                        }
                        Err(e) => panic!("accepting the real dial: {e:?}"),
                    }
                }
                seen.push(record_alternation_round(serving, &handle, family));
            }
            exhaust_retry_seam(serving, handle);
            let body = read_all(&mut client);
            assert_alternation_exhausted(&seen, &body, serving);
        });
    }

    fn live_dual_stack_listeners(port: u16) -> (StdListener, StdListener) {
        use std::net::Ipv6Addr;
        let v4 = StdListener::bind(SocketAddr::new(IpAddr::V4([127, 0, 0, 1].into()), port))
            .expect("live v4 listener");
        v4.set_nonblocking(true).expect("v4 nonblocking");
        let v6 = StdListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port))
            .expect("live v6 listener");
        v6.set_nonblocking(true).expect("v6 nonblocking");
        (v4, v6)
    }

    fn retry_plan<'a>(
        v4: &'a StdListener,
        v6: &'a StdListener,
    ) -> [(Family, NumericAddr, &'a StdListener); 4] {
        use std::net::{Ipv4Addr, Ipv6Addr};
        [
            (
                Family::A,
                NumericAddr::V4(Ipv4Addr::from([127, 0, 0, 1])),
                v4,
            ),
            (Family::Aaaa, NumericAddr::V6(Ipv6Addr::LOCALHOST), v6),
            (
                Family::A,
                NumericAddr::V4(Ipv4Addr::from([127, 0, 0, 1])),
                v4,
            ),
            (Family::Aaaa, NumericAddr::V6(Ipv6Addr::LOCALHOST), v6),
        ]
    }

    fn admit_retry_loop_client(serving: &mut ServingLoop, port: u16) -> TcpStream {
        let client = connect(port);
        pump_until_admitted(serving, "the connecting client must be admitted");
        client
    }

    #[cfg(all(test, feature = "alloc-witness"))]
    fn admitted_retry_seam_serving(port: u16, upstream_port: u16) -> (ServingLoop, TcpStream) {
        let cfg = config_pair(port, upstream_port);
        let mut serving = serve_on_cfg(port, &cfg);
        let client = admit_retry_loop_client(&mut serving, port);
        assert_eq!(
            serving.storage().occupied(),
            1,
            "the connecting client must be admitted"
        );
        (serving, client)
    }

    fn enter_retry_seam_dialing(serving: &mut ServingLoop, upstream_port: u16) -> SlotIndex {
        serving.slots[0].approved = ApprovedHostname::normalize(b"sub.example.org");
        serving.slots[0].approved_port = upstream_port;
        serving.slots[0].gate.on_authorized();
        serving.slots[0].stage = SlotStage::Dialing;
        serving.slots[0]
            .handle
            .take()
            .expect("admitted slot handle")
    }

    #[cfg(all(test, feature = "alloc-witness"))]
    fn record_dial_round(
        serving: &mut ServingLoop,
        handle: &SlotIndex,
        family: Family,
    ) -> Option<Family> {
        let seen = serving.slots[0].connect_family;
        serving
            .storage_mut()
            .record_attempt(handle, family)
            .expect("record the failed establishment into the slot ledger");
        seen
    }

    fn exhaust_retry_seam(serving: &mut ServingLoop, handle: SlotIndex) {
        serving.slots[0].handle = Some(handle);
        serving
            .fail_current_attempt(0)
            .expect("the exhausted budget resolves to the refusal");
        pump_until_seats(serving, 0, "the exhausted retry budget to release the seat");
    }

    #[cfg(all(test, feature = "alloc-witness"))]
    fn assert_retry_seam_exhausted(
        seen: [Option<Family>; crate::runtime::tunnel::MAX_UPSTREAM_ATTEMPTS],
        body: &[u8],
        serving: &ServingLoop,
    ) {
        use crate::dns::cache::Family;
        assert_eq!(
            seen,
            [
                Some(Family::A),
                Some(Family::Aaaa),
                Some(Family::A),
                Some(Family::Aaaa),
            ],
            "the four real dials must alternate A then the other family across the budget"
        );
        assert!(
            body.starts_with(b"HTTP/1.1 502 Bad Gateway"),
            "the budget-exhausted seam must refuse a pre-200 502, got {body:?}"
        );
        assert_eq!(
            serving.storage().occupied(),
            0,
            "the exhausted slot must be released back to the pool"
        );
    }

    #[cfg(all(test, feature = "alloc-witness"))]
    #[test]
    /// The complete retry seam — real dial → record of the failed establishment →
    /// re-attempt across the four real dials of the family-alternation budget,
    /// ending in the `CandidatesExhausted` refusal and the seat release — must
    /// complete inside the `Phase::Serving` witness with zero post-boot heap
    /// allocation. Families are chosen per round by the harness because
    /// destination eligibility excludes loopback from cache
    /// selection, so a hermetic served seam cannot select these addresses itself.
    fn full_retry_seam_records_redecides_and_redials_with_zero_allocations() {
        enforcement_witness_thread(|| {
            use crate::inspection::connect::ConnectParseStep;
            let port = ephemeral_port();
            let upstream_port = ephemeral_port();
            let (v4, v6) = live_dual_stack_listeners(upstream_port);
            let (mut serving, mut client) = admitted_retry_seam_serving(port, upstream_port);
            let head = format!("CONNECT sub.example.org:{upstream_port} HTTP/1.1\r\n\r\n");
            match serving.slots[0]
                .parser
                .feed(head.as_bytes())
                .expect("head feed")
            {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("head should parse to completion"),
            }
            let handle = enter_retry_seam_dialing(&mut serving, upstream_port);
            let plan = retry_plan(&v4, &v6);
            let mut seen = [None; crate::runtime::tunnel::MAX_UPSTREAM_ATTEMPTS];
            let ((), counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
                for (round, (family, addr, listener)) in plan.into_iter().enumerate() {
                    serving
                        .dial(0, addr)
                        .expect("the dial must initiate toward the live listener");
                    let deadline = Instant::now() + Duration::from_secs(2);
                    loop {
                        match listener.accept() {
                            Ok((_origin, _)) => break,
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                assert!(
                                    Instant::now() < deadline,
                                    "the real dial must reach this origin within the window"
                                );
                                std::thread::yield_now();
                            }
                            Err(e) => panic!("accepting the real dial: {e:?}"),
                        }
                    }
                    seen[round] = record_dial_round(&mut serving, &handle, family);
                }
                exhaust_retry_seam(&mut serving, handle);
            });
            assert!(
                counts.all_zero(),
                "the full retry seam must allocate/deallocate nothing: {counts:?}"
            );
            let body = read_all(&mut client);
            assert_retry_seam_exhausted(seen, &body, &serving);
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_nonlistener_refusal_redecides_before_deadline() {
        const EXPECTED: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 22\r\n\r\nno resolved addresses\n";
        let listener = StdListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("witness listener");
        let anchor = listener.local_addr().unwrap();
        let budget = Duration::from_secs(1);
        let mut c = TcpStream::connect_timeout(&anchor, budget).expect("witness client");
        listener.set_nonblocking(true).unwrap();
        let (mut peer, accepted) = listener.accept().expect("witness peer");
        let target = c.local_addr().unwrap();
        assert_eq!(accepted, target);
        assert_ne!(target, anchor);
        assert_eq!(target.ip(), anchor.ip());
        let mut qualify = move |pulse: &[u8; 1]| {
            assert_eq!(listener.local_addr().unwrap(), anchor);
            for (stream, local, remote) in [(&c, target, anchor), (&peer, anchor, target)] {
                assert_eq!(stream.local_addr().unwrap(), local);
                assert_eq!(stream.peer_addr().unwrap(), remote);
                stream.set_read_timeout(Some(budget)).unwrap();
                stream.set_write_timeout(Some(budget)).unwrap();
            }
            let mut echo = [0];
            c.write_all(pulse).unwrap();
            peer.read_exact(&mut echo).unwrap();
            peer.write_all(&echo).unwrap();
            c.read_exact(&mut echo).unwrap();
            assert_eq!(&echo, pulse);
            let bind = StdListener::bind(target).expect_err("competing listener must not bind P");
            assert_eq!(bind.kind(), io::ErrorKind::AddrInUse);
            let refusal = TcpStream::connect_timeout(&target, budget)
                .expect_err("independent probe must not connect to P");
            let expected = (io::ErrorKind::ConnectionRefused, Some(libc::ECONNREFUSED));
            assert_eq!((refusal.kind(), refusal.raw_os_error()), expected);
            eprintln!("qualified P={target}, L={anchor}: bind={bind:?}, probe={refusal:?}");
        };
        let cfg = config_pair(1, target.port()).with_kernel_assigned_test_listener();
        with_serving_stack_cfg(0, cfg, move |serving| {
            qualify(b"a");
            let entry = serving.listener.as_ref().unwrap().local_addr().unwrap();
            assert_ne!(entry, target);
            let mut client = TcpStream::connect_timeout(&entry, budget).expect("setup client");
            pump_until_admitted(serving, "real setup client");
            let head = format!("CONNECT sub.example.org:{} HTTP/1.1\r\n\r\n", target.port());
            let slot = &mut serving.slots[0];
            assert_eq!(
                slot.client.as_ref().unwrap().peer_addr().unwrap(),
                client.local_addr().unwrap()
            );
            slot.parser.feed(head.as_bytes()).expect("head feed");
            assert!(slot.parser.result().expect("complete head").is_ok());
            slot.gate.on_connect_head(head.len());
            let handle = enter_retry_seam_dialing(serving, target.port());
            let setup = serving
                .storage()
                .setup_deadline(&handle)
                .expect("admitted setup deadline");
            serving.slots[0].handle = Some(handle);
            serving
                .dial(0, NumericAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("real nonblocking dial");
            let slot = &serving.slots[0];
            assert!(slot.stage == SlotStage::Dialing && slot.upstream.is_some());
            let attempt = slot.connect_deadline.expect("original connect deadline");
            assert!(attempt.limit() <= setup.limit());
            pump_until(serving, "refusal and seat release", |serving| {
                assert!(
                    !attempt.is_expired(Instant::now()),
                    "failure must precede expiry"
                );
                serving.storage().occupied() == 0
            });
            let mut response = [0; EXPECTED.len()];
            client.set_read_timeout(Some(budget)).unwrap();
            client.read_exact(&mut response).expect("complete 502");
            assert_eq!(response.as_slice(), EXPECTED);
            assert_eq!(client.read(&mut [0]).expect("refusal EOF"), 0);
            assert!(serving.slots[0].handle.is_none());
            assert!(
                !attempt.is_expired(Instant::now()),
                "complete response before expiry"
            );
            eprintln!("502 and released seat before {attempt:?}, setup deadline {setup:?}");
            qualify(b"z");
        });
    }

    #[test]
    /// A closed upstream port for all four A bindings consumes the full slot
    /// attempt budget through the real run loop and pins the "upstream connection
    /// failed" wire body once `CandidatesExhausted` resolves.
    fn closed_dial_exhausts_the_full_attempt_budget_to_502_upstream_failed() {
        use crate::dns::cache::Family;
        use crate::eligibility::NumericAddr;
        use crate::inspection::connect::ConnectParseStep;
        use std::net::Ipv4Addr;
        let port = ephemeral_port();
        let upstream_port = ephemeral_port();
        let cfg = config_pair(port, upstream_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            let mut client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");
            let head = format!("CONNECT sub.example.org:{upstream_port} HTTP/1.1\r\n\r\n");
            match serving.slots[0]
                .parser
                .feed(head.as_bytes())
                .expect("head feed")
            {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("head should parse to completion"),
            }
            serving.slots[0].approved = ApprovedHostname::normalize(b"sub.example.org");
            serving.slots[0].approved_port = upstream_port;
            serving.slots[0].gate.on_authorized();
            serving.slots[0].stage = SlotStage::Dialing;
            serving.slots[0].connect_family = Some(Family::A);
            let handle = serving.slots[0].handle.take().expect("admitted handle");
            for _ in 0..3 {
                serving
                    .storage_mut()
                    .record_attempt(&handle, Family::A)
                    .expect("record earlier A attempt");
            }
            serving.slots[0].handle = Some(handle);
            serving
                .dial(0, NumericAddr::V4(Ipv4Addr::from([127, 0, 0, 1])))
                .expect("dial");
            pump_until_client_ready(serving, &client, "the pre-200 502 refusal body");
            let body = read_all(&mut client);
            assert!(
                body.starts_with(b"HTTP/1.1 502 Bad Gateway"),
                "the exhausted budget must refuse a pre-200 502, got {body:?}"
            );
            assert!(
                body.windows(b"upstream connection failed".len())
                    .any(|w| w == b"upstream connection failed"),
                "the budget-exhausted refusal must pin the DialFailed body, got {body:?}"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the refused slot must be released back to the pool"
            );
        });
    }

    #[test]
    /// A successful dial re-anchors a fresh clipped per-attempt connect deadline
    /// at initiation (I26): after `run_decision` dials a live origin the workspace
    /// holds the dialing family and a deadline freshly clipped from the setup
    /// deadline, never a carried-over expired one.
    fn dial_re_anchors_a_fresh_connect_deadline_at_initiation() {
        use crate::dns::cache::Family;
        use crate::eligibility::NumericAddr;
        use std::net::Ipv4Addr;
        let port = ephemeral_port();
        let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
        let origin_port = origin.local_addr().expect("origin addr").port();
        let cfg = config_pair(port, origin_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            let mut client = connect(port);
            pump_until_admitted(
                serving,
                "the connecting client must be admitted and dialing",
            );
            let handle = serving.slots[0].handle.as_ref().expect("admitted handle");
            let setup = serving
                .storage()
                .setup_deadline(handle)
                .expect("setup deadline");
            serving.slots[0].approved = ApprovedHostname::normalize(b"sub.example.org");
            serving.slots[0].approved_port = origin_port;
            serving.slots[0].gate.on_authorized();
            serving.slots[0].stage = SlotStage::Dialing;
            serving.slots[0].connect_family = Some(Family::A);
            serving.slots[0].connect_deadline =
                Some(crate::runtime::tunnel::Deadline::connect_attempt(
                    Instant::now() - Duration::from_secs(3),
                    setup,
                ));
            let dial_start = Instant::now();
            serving
                .dial(0, NumericAddr::V4(Ipv4Addr::from([127, 0, 0, 1])))
                .expect("dial the live origin");
            let ws = &serving.slots[0];
            assert_eq!(
                ws.connect_family,
                Some(Family::A),
                "the dialing slot must carry the decided family"
            );
            let deadline = ws.connect_deadline.expect("dial re-anchored deadline");
            assert!(
                deadline.limit()
                    >= dial_start
                        + Duration::from_secs(crate::runtime::tunnel::CONNECT_DEADLINE_SECS),
                "the re-anchored deadline must run the full {} s from dial initiation, got {:?}",
                crate::runtime::tunnel::CONNECT_DEADLINE_SECS,
                deadline.limit()
            );
            let _origin_stream = origin.accept().expect("accept origin side").0;
            pump_until_client_ready(serving, &client, "the response head");
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 200"),
                "a live origin must complete the successful CONNECT, got {body:?}"
            );
            serving.close_slot(0);
        });
    }

    #[test]
    /// An expired per-attempt connect deadline while a slot is still Dialing must
    /// record one retry and re-decide, via `expire_sweep`, rather than sit frozen
    /// on the stalled attempt (M1/I26 enforcement).
    fn expired_connect_deadline_while_dialing_records_a_retry_through_expire_sweep() {
        use crate::dns::cache::Family;
        use crate::eligibility::NumericAddr;
        use crate::inspection::connect::ConnectParseStep;
        use std::net::Ipv4Addr;
        let port = ephemeral_port();
        let upstream_port = ephemeral_port();
        let cfg = config_pair(port, upstream_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            serving.storage_mut().publish_test_addr(
                0,
                NumericAddr::V4(Ipv4Addr::from([127, 0, 0, 1])),
                Family::A,
            );
            let mut client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");
            let head = format!("CONNECT sub.example.org:{upstream_port} HTTP/1.1\r\n\r\n");
            match serving.slots[0]
                .parser
                .feed(head.as_bytes())
                .expect("head feed")
            {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("head should parse to completion"),
            }
            let handle = serving.slots[0].handle.as_ref().expect("admitted handle");
            let setup = serving
                .storage()
                .setup_deadline(handle)
                .expect("setup deadline");
            serving.slots[0].approved = ApprovedHostname::normalize(b"sub.example.org");
            serving.slots[0].approved_port = upstream_port;
            serving.slots[0].stage = SlotStage::Dialing;
            serving.slots[0].connect_family = Some(Family::A);
            serving.slots[0].connect_deadline =
                Some(crate::runtime::tunnel::Deadline::connect_attempt(
                    Instant::now() - Duration::from_secs(3),
                    setup,
                ));
            serving.expire_sweep(Instant::now());
            pump_until_seats(
                serving,
                0,
                "the expired-dial retry must re-decide to NoBinding and release the seat",
            );
            let body = read_all(&mut client);
            assert!(
                body.starts_with(b"HTTP/1.1 502 Bad Gateway"),
                "the expired-dial retry must end in a pre-200 502, got {body:?}"
            );
        });
    }

    #[cfg(all(test, feature = "alloc-witness"))]
    #[test]
    /// The expired per-attempt connect deadline on a Dialing slot, driven through
    /// `expire_sweep` → `note_expired_dial` → `fail_current_attempt` → retry
    /// re-decision into the `NoBinding` refusal and seat release, must complete
    /// inside the `Phase::Serving` witness with zero post-boot heap allocation
    /// (M1/I26 enforcement, ov2g closure): every branch of the retry/deadline seam
    /// is now alloc-witness-covered.
    fn expire_sweep_dialing_expired_seam_records_retry_with_zero_allocations() {
        enforcement_witness_thread(|| {
            use crate::dns::cache::Family;
            use crate::eligibility::NumericAddr;
            use crate::inspection::connect::ConnectParseStep;
            use std::net::Ipv4Addr;
            let port = ephemeral_port();
            let upstream_port = ephemeral_port();
            let cfg = config_pair(port, upstream_port);
            let mut serving = serve_on_cfg(port, &cfg);
            serving.storage_mut().publish_test_addr(
                0,
                NumericAddr::V4(Ipv4Addr::from([127, 0, 0, 1])),
                Family::A,
            );
            let mut client = connect(port);
            pump(&mut serving, 10);
            assert_eq!(
                serving.storage().occupied(),
                1,
                "the connecting client must be admitted"
            );
            let head = format!("CONNECT sub.example.org:{upstream_port} HTTP/1.1\r\n\r\n");
            match serving.slots[0]
                .parser
                .feed(head.as_bytes())
                .expect("head feed")
            {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("head should parse to completion"),
            }
            let handle = serving.slots[0].handle.as_ref().expect("admitted handle");
            let setup = serving
                .storage()
                .setup_deadline(handle)
                .expect("setup deadline");
            serving.slots[0].approved = ApprovedHostname::normalize(b"sub.example.org");
            serving.slots[0].approved_port = upstream_port;
            serving.slots[0].stage = SlotStage::Dialing;
            serving.slots[0].connect_family = Some(Family::A);
            serving.slots[0].connect_deadline =
                Some(crate::runtime::tunnel::Deadline::connect_attempt(
                    Instant::now() - Duration::from_secs(3),
                    setup,
                ));
            let ((), counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
                serving.expire_sweep(Instant::now());
                pump(&mut serving, 10);
            });
            assert!(
                counts.all_zero(),
                "the expire_sweep dialing-expired retry seam must allocate/deallocate nothing: {counts:?}"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the expired-dial retry must re-decide to NoBinding and release the seat"
            );
            let body = read_all(&mut client);
            assert!(
                body.starts_with(b"HTTP/1.1 502 Bad Gateway"),
                "the expired-dial retry must end in a pre-200 502, got {body:?}"
            );
        });
    }

    #[test]
    /// A `Dialing` slot whose per-attempt connect deadline already elapsed must
    /// be failed/refused when its writable readiness reports `Connected`, never
    /// advanced to `SendingConnected`/`Relay`: the deadline keeps its authority
    /// at the transition that would otherwise admit the connection.
    fn expired_connect_deadline_refuses_at_connected_writable() {
        use crate::runtime::tunnel::Deadline;

        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let origin = StdListener::bind("127.0.0.1:0").expect("origin bind");
            let origin_addr = origin.local_addr().expect("origin addr");
            let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
            let _origin_stream = origin.accept().expect("accept origin side").0;
            wait_upstream_connected(&up);

            let _client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");

            let index = 0;
            let head_len = b"CONNECT sub.example.org:443 HTTP/1.1\r\n\r\n".len();
            let now = Instant::now();
            {
                let ws = &mut serving.slots[index];
                ws.approved = ApprovedHostname::normalize(b"sub.example.org");
                ws.gate.on_connect_head(head_len);
                ws.gate.on_authorized();
                ws.stage = SlotStage::Dialing;
                ws.upstream = Some(up);
                // Anchored 3 s ago: the 2 s attempt window elapsed 1 s before
                // this readiness edge reports Connected.
                ws.connect_deadline = Some(Deadline::connect_attempt(
                    now - Duration::from_secs(3),
                    Deadline::setup(now),
                ));
            }

            let token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        writable: true,
                        ..Readiness::none()
                    },
                )
                .expect("connected writable event");

            let ws = &serving.slots[index];
            assert!(
                !matches!(
                    ws.stage,
                    SlotStage::SendingConnected
                        | SlotStage::ValidatingHello
                        | SlotStage::WritingHello
                        | SlotStage::Relay
                ),
                "an expired connect deadline must not be extended by a Connected writable edge"
            );
            assert!(
                ws.client.is_none(),
                "the tardy dial must never deliver a 200 or open a tunnel"
            );
            assert!(
                ws.upstream.is_none(),
                "the tardy dial's upstream socket must be dropped"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the expired attempt must be failed/refused and release its seat"
            );
        });
    }
}

mod relay {
    use super::*;

    fn assert_expired_relay_writes_closed(serving: &ServingLoop) {
        let mut survived = Vec::new();
        if serving.slots[0].stage == SlotStage::Relay {
            survived.push("client->upstream");
        }
        if serving.slots[1].stage == SlotStage::Relay {
            survived.push("upstream->client");
        }
        assert!(
            survived.is_empty(),
            "a relay write whose idle deadline already elapsed must close the slot instead of re-arming idle; survived: {survived:?}"
        );
        assert!(
            serving.slots[0].client.is_none() && serving.slots[0].upstream.is_none(),
            "the expired client->upstream write must close both ends"
        );
        assert!(
            serving.slots[1].client.is_none() && serving.slots[1].upstream.is_none(),
            "the expired upstream->client write must close both ends"
        );
    }

    #[test]
    /// An established relay write whose idle deadline already elapsed must close
    /// the slot instead of re-arming idle, in both directions: the idle bound is
    /// re-checked at the successful write that would otherwise extend it.
    fn expired_idle_deadline_closes_on_relay_write_instead_of_rearming() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (sink_stream, up) = sink_pair();
            sink_stream.set_nonblocking(true).expect("sink nonblocking");
            let (client, peer_stream) = relay_peer_pair();
            peer_stream.set_nonblocking(true).expect("peer nonblocking");

            let up_index = 0;
            {
                let ws = &mut serving.slots[up_index];
                ws.upstream = Some(up);
                ws.stage = SlotStage::Relay;
                ws.head_len = 4;
                ws.buf_base = 0;
                ws.buf_len = 20;
                ws.fwd = 4;
                ws.buf[..20].copy_from_slice(b"HEADHELLO!0123456789");
            }
            open_relay(serving, up_index);
            serving.register_upstream(up_index).expect("register up");
            serving.flush_client_upstream(up_index);
            assert!(
                serving.slots[up_index].stage == SlotStage::Relay,
                "the fixture must start from an established relay"
            );
            serving.slots[up_index].idle_deadline = Some(Instant::now() - Duration::from_millis(1));
            serving.append_client_bytes(up_index, b"FRESH");
            serving.flush_client_upstream(up_index);

            let down_index = 1;
            {
                let ws = &mut serving.slots[down_index];
                ws.client = Some(client);
                ws.stage = SlotStage::Relay;
                ws.head_len = 4;
                ws.down[..5].copy_from_slice(b"HELLO");
                ws.down_len = 5;
                ws.down_off = 0;
            }
            open_relay(serving, down_index);
            serving
                .register_client(down_index)
                .expect("register client");
            serving.slots[down_index].idle_deadline =
                Some(Instant::now() - Duration::from_millis(1));
            serving.flush_down(down_index);

            assert_expired_relay_writes_closed(serving);
        });
    }

    #[test]
    fn read_outcome_distinguishes_activity_from_retry_wait_and_failure() {
        use std::io::ErrorKind::{
            ConnectionReset, Interrupted, NotConnected, Unsupported, WouldBlock,
        };
        assert_eq!(classify_read(&Ok(7)), ReadOutcome::Activity(Activity::Data));
        assert_eq!(classify_read(&Ok(0)), ReadOutcome::Activity(Activity::Eof));
        assert_eq!(
            classify_read(&Err(io::Error::from(ConnectionReset))),
            ReadOutcome::Activity(Activity::Reset),
            "an actual connection-reset read is the only error classified as early reset"
        );
        assert_eq!(
            classify_read(&Err(io::Error::from(WouldBlock))),
            ReadOutcome::Wait,
            "WouldBlock/readiness is not activity"
        );
        assert_eq!(
            classify_read(&Err(io::Error::from(Interrupted))),
            ReadOutcome::Retry,
            "an interrupted read is retried, never reported as a remote reset"
        );
        assert_eq!(
            classify_read(&Err(io::Error::from(NotConnected))),
            ReadOutcome::Failed,
            "a not-yet-connected read is a setup failure, never silent waiting"
        );
        assert_eq!(
            classify_read(&Err(io::Error::from(Unsupported))),
            ReadOutcome::Failed,
            "an unknown non-reset failure keeps its identity; it is never labelled early reset"
        );
    }

    #[test]
    fn relay_pending_tail_then_fresh_bytes_preserve_order_and_count() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let sink_addr = sink.local_addr().expect("sink addr");
            let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
            let mut sink_stream = sink.accept().expect("accept sink side").0;
            let index = 0;
            let ws = &mut serving.slots[index];
            ws.upstream = Some(up);
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.buf_len = 20;
            ws.fwd = 4;
            ws.buf[..20].copy_from_slice(b"HEADHELLO!0123456789");
            ws.stage = SlotStage::Relay;
            ws.gate.on_connect_head(4);
            ws.gate.on_authorized();
            ws.gate.on_upstream_connected();
            ws.gate.on_response_ok();
            ws.gate.on_hello_validated(ValidatedHello::test_new(10));

            serving.flush_client_upstream(index);
            serving.append_client_bytes(index, b"FRESH");
            serving.flush_client_upstream(index);

            let mut got = Vec::new();
            let mut tmp = [0u8; 64];
            while got.len() < 21 {
                match sink_stream.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&tmp[..n]),
                }
            }
            assert_eq!(
                got,
                b"HELLO!0123456789FRESH".to_vec(),
                "pending tail then fresh bytes must reach the upstream in order, unduplicated"
            );
        });
    }

    fn stage_compaction_workspace(
        serving: &mut ServingLoop,
        up: mio::net::TcpStream,
    ) -> (usize, Option<usize>, Vec<u8>) {
        let markers = {
            let ws = &mut serving.slots[0];
            ws.upstream = Some(up);
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.fwd = 4;
            ws.stage = SlotStage::Relay;
            ws.gate.on_connect_head(4);
            ws.gate.on_authorized();
            ws.gate.on_upstream_connected();
            ws.gate.on_response_ok();
            ws.gate.on_hello_validated(ValidatedHello::test_new(10));
            ws.buf[..4].copy_from_slice(b"HEAD");
            ws.buf[4..10].copy_from_slice(b"HELLO!");
            let payload_start = 10usize;
            let payload = b"0123456789abcdef";
            let mut filled = payload_start;
            while filled + payload.len() <= HOLD_CAP - 3 {
                ws.buf[filled..filled + payload.len()].copy_from_slice(payload);
                filled += payload.len();
            }
            ws.buf_len = HOLD_CAP - 3;
            assert!(
                filled <= ws.buf_len,
                "padded payload must fit within the pre-fill workspace"
            );
            ws.buf[filled..ws.buf_len]
                .copy_from_slice(&test_offset_pattern(ws.buf_len - filled, 8));
            (
                ws.buf_base + ws.fwd - ws.head_len,
                ws.gate.hello_end(),
                ws.buf[ws.fwd..ws.buf_len].to_vec(),
            )
        };
        serving.register_upstream(0).expect("register up");
        markers
    }

    #[expect(
        clippy::large_stack_arrays,
        reason = "test staging buffer, not runtime path"
    )]
    fn drain_compacted_stream(
        serving: &mut ServingLoop,
        sink_stream: &mut TcpStream,
        expected_len: usize,
    ) -> Vec<u8> {
        let mut got = Vec::new();
        let mut tmp = [0u8; 65536];
        let deadline = Instant::now() + Duration::from_secs(3);
        while got.len() < expected_len {
            assert!(
                Instant::now() < deadline,
                "compacted stream never fully drained: got {} / {}",
                got.len(),
                expected_len
            );
            match sink_stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&tmp[..n]),
                Err(_) => {}
            }
            serving
                .run_once(Some(Duration::from_millis(1)))
                .expect("compaction-drain poll");
            match sink_stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&tmp[..n]),
                Err(_) => {}
            }
        }
        got
    }

    #[test]
    fn forced_compaction_preserves_absolute_cursor_and_retained_suffix() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (mut sink_stream, up) = sink_pair();
            sink_stream.set_nonblocking(true).expect("sink nonblocking");
            let index = 0;
            let (committed_before, hello_end_before, suffix_before) =
                stage_compaction_workspace(serving, up);

            serving.append_client_bytes(index, b"FRESH");

            let ws = &mut serving.slots[index];
            assert_eq!(
                ws.buf_base + ws.fwd - ws.head_len,
                committed_before,
                "compaction must preserve the absolute committed cursor (base + fwd - head_len)"
            );
            assert_eq!(
                ws.gate.hello_end(),
                hello_end_before,
                "the absolute hello end must not shift when the base moves"
            );
            assert_eq!(
                &ws.buf[0..suffix_before.len()][..],
                &suffix_before[..],
                "the retained suffix must be preserved byte-for-byte across compaction"
            );

            serving.flush_client_upstream(index);
            let expected_len = suffix_before.len() + 5;
            let got = drain_compacted_stream(serving, &mut sink_stream, expected_len);
            let mut expected = Vec::with_capacity(expected_len);
            expected.extend_from_slice(&suffix_before);
            expected.extend_from_slice(b"FRESH");
            assert_eq!(
                got, expected,
                "post-compaction delivery must match the pre-compaction suffix plus fresh bytes"
            );
        });
    }

    fn arm_relay_client_fin(serving: &mut ServingLoop) -> (TcpStream, TcpStream) {
        let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
        let sink_addr = sink.local_addr().expect("sink addr");
        let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
        let sink_stream = sink.accept().expect("accept sink side").0;

        let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
        let peer_addr = peer_l.local_addr().expect("peer addr");
        let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
        let mut peer_stream = peer_l.accept().expect("accept peer side").0;

        {
            let ws = &mut serving.slots[0];
            ws.upstream = Some(up);
            ws.client = Some(client);
            ws.stage = SlotStage::Relay;
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.buf_len = 10;
            ws.fwd = 4;
            ws.buf[..10].copy_from_slice(b"HEAD!ABCDE");
        }
        open_relay(serving, 0);
        serving.register_upstream(0).expect("register up");
        serving.register_client(0).expect("register client");
        let _ = peer_stream.set_read_timeout(Some(Duration::from_millis(50)));
        let _ = sink_stream.set_read_timeout(Some(Duration::from_millis(50)));

        peer_stream
            .write_all(b"Z")
            .expect("write final client byte");
        peer_stream
            .shutdown(std::net::Shutdown::Write)
            .expect("client fin");
        (sink_stream, peer_stream)
    }

    fn drain_pending_to_sink_eof(
        serving: &mut ServingLoop,
        sink_stream: &mut TcpStream,
    ) -> Vec<u8> {
        let mut pending = Vec::new();
        let mut tmp = [0u8; 64];
        let mut eof_seen = false;
        let fin_start = Instant::now();
        while !eof_seen {
            assert!(
                fin_start.elapsed() < Duration::from_secs(3),
                "pending drain/half-close never reached sink EOF"
            );
            match sink_stream.read(&mut tmp) {
                Ok(0) => eof_seen = true,
                Ok(n) => pending.extend_from_slice(&tmp[..n]),
                Err(_) => {
                    serving
                        .run_once(Some(Duration::from_millis(5)))
                        .expect("poll drain");
                    std::thread::yield_now();
                }
            }
        }
        pending
    }

    fn close_after_both_eof(serving: &mut ServingLoop, sink_stream: &mut TcpStream) {
        sink_stream.write_all(b"down!").expect("origin writes down");
        sink_stream
            .shutdown(std::net::Shutdown::Write)
            .expect("origin fin");
        let close_start = Instant::now();
        while serving.slots[0].stage != SlotStage::Idle {
            assert!(
                close_start.elapsed() < Duration::from_secs(3),
                "both-EOF drain never closed the slot"
            );
            serving
                .run_once(Some(Duration::from_millis(5)))
                .expect("poll drain2");
        }
    }

    fn read_down_bytes(peer_stream: &mut TcpStream) -> Vec<u8> {
        let mut down = Vec::new();
        let mut tmp = [0u8; 64];
        let down_start = Instant::now();
        while !down.ends_with(b"down!") {
            assert!(
                down_start.elapsed() < Duration::from_secs(2),
                "peer never received the down bytes"
            );
            match peer_stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => down.extend_from_slice(&tmp[..n]),
                Err(_) => std::thread::yield_now(),
            }
        }
        down
    }

    #[test]
    fn relay_client_fin_drains_pending_bytes_then_half_closes_and_releases() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (mut sink_stream, mut peer_stream) = arm_relay_client_fin(serving);

            let pending = drain_pending_to_sink_eof(serving, &mut sink_stream);
            assert_eq!(
                pending,
                b"!ABCDEZ".to_vec(),
                "a client FIN must conserve the accepted bytes through the half-close, not drop them"
            );
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Relay),
                "the reverse direction stays open after the client EOF"
            );
            assert!(
                serving.slots[0].client.is_some(),
                "a half-close must not fully drop the client socket"
            );

            close_after_both_eof(serving, &mut sink_stream);
            let down = read_down_bytes(&mut peer_stream);
            assert_eq!(
                down,
                b"down!".to_vec(),
                "origin bytes must reach the client intact across the drain"
            );
            assert!(
                serving.slots[0].client.is_none(),
                "both directions drained must drop the client exactly once"
            );
            assert!(
                serving.slots[0].upstream.is_none(),
                "both directions drained must drop the upstream exactly once"
            );
        });
    }

    #[test]
    fn sink_drain_of_client_upstream_resumes_paused_client_source() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let sink_addr = sink.local_addr().expect("sink addr");
            let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
            let mut sink_stream = sink.accept().expect("accept sink side").0;

            let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
            let peer_addr = peer_l.local_addr().expect("peer addr");
            let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
            let mut peer_stream = peer_l.accept().expect("accept peer side").0;

            let index = 0;
            {
                let ws = &mut serving.slots[index];
                ws.upstream = Some(up);
                ws.client = Some(client);
                ws.stage = SlotStage::Relay;
                ws.head_len = 4;
                ws.buf_base = 0;
                ws.buf_len = 6;
                ws.fwd = 4;
                ws.buf[..6].copy_from_slice(b"HEAD!A");
            }
            open_relay(serving, index);
            serving.register_upstream(index).expect("register up");
            serving.register_client(index).expect("register client");

            peer_stream.write_all(b"Z").expect("client byte pending");

            let mut tmp = [0u8; 64];
            let mut got = Vec::new();
            let start = Instant::now();
            let _ = sink_stream.set_read_timeout(Some(Duration::from_millis(50)));
            while got.len() < 3 {
                assert!(
                    start.elapsed() < Duration::from_secs(3),
                    "a paused client source was never resumed after the upstream sink drained"
                );
                serving
                    .upstream_writable(index)
                    .expect("drain + resume visit");
                if let Ok(n) = sink_stream.read(&mut tmp) {
                    got.extend_from_slice(&tmp[..n]);
                }
                std::thread::yield_now();
            }
            assert_eq!(
                got,
                b"!AZ".to_vec(),
                "an upstream sink drain must resume the paused client read without a new edge"
            );
        });
    }

    fn stage_retained_up_tail(
        serving: &mut ServingLoop,
        up: mio::net::TcpStream,
        client: mio::net::TcpStream,
    ) -> (Vec<u8>, Vec<u8>) {
        let index = 0;
        let prefix = test_offset_pattern(RETAINED_OFFSET, 11);
        let payload = test_offset_pattern(137, 17);
        {
            let ws = &mut serving.slots[index];
            ws.upstream = Some(up);
            ws.client = Some(client);
            ws.stage = SlotStage::Relay;
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.fwd = 0;
            ws.buf[..RETAINED_OFFSET].copy_from_slice(&prefix);
            ws.buf[RETAINED_OFFSET..CHUNK].fill(0xA5);
            ws.buf_len = RETAINED_OFFSET;
        }
        open_relay(serving, index);
        serving.register_upstream(index).expect("register up");
        serving.register_client(index).expect("register client");
        (prefix, payload)
    }

    fn collect_sink_bytes(sink_stream: &mut TcpStream, expected: usize) -> Vec<u8> {
        let mut got = Vec::new();
        let mut tmp = [0u8; 64];
        let deadline = Instant::now() + Duration::from_secs(2);
        while got.len() < expected && Instant::now() < deadline {
            match sink_stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&tmp[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
                Err(_) => break,
            }
        }
        got
    }

    #[test]
    fn up_socket_receive_appends_once_at_nonzero_retained_tail() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (mut sink_stream, up) = sink_pair();
            sink_stream.set_nonblocking(true).expect("sink nonblocking");
            let (client, mut peer_stream) = relay_peer_pair();
            let index = 0;
            let (prefix, payload) = stage_retained_up_tail(serving, up, client);

            peer_stream
                .write_all(&payload)
                .expect("write relay payload");
            await_relay_payload_readable(serving, index);

            serving.client_readable(index).expect("up read visit");

            let expected = RETAINED_OFFSET + payload.len();
            let got = collect_sink_bytes(&mut sink_stream, expected);
            assert_eq!(
                got.len(),
                expected,
                "the upstream sink must receive the retained prefix plus relay bytes, got {}",
                got.len()
            );
            let n = got.len() - RETAINED_OFFSET;
            assert!(
                (1..=payload.len()).contains(&n),
                "the retained up tail must advance by exactly the returned read count, got {n}"
            );
            let mut forwarded = prefix;
            forwarded.extend_from_slice(&payload[..n]);
            assert_eq!(
                got, forwarded,
                "the retained prefix then the freshly appended tail bytes must reach the \
             upstream sink in order, byte-exact, once"
            );

            let ws = &serving.slots[index];
            assert_eq!(
                ws.buf_base,
                RETAINED_OFFSET + n,
                "the relay cursor reset must fold the forwarded prefix and tail into buf_base"
            );
            assert_eq!(ws.buf_len, 0, "a fully-drained relay slab must be empty");
            assert_eq!(ws.fwd, 0, "a fully-drained relay slab must reset fwd to 0");
            assert_eq!(
                &ws.buf[..n],
                &payload[..n],
                "the freshly appended relay bytes must be re-based at buf[..n]"
            );
            assert_eq!(
                ws.buf[n.max(RETAINED_OFFSET)],
                0xA5,
                "the byte beyond the re-based read region must stay untouched"
            );
        });
    }

    #[test]
    fn down_socket_receive_appends_once_at_nonzero_retained_tail() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let origin_l = StdListener::bind("127.0.0.1:0").expect("origin bind");
            let origin_addr = origin_l.local_addr().expect("origin addr");
            let up = mio::net::TcpStream::connect(origin_addr).expect("upstream connect");
            let mut origin = origin_l.accept().expect("accept origin side").0;
            origin.set_nonblocking(true).expect("origin nonblocking");

            let index = 0;
            let prefix = test_offset_pattern(RETAINED_OFFSET, 23);
            let payload = test_offset_pattern(137, 29);
            {
                let ws = &mut serving.slots[index];
                ws.upstream = Some(up);
                ws.stage = SlotStage::Relay;
                ws.head_len = 4;
                ws.buf_base = 0;
                ws.fwd = 0;
                ws.client = None;
                ws.down[..RETAINED_OFFSET].copy_from_slice(&prefix);
                ws.down[RETAINED_OFFSET..CHUNK].fill(0xA5);
                ws.down_len = RETAINED_OFFSET;
                ws.down_off = 0;
            }
            open_relay(serving, index);
            serving.register_upstream(index).expect("register up");
            origin.write_all(&payload).expect("write down payload");
            let avail = Instant::now() + Duration::from_secs(2);
            while serving.slots[index]
                .upstream
                .as_ref()
                .expect("upstream present")
                .peek(&mut [0u8; 1])
                .is_err()
            {
                assert!(
                    Instant::now() < avail,
                    "the down payload never became readable"
                );
                std::thread::yield_now();
            }

            serving
                .relay_upstream_to_client(index)
                .expect("down read visit");

            let ws = &serving.slots[index];
            let n = ws.down_len - RETAINED_OFFSET;
            assert!(
                (1..=payload.len()).contains(&n),
                "the retained down tail must advance by exactly the returned read count, got {n}"
            );
            assert_eq!(
                &ws.down[..RETAINED_OFFSET],
                prefix.as_slice(),
                "the retained down prefix must be untouched beneath the newly received bytes"
            );
            assert_eq!(
                &ws.down[RETAINED_OFFSET..RETAINED_OFFSET + n],
                &payload[..n],
                "received down bytes must be appended at the nonzero retained tail offset, once, \
             unduplicated"
            );
            assert_eq!(
                ws.down[RETAINED_OFFSET + n],
                0xA5,
                "the byte immediately after the committed down count must be untouched: a \
             second commit would overwrite it"
            );
            assert!(
                serving.slots[index].upstream.is_some(),
                "a stalled down flush must keep the upstream socket and the tunnel open"
            );
        });
    }

    #[test]
    fn full_down_buffer_applies_backpressure_not_false_eof() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let upstream_peer_l = StdListener::bind("127.0.0.1:0").expect("upstream peer bind");
            let upstream_peer_addr = upstream_peer_l.local_addr().expect("upstream peer addr");
            let up = mio::net::TcpStream::connect(upstream_peer_addr).expect("upstream connect");
            let mut upstream_peer = upstream_peer_l
                .accept()
                .expect("accept upstream peer side")
                .0;

            let client_peer_l = StdListener::bind("127.0.0.1:0").expect("client peer bind");
            let client_peer_addr = client_peer_l.local_addr().expect("client peer addr");
            let client = mio::net::TcpStream::connect(client_peer_addr).expect("client connect");
            let client_peer = client_peer_l.accept().expect("accept client peer side").0;
            let _ = client_peer.set_read_timeout(Some(Duration::from_millis(100)));

            let index = 0;
            {
                let ws = &mut serving.slots[index];
                ws.upstream = Some(up);
                ws.client = Some(client);
                ws.stage = SlotStage::Relay;
                ws.head_len = 4;
                ws.buf_base = 0;
                ws.fwd = 0;
                ws.down[..6].copy_from_slice(b"HELLOA");
                ws.down_len = DOWN_CAP - 1;
            }
            open_relay(serving, index);
            serving.register_upstream(index).expect("register up");
            serving.register_client(index).expect("register client");
            upstream_peer
                .write_all(b"more")
                .expect("upstream data available with no room");

            let up_token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    up_token,
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("no-room upstream-readable visit");

            assert!(
                matches!(serving.slots[index].stage, SlotStage::Relay),
                "a full down buffer must apply backpressure, not close the tunnel"
            );
            assert_eq!(
                serving.slots[index].down_len,
                DOWN_CAP - 1,
                "no bytes may be read into a zero-room down buffer"
            );
            assert!(
                serving.slots[index].upstream.is_some(),
                "a no-room upstream-readable visit must never false-EOF the upstream"
            );
            assert!(
                serving.slots[index].client.is_some(),
                "the downstream client socket must be retained under backpressure"
            );

            assert_eq!(
                serving.slots[index].down_len,
                DOWN_CAP - 1,
                "backpressure must not consume the pending downstream payload"
            );
        });
    }

    fn arm_stalled_reverse_buffer(serving: &mut ServingLoop, client: mio::net::TcpStream) {
        let payload = b"STALLED-REVERSE-PAYLOAD-0123456789";
        {
            let ws = &mut serving.slots[0];
            ws.client = Some(client);
            ws.stage = SlotStage::Relay;
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.directional.down = SideEof::Open;
            ws.down[..payload.len()].copy_from_slice(payload);
            ws.down_len = payload.len();
            ws.down_off = 0;
        }
        open_relay(serving, 0);
        serving.register_client(0).expect("register client");
        serving.observe_down_eof(0);
        assert!(
            matches!(
                serving.slots[0].directional.down,
                SideEof::Eof { half_closed: false }
            ),
            "the reverse EOF must be recorded as half-close pending while bytes remain buffered"
        );
        assert!(
            matches!(serving.slots[0].stage, SlotStage::Relay),
            "a stalled reverse buffer must keep the tunnel open (no premature half-close/close)"
        );
    }

    #[test]
    fn stalled_reverse_fin_drains_exact_bytes_then_closes_once() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (client, mut client_peer) = relay_peer_pair();
            let _ = client_peer.set_read_timeout(Some(Duration::from_millis(20)));
            arm_stalled_reverse_buffer(serving, client);

            let expected = b"STALLED-REVERSE-PAYLOAD-0123456789";
            let mut got = Vec::new();
            let mut tmp = [0u8; 64];
            let drain_start = Instant::now();
            while got.len() < expected.len() {
                assert!(
                    drain_start.elapsed() < Duration::from_secs(5),
                    "stalled reverse FIN never drained: got {} of {}",
                    got.len(),
                    expected.len()
                );
                serving
                    .run_once(Some(Duration::from_millis(5)))
                    .expect("gate-vicinity run poll");
                match client_peer.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => got.extend_from_slice(&tmp[..n]),
                    Err(_) => {}
                }
            }
            assert_eq!(
                got, expected,
                "the stalled reverse payload must arrive byte-exact after the buffer drains"
            );

            client_peer
                .shutdown(std::net::Shutdown::Write)
                .expect("client fin");
            let close_start = Instant::now();
            while !matches!(serving.slots[0].stage, SlotStage::Idle) {
                assert!(
                    close_start.elapsed() < Duration::from_secs(5),
                    "the slot never closed once both directions drained"
                );
                serving
                    .run_once(Some(Duration::from_millis(5)))
                    .expect("gate-vicinity run poll");
            }
        });
    }

    fn arm_full_up_buffer(serving: &mut ServingLoop) -> (TcpStream, TcpStream, Vec<u8>) {
        let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
        let sink_addr = sink.local_addr().expect("sink addr");
        let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
        let sink_stream = sink.accept().expect("accept sink side").0;
        sink_stream.set_nonblocking(true).expect("sink nonblocking");

        let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
        let peer_addr = peer_l.local_addr().expect("peer addr");
        let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
        let mut peer_stream = peer_l.accept().expect("accept peer side").0;

        let pattern = test_offset_pattern(HOLD_CAP - 1, 13);
        {
            let ws = &mut serving.slots[0];
            ws.upstream = Some(up);
            ws.client = Some(client);
            ws.stage = SlotStage::Relay;
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.fwd = 0;
            ws.buf[..HOLD_CAP - 1].copy_from_slice(&pattern);
            ws.buf_len = HOLD_CAP - 1;
        }
        open_relay(serving, 0);
        serving.register_client(0).expect("register client");
        serving.register_upstream(0).expect("register upstream");
        peer_stream
            .write_all(b"more")
            .expect("client data available with no room");
        (sink_stream, peer_stream, pattern)
    }

    fn dispatch_no_room_visit(serving: &mut ServingLoop) {
        let token = client_token(serving.slots[0].slot_gen, 0);
        serving
            .dispatch_readiness(
                token,
                Readiness {
                    readable: true,
                    ..Readiness::none()
                },
            )
            .expect("no-room readable visit");
    }

    fn assert_full_buffer_backpressure(serving: &ServingLoop) {
        assert!(
            matches!(serving.slots[0].stage, SlotStage::Relay),
            "a full buffer must apply backpressure, not close the tunnel"
        );
        assert_eq!(
            serving.slots[0].buf_len,
            HOLD_CAP - 1,
            "no bytes may be read into a zero-room buffer"
        );
        assert!(
            serving.slots[0].client.is_some(),
            "a no-room readable visit must never false-EOF the client"
        );
    }

    fn drain_full_up_buffer(
        serving: &mut ServingLoop,
        sink_got: &std::sync::Mutex<Vec<u8>>,
        expected_len: usize,
    ) {
        let drain_deadline = Instant::now();
        while sink_got.lock().unwrap().len() < expected_len {
            assert!(
                drain_deadline.elapsed() < Duration::from_secs(3),
                "the full upstream buffer must drain to the origin once room appears: \
             sink got {} of {}, fwd {} buf_len {} client {}",
                sink_got.lock().unwrap().len(),
                expected_len,
                serving.slots[0].fwd,
                serving.slots[0].buf_len,
                serving.slots[0].client.is_some()
            );
            serving
                .run_once(Some(Duration::from_millis(5)))
                .expect("real poll drives the drain and the follow-up head");
        }
    }

    #[test]
    fn full_up_buffer_never_reads_into_zero_room_or_false_eofs() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (sink_stream, _peer_stream, expected) = arm_full_up_buffer(serving);

            dispatch_no_room_visit(serving);
            assert_full_buffer_backpressure(serving);

            let stop_reader = Arc::new(AtomicBool::new(false));
            let sink_got = Arc::new(Mutex::new(Vec::new()));
            let reader =
                spawn_sink_collector(sink_stream, Arc::clone(&stop_reader), Arc::clone(&sink_got));

            drain_full_up_buffer(serving, &sink_got, expected.len() + 4);
            stop_reader.store(true, Ordering::SeqCst);
            reader.join().expect("sink reader");
            let got = sink_got.lock().unwrap().clone();
            let mut expected_tail = expected;
            expected_tail.extend_from_slice(b"more");
            assert_eq!(
                got, expected_tail,
                "the drained buffer plus the pending client bytes must reach the origin byte-exact"
            );
        });
    }

    #[test]
    fn sink_drain_of_client_writes_resumes_paused_upstream_source() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let sink_addr = sink.local_addr().expect("sink addr");
            let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
            let mut sink_stream = sink.accept().expect("accept sink side").0;

            let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
            let peer_addr = peer_l.local_addr().expect("peer addr");
            let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
            let mut peer_stream = peer_l.accept().expect("accept peer side").0;

            let index = 0;
            {
                let ws = &mut serving.slots[index];
                ws.upstream = Some(up);
                ws.client = Some(client);
                ws.stage = SlotStage::Relay;
                ws.head_len = 4;
                ws.down[..4].copy_from_slice(b"DOWN");
                ws.down_len = 4;
                ws.down_off = 0;
            }
            open_relay(serving, index);
            serving.register_upstream(index).expect("register up");
            serving.register_client(index).expect("register client");

            sink_stream.write_all(b"+").expect("origin byte pending");

            let mut tmp = [0u8; 64];
            let mut got = Vec::new();
            let start = Instant::now();
            let _ = peer_stream.set_read_timeout(Some(Duration::from_millis(50)));
            while got.len() < 5 {
                assert!(
                    start.elapsed() < Duration::from_secs(3),
                    "a paused upstream source was never resumed after the client sink drained"
                );
                serving
                    .client_writable(index)
                    .expect("drain + resume visit");
                if let Ok(n) = peer_stream.read(&mut tmp) {
                    got.extend_from_slice(&tmp[..n]);
                }
                std::thread::yield_now();
            }
            assert_eq!(
                got,
                b"DOWN+".to_vec(),
                "a client sink drain must resume the paused upstream read without a new edge"
            );
        });
    }
}

mod visit_budget {
    use super::*;

    #[test]
    fn visit_budget_exhausts_on_ops_or_bytes_whichever_first() {
        let mut v = VisitState::live(0);
        assert!(!v.exhausted());
        for _ in 0..15 {
            v = v.note(1);
        }
        assert!(!v.exhausted(), "15 ops at 1 byte stay within the budget");
        v = v.note(1);
        assert!(
            v.exhausted(),
            "the 16th op exhausts the visit before the byte cap"
        );
        assert_eq!(
            v,
            VisitState::Live {
                slot: 0,
                ops: 16,
                bytes: 16,
            }
        );

        let mut v = VisitState::live(0);
        v = v.note(32 * 1024);
        assert!(!v.exhausted());
        v = v.note(32 * 1024);
        assert!(v.exhausted(), "64 KiB combined exhausts before 16 ops");
        assert_eq!(
            v,
            VisitState::Live {
                slot: 0,
                ops: 2,
                bytes: 64 * 1024,
            }
        );

        let mut v = VisitState::live(0);
        for _ in 0..15 {
            v = v.note(0);
        }
        assert!(!v.exhausted());
        v = v.note(0);
        assert!(
            v.exhausted(),
            "a WouldBlock/spurious attempt counts as an I/O operation (:146,:226)"
        );

        let idle = VisitState::idle();
        assert!(!idle.exhausted(), "an idle (non-visit) budget never trips");
        assert_eq!(idle.ops(), 0, "an idle visit owns no ops");
    }

    #[test]
    fn batch_progress_rechecks_timers_before_the_visit_that_would_cross() {
        let mut p = BatchProgress::default();
        for _ in 0..15 {
            assert!(
                !p.due(),
                "the visit about to run stays inside 256, no recheck before dispatch"
            );
            p.accrue(16);
        }
        assert_eq!(p.work_since_recheck, 255);
        assert!(
            p.due(),
            "255 units + the next visit's 17 units = 272 > 256, the recheck must precede it"
        );
        p.work_since_recheck = 0;
        assert!(!p.due());
        p.accrue(16);
        assert_eq!(
            p.work_since_recheck, 17,
            "the boundary visit runs fully within the swept budget"
        );

        let p = BatchProgress {
            work_since_recheck: 239,
        };
        assert!(
            !p.due(),
            "239 + 17 = 256 lands exactly on the bound, so no early recheck"
        );
        let p = BatchProgress {
            work_since_recheck: 240,
        };
        assert!(
            p.due(),
            "240 + 17 crosses the bound, the recheck fires before the visit"
        );
    }

    fn arm_one_batch_slot(serving: &mut ServingLoop) -> (TcpStream, TcpStream) {
        let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
        let sink_addr = sink.local_addr().expect("sink addr");
        let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
        let sink_stream = sink.accept().expect("accept sink side").0;

        let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
        let peer_addr = peer_l.local_addr().expect("peer addr");
        let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
        let peer_stream = peer_l.accept().expect("accept peer side").0;

        {
            let ws = &mut serving.slots[0];
            ws.upstream = Some(up);
            ws.client = Some(client);
            ws.stage = SlotStage::Relay;
            ws.head_len = 4;
            ws.buf_base = 0;
        }
        open_relay(serving, 0);
        serving.register_upstream(0).expect("register up");
        serving.register_client(0).expect("register client");
        (sink_stream, peer_stream)
    }

    #[expect(
        clippy::large_stack_arrays,
        reason = "test staging buffer, not runtime path"
    )]
    fn spawn_sink_counter(
        mut sink_stream: TcpStream,
        got: std::sync::Arc<std::sync::Mutex<usize>>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut tmp = [0u8; 65536];
            loop {
                match sink_stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => *got.lock().unwrap() += n,
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        })
    }

    fn wait_client_burst_readable(serving: &ServingLoop) {
        let avail_start = Instant::now();
        while serving.slots[0]
            .client
            .as_ref()
            .expect("client present")
            .peek(&mut [0u8; 1])
            .is_err()
        {
            assert!(
                avail_start.elapsed() < Duration::from_secs(2),
                "the client burst never became readable"
            );
            std::thread::yield_now();
        }
    }

    fn dispatch_one_slot_two_tokens(serving: &mut ServingLoop) {
        let client_token = client_token(serving.slots[0].slot_gen, 0);
        let up_token = upstream_token(serving.slots[0].slot_gen, 0);
        serving.in_batch = true;
        serving
            .dispatch_readiness(
                client_token,
                Readiness {
                    readable: true,
                    ..Readiness::none()
                },
            )
            .expect("batch client-readable token");
        serving
            .dispatch_readiness(
                up_token,
                Readiness {
                    writable: true,
                    ..Readiness::none()
                },
            )
            .expect("batch upstream-writable token");
        serving.in_batch = false;
    }

    fn assert_single_visit_budget(serving: &ServingLoop, moved: usize, sink_total: usize) {
        assert!(
            moved <= 64 * 1024,
            "one batch with both arms of one slot must stay inside one 64 KiB visit, moved {moved}"
        );
        assert!(
            sink_total <= 64 * 1024,
            "sink bytes across the batch must stay inside one 64 KiB visit, got {sink_total}"
        );
        match serving.visit {
            VisitState::Live { ops, bytes, .. } => {
                assert!(
                    ops <= 16,
                    "the shared visit owns at most 16 ops, recorded {ops}"
                );
                assert!(
                    bytes <= 64 * 1024,
                    "the shared visit owns at most 64 KiB, recorded {bytes}"
                );
            }
            VisitState::Idle => {}
        }
    }

    #[test]
    fn one_batch_two_tokens_one_slot_share_a_single_complete_visit() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (sink_stream, mut peer_stream) = arm_one_batch_slot(serving);

            let got = std::sync::Arc::new(std::sync::Mutex::new(0usize));
            let sink_reader = spawn_sink_counter(sink_stream, std::sync::Arc::clone(&got));

            let payload = test_offset_pattern(192 * 1024, 7);
            peer_stream.write_all(&payload).expect("write burst");
            wait_client_burst_readable(serving);

            let before = serving.slots[0].buf_base + serving.slots[0].fwd;
            dispatch_one_slot_two_tokens(serving);
            let after = serving.slots[0].buf_base + serving.slots[0].fwd;
            let sink_total = *got.lock().unwrap();
            assert_single_visit_budget(serving, after - before, sink_total);

            drop(peer_stream);
            serving.close_slot(0);
            sink_reader.join().expect("sink reader");
        });
    }

    #[test]
    fn eof_read_attempts_count_toward_the_shared_visit_budget() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (mut sink_stream, up) = sink_pair();
            let (client, peer_stream) = relay_peer_pair();
            let index = 0;
            stage_relay_slot(serving, up, client);

            peer_stream
                .shutdown(std::net::Shutdown::Write)
                .expect("client fin");
            await_client_fin_readable(serving, index);

            let client_token = client_token(serving.slots[index].slot_gen, index);

            serving.in_batch = true;
            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving
                .dispatch_readiness(
                    client_token,
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("client-readable dispatch");

            assert_eq!(
                serving.visit.ops(),
                1,
                "the up-flow EOF read must consume exactly one visit op, recorded {:?}",
                serving.visit
            );

            shutdown_upstream_write(&mut sink_stream);
            await_upstream_fin_readable(serving, index);

            let up_token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    up_token,
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("upstream-readable dispatch");
            serving.in_batch = false;

            assert_eq!(
                serving.visit.ops(),
                2,
                "the down-flow EOF read must raise the total to exactly two visit ops \
             (one per EOF read), recorded {:?}",
                serving.visit
            );
            assert!(
                serving.slots[index].client.is_none() && serving.slots[index].upstream.is_none(),
                "both-EOF drained must close the slot exactly once"
            );
        });
    }

    #[test]
    fn listener_yield_at_recheck_rearms_for_queued_clients_without_new_connects() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut clients = Vec::new();
            for _ in 0..6 {
                clients.push(connect(port));
            }
            serving.progress.work_since_recheck = 237;
            serving
                .run_once(Some(Duration::from_millis(2)))
                .expect("the first real poll consumes the listener edge");
            let first_wave = serving.storage().occupied();
            assert_eq!(
                first_wave, 2,
                "the preset ledger must make the accept turn yield mid-backlog after a bounded \
             admit (2), not drain the queue in one poll: admitted {first_wave}"
            );
            assert!(
                serving.progress.work_since_recheck <= 256,
                "the accept turn never pushes the ledger past the canonical 256-unit bound"
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while serving.storage().occupied() < clients.len() {
                assert!(
                    Instant::now() < deadline,
                    "pre-queued clients must be admitted on later polls via the listener re-arm \
                 alone (no new connects ever arrive): occupied {} of {}",
                    serving.storage().occupied(),
                    clients.len()
                );
                serving
                    .run_once(Some(Duration::from_millis(2)))
                    .expect("resume poll");
            }
            assert_eq!(
                serving.storage().occupied(),
                clients.len(),
                "all six pre-queued clients are admitted across later polls with no new connects"
            );
            for c in clients {
                let _ = c.shutdown(std::net::Shutdown::Both);
            }
        });
    }

    fn interleaved_lane_slot(
        serving: &mut ServingLoop,
        index: usize,
        pattern: &[u8],
    ) -> (TcpStream, TcpStream) {
        let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
        let sink_addr = sink.local_addr().expect("sink addr");
        let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
        let sink_stream = sink.accept().expect("accept sink side").0;
        sink_stream.set_nonblocking(true).expect("sink nonblocking");

        let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
        let peer_addr = peer_l.local_addr().expect("peer addr");
        let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
        let mut peer_stream = peer_l.accept().expect("accept peer side").0;

        {
            let ws = &mut serving.slots[index];
            ws.upstream = Some(up);
            ws.client = Some(client);
            ws.stage = SlotStage::Relay;
            ws.head_len = 4;
            ws.buf_base = 0;
        }
        open_relay(serving, index);
        serving.register_upstream(index).expect("register up");
        serving.register_client(index).expect("register client");

        peer_stream
            .write_all(pattern)
            .expect("preload client pattern before poll");
        (sink_stream, peer_stream)
    }

    fn dispatch_interleaved_a_b_a_batch(serving: &mut ServingLoop) -> (usize, usize, usize, u16) {
        serving.batch_gen = serving.batch_gen.wrapping_add(1);
        let gen_a = serving.slots[0].slot_gen;
        let gen_b = serving.slots[1].slot_gen;
        serving.in_batch = true;
        let a_token = client_token(gen_a, 0);
        let b_token = client_token(gen_b, 1);
        let a_up_token = upstream_token(gen_a, 0);
        let a0 = serving.slots[0].buf_base + serving.slots[0].fwd;
        serving
            .dispatch_readiness(
                a_token,
                Readiness {
                    readable: true,
                    ..Readiness::none()
                },
            )
            .expect("A client-readable batch token");
        let a1 = serving.slots[0].buf_base + serving.slots[0].fwd;
        serving
            .dispatch_readiness(
                b_token,
                Readiness {
                    readable: true,
                    ..Readiness::none()
                },
            )
            .expect("B client-readable batch token");
        let VisitState::Live {
            ops: b_ops_after_visit,
            ..
        } = serving.visit
        else {
            unreachable!("B's visit is live after its first token");
        };
        serving
            .dispatch_readiness(
                a_up_token,
                Readiness {
                    writable: true,
                    ..Readiness::none()
                },
            )
            .expect("A upstream-writable batch token");
        let a2 = serving.slots[0].buf_base + serving.slots[0].fwd;
        serving.in_batch = false;
        (a0, a1, a2, b_ops_after_visit)
    }

    fn pump_interleaved_both_lanes(
        serving: &mut ServingLoop,
        lanes: [(&std::sync::Mutex<Vec<u8>>, usize); 2],
    ) {
        let mut pumps = 0;
        while pumps < 2000 {
            let done = lanes
                .iter()
                .all(|(got, expected)| got.lock().unwrap().len() >= *expected);
            if done {
                break;
            }
            serving
                .run_once(Some(Duration::from_millis(2)))
                .expect("interleaved real-poll drain poll");
            pumps += 1;
        }
    }

    fn sweep_expired_interleaved_timer(serving: &mut ServingLoop) {
        serving.slots[0].idle_deadline = Some(Instant::now() - Duration::from_millis(1));
        serving.sync_live_deadline(0);
        serving
            .run_once(Some(Duration::from_millis(2)))
            .expect("sweep poll");
        assert!(
            matches!(serving.slots[0].stage, SlotStage::Idle),
            "one expired relay timer must be swept on the next owner turn (slot 0 was not idle)"
        );
        assert!(
            matches!(serving.slots[1].stage, SlotStage::Relay),
            "the timer sweep must not touch the other hot slot (slot 1 was not relay)"
        );
    }

    fn assert_interleaved_lanes_byte_exact(lanes: [(&[u8], &[u8], usize); 2]) {
        let [
            (tail_a, pattern_a, expected_a),
            (tail_b, pattern_b, expected_b),
        ] = lanes;
        assert!(
            tail_a.len() >= expected_a && tail_b.len() >= expected_b,
            "both hot slots must be serviced repeatedly with no starvation: A {} / {} B {} / {}",
            tail_a.len(),
            expected_a,
            tail_b.len(),
            expected_b
        );
        assert_eq!(
            &tail_a[..expected_a],
            pattern_a,
            "A's client bytes must arrive byte-exact at the upstream sink"
        );
        assert_eq!(
            &tail_b[..expected_b],
            pattern_b,
            "B's client bytes must arrive byte-exact at the upstream sink"
        );
    }

    #[test]
    fn interleaved_a_b_a_mixed_readwrite_timer_preserves_shared_budgets() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let expected_a = 96 * 1024;
            let expected_b = 96 * 1024;
            let pattern_a = test_offset_pattern(expected_a, 1);
            let pattern_b = test_offset_pattern(expected_b, 2);

            let got_a = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let got_b = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

            let mut readers = Vec::new();
            let mut peers = Vec::new();
            for (index, pattern) in [(0usize, &pattern_a), (1, &pattern_b)] {
                let (sink_stream, peer_stream) = interleaved_lane_slot(serving, index, pattern);
                let lane_got = if index == 0 {
                    std::sync::Arc::clone(&got_a)
                } else {
                    std::sync::Arc::clone(&got_b)
                };
                readers.push(spawn_sink_collector(
                    sink_stream,
                    std::sync::Arc::clone(&stop),
                    lane_got,
                ));
                peers.push(peer_stream);
            }

            let (a0, a1, a2, b_ops_after_visit) = dispatch_interleaved_a_b_a_batch(serving);

            assert!(
                a1 - a0 <= 64 * 1024,
                "A's first batch token must stay inside one 64 KiB visit, moved {}",
                a1 - a0
            );
            assert!(
                a2 == a1,
                "A's upstream-writable token while B's visit is live must defer (reschedule), \
             not advance A: moved {a1} -> {a2}"
            );
            assert!(
                matches!(serving.visit, VisitState::Live { slot: 1, ops, .. } if ops == b_ops_after_visit),
                "A's deferred arm must not be charged to B's live visit; B's visit unchanged: {:?}",
                serving.visit
            );

            pump_interleaved_both_lanes(serving, [(&got_a, expected_a), (&got_b, expected_b)]);
            sweep_expired_interleaved_timer(serving);

            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let tail_a = got_a.lock().unwrap().clone();
            let tail_b = got_b.lock().unwrap().clone();
            readers.remove(0).join().expect("sink reader A");
            readers.remove(0).join().expect("sink reader B");

            drop(peers);

            assert_interleaved_lanes_byte_exact([
                (&tail_a, &pattern_a, expected_a),
                (&tail_b, &pattern_b, expected_b),
            ]);
        });
    }

    #[test]
    #[expect(
        clippy::large_stack_arrays,
        reason = "test staging buffer, not runtime path"
    )]
    fn retained_edge_reschedules_through_run_once_with_silent_peer() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (mut sink_stream, up) = sink_pair();
            let (client, mut peer_stream) = relay_peer_pair();
            let index = 0;
            stage_relay_slot(serving, up, client);

            let got = std::sync::Arc::new(std::sync::Mutex::new(0usize));
            let got_reader = std::sync::Arc::clone(&got);
            let sink_reader = std::thread::spawn(move || {
                let mut tmp = [0u8; 65536];
                loop {
                    match sink_stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => *got_reader.lock().unwrap() += n,
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
            });

            let payload = test_offset_pattern(384 * 1024, 5);
            let payload_len = payload.len();
            let writer = std::thread::spawn(move || {
                peer_stream.write_all(&payload).expect("burst");
                peer_stream
                    .shutdown(std::net::Shutdown::Write)
                    .expect("peer half-close");
            });

            let start = Instant::now();
            while *got.lock().unwrap() < payload_len {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "the silent peer's relay tail stalled through real run_once: got {} of {}",
                    *got.lock().unwrap(),
                    payload_len
                );
                serving
                    .run_once(Some(Duration::from_millis(10)))
                    .expect("poll turns the relay forward");
            }
            writer.join().expect("peer writer");
            serving.close_slot(index);
            sink_reader.join().expect("sink reader");
            assert_eq!(
                *got.lock().unwrap(),
                payload_len,
                "bytes relayed via real run_once from a silent peer must be byte-exact"
            );
        });
    }

    fn stage_pending_upstream_relay(
        serving: &mut ServingLoop,
        pending: usize,
        seed: u32,
    ) -> TcpStream {
        let (sink_stream, up) = sink_pair();
        let _ = sink_stream.set_read_timeout(Some(Duration::from_millis(50)));
        {
            let ws = &mut serving.slots[0];
            ws.upstream = Some(up);
            ws.stage = SlotStage::Relay;
            ws.head_len = 0;
            ws.buf_base = 0;
            ws.buf_len = pending;
            ws.fwd = 0;
            ws.buf[..pending].copy_from_slice(&test_offset_pattern(pending, seed));
        }
        open_relay(serving, 0);
        serving.register_upstream(0).expect("register up");
        sink_stream
    }

    fn assert_single_visit_forwards_within_budget(
        serving: &mut ServingLoop,
        token: Token,
        pending: usize,
    ) -> usize {
        serving
            .dispatch_readiness(
                token,
                Readiness {
                    writable: true,
                    ..Readiness::none()
                },
            )
            .expect("one writable relay visit");
        let moved = serving.slots[0].buf_base + serving.slots[0].fwd;
        assert!(
            moved <= 64 * 1024,
            "one connection visit must forward at most 64 KiB combined, forwarded {moved}"
        );
        assert!(
            moved > 0 && serving.slots[0].buf_base + serving.slots[0].fwd < pending,
            "128 KiB pending must span more than one visit"
        );
        moved
    }

    #[test]
    fn one_relay_visit_never_exceeds_the_combined_io_budget() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let pending = 128 * 1024;
            let mut sink_stream = stage_pending_upstream_relay(serving, pending, 9);
            let token = upstream_token(serving.slots[0].slot_gen, 0);
            let mut total = assert_single_visit_forwards_within_budget(serving, token, pending);

            let drain_start = Instant::now();
            while serving.slots[0].buf_base + serving.slots[0].fwd < pending {
                assert!(
                    drain_start.elapsed() < Duration::from_secs(3),
                    "the rescheduled relay visit never resumed the pending upload"
                );
                serving
                    .dispatch_readiness(
                        token,
                        Readiness {
                            writable: true,
                            ..Readiness::none()
                        },
                    )
                    .expect("resumed writable visit");
                total = serving.slots[0].buf_base + serving.slots[0].fwd;
            }

            let mut got = 0usize;
            let mut tmp = [0u8; 4096];
            let recv_start = Instant::now();
            while got < total {
                assert!(
                    recv_start.elapsed() < Duration::from_secs(3),
                    "the sink never received all forwarded bytes"
                );
                match sink_stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(_) => std::thread::yield_now(),
                }
            }
            assert_eq!(
                got, total,
                "bytes forwarded across budget-split visits must arrive once, unduplicated"
            );
            assert!(
                serving.slots[0].stage == SlotStage::Relay,
                "a budget-split relay visit must not advance or close the tunnel"
            );
        });
    }

    #[test]
    fn reschedule_rearms_only_the_busy_upstream_after_a_writable_visit_exhausts() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let sink_addr = sink.local_addr().expect("sink addr");
            let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
            let sink_stream = sink.accept().expect("accept sink side").0;
            let _ = sink_stream.set_read_timeout(Some(Duration::from_millis(50)));

            let index = 0;
            {
                let ws = &mut serving.slots[index];
                ws.upstream = Some(up);
                ws.stage = SlotStage::Relay;
                ws.head_len = 0;
                ws.buf_base = 0;
                ws.buf_len = 128 * 1024;
                ws.fwd = 0;
                ws.buf[..128 * 1024].copy_from_slice(&test_offset_pattern(128 * 1024, 12));
            }
            open_relay(serving, index);
            serving.register_upstream(index).expect("register up");

            let client_arms_before = serving.reschedule_client_arms;
            let upstream_arms_before = serving.reschedule_upstream_arms;

            let token = upstream_token(serving.slots[index].slot_gen, index);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        writable: true,
                        ..Readiness::none()
                    },
                )
                .expect("one writable relay visit");

            let moved = serving.slots[index].buf_base + serving.slots[index].fwd;
            assert!(
                moved > 0 && moved <= 64 * 1024,
                "one connection visit must forward a bounded non-zero slice, forwarded {moved}"
            );

            assert!(
                serving.reschedule_upstream_arms > upstream_arms_before,
                "the busy upstream interest must be re-armed when the visit exhausts mid-forward"
            );
            assert_eq!(
                serving.reschedule_client_arms, client_arms_before,
                "perf-mission C14: a writable-atom visit that never touches the client must not \
             re-register the client interest (docs/alumina-proxy.md:146)"
            );

            serving.close_slot(index);
        });
    }

    #[test]
    fn client_visit_reschedule_arm_tracks_the_pending_flush_direction() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let index = 0;
            serving.slots[index].buf_len = 1024;
            serving.slots[index].fwd = 0;
            assert!(
                matches!(
                    serving.client_visit_reschedule_arm(index),
                    RescheduleArm::Both
                ),
                "unforwarded client bytes keep both the client and the upstream flush armed"
            );
            serving.slots[index].fwd = 1024;
            assert!(
                matches!(
                    serving.client_visit_reschedule_arm(index),
                    RescheduleArm::Client
                ),
                "a drained buffer leaves only the client interest armed for the relay read"
            );
        });
    }

    #[test]
    fn preloaded_hold_drains_across_budget_splits_with_quiescent_sink_relying_on_rearm() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let sink_addr = sink.local_addr().expect("sink addr");
            let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
            let sink_stream = sink.accept().expect("accept sink side").0;
            let _ = sink_stream.set_nonblocking(true);

            let index = 0;
            let hold = 96 * 1024;
            let pattern = test_offset_pattern(hold, 4);
            {
                let ws = &mut serving.slots[index];
                ws.upstream = Some(up);
                ws.stage = SlotStage::Relay;
                ws.head_len = 4;
                ws.buf_base = 0;
                ws.fwd = 0;
                ws.buf[..hold].copy_from_slice(&pattern);
                ws.buf_len = hold;
            }
            open_relay(serving, index);
            serving.register_upstream(index).expect("register up");

            let mut progress_polls = 0usize;
            let mut last_fwd = 0usize;
            let deadline = Instant::now() + Duration::from_secs(5);
            while serving.slots[index].buf_base + serving.slots[index].fwd < hold {
                assert!(
                    Instant::now() < deadline,
                    "the quiescent-sink drain must cross the 64 KiB budget split across real \
                 polls with no peer consumption to re-trigger it: fwd {} of {}",
                    serving.slots[index].buf_base + serving.slots[index].fwd,
                    hold
                );
                serving
                    .run_once(Some(Duration::from_millis(5)))
                    .expect("real poll drives the re-armed drain");
                if serving.slots[index].buf_base + serving.slots[index].fwd > last_fwd {
                    progress_polls += 1;
                    last_fwd = serving.slots[index].buf_base + serving.slots[index].fwd;
                }
            }
            assert!(
                progress_polls >= 2,
                "the 96 KiB preload must cross at least one 64 KiB budget split through real \
             polls with the sink quiescent: saw {progress_polls} progress polls"
            );
            assert!(
                serving.slots[index].stage == SlotStage::Relay,
                "a budget-split drain must not advance or close the tunnel"
            );
            assert_eq!(
                serving.slots[index].buf_base + serving.slots[index].fwd,
                hold,
                "the quiescent sink must have absorbed the full preloaded hold"
            );
            let _ = sink_stream;
        });
    }

    fn stage_preloaded_hold(serving: &mut ServingLoop, pattern: &[u8]) -> TcpStream {
        let (sink_stream, up) = sink_pair();
        let _ = sink_stream.set_nonblocking(true);
        let hold = pattern.len();
        {
            let ws = &mut serving.slots[0];
            ws.upstream = Some(up);
            ws.stage = SlotStage::Relay;
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.fwd = 0;
            ws.buf[..hold].copy_from_slice(pattern);
            ws.buf_len = hold;
        }
        open_relay(serving, 0);
        serving.register_upstream(0).expect("register up");
        sink_stream
    }

    fn finish_consuming_drain(
        reader: std::thread::JoinHandle<()>,
        stop_reader: &std::sync::atomic::AtomicBool,
        sink_got: &std::sync::Mutex<Vec<u8>>,
        pattern: &[u8],
    ) {
        stop_reader.store(true, std::sync::atomic::Ordering::SeqCst);
        reader.join().expect("sink reader");
        let got = sink_got.lock().unwrap().clone();
        assert_eq!(
            got,
            pattern,
            "the drained hold must reach the sink byte-exact (offset-distinguishing pattern): \
         got {}B",
            got.len()
        );
    }

    #[test]
    fn preloaded_hold_drains_across_budget_splits_byte_exact_with_consuming_sink() {
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Mutex};
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let hold = 96 * 1024;
            let pattern = test_offset_pattern(hold, 4);
            let sink_stream = stage_preloaded_hold(serving, &pattern);

            let stop_reader = Arc::new(AtomicBool::new(false));
            let sink_got = Arc::new(Mutex::new(Vec::new()));
            let reader =
                spawn_sink_collector(sink_stream, Arc::clone(&stop_reader), Arc::clone(&sink_got));

            let mut progress_polls = 0usize;
            let mut last_fwd = 0usize;
            let deadline = Instant::now() + Duration::from_secs(5);
            while serving.slots[0].buf_base + serving.slots[0].fwd < hold
                || sink_got.lock().unwrap().len() < hold
            {
                assert!(
                    Instant::now() < deadline,
                    "preloaded hold stalled mid-drain with the sink peer consuming: fwd {} / \
                 {}, sink got {} / {}",
                    serving.slots[0].buf_base + serving.slots[0].fwd,
                    hold,
                    sink_got.lock().unwrap().len(),
                    hold
                );
                serving
                    .run_once(Some(Duration::from_millis(5)))
                    .expect("real poll drives the drained hold");
                if serving.slots[0].buf_base + serving.slots[0].fwd > last_fwd {
                    progress_polls += 1;
                    last_fwd = serving.slots[0].buf_base + serving.slots[0].fwd;
                }
            }
            assert!(
                progress_polls >= 2,
                "the 96 KiB preload must span at least two 64 KiB budget-split polls, saw \
             {progress_polls}"
            );
            assert!(
                serving.slots[0].stage == SlotStage::Relay,
                "a budget-split drain must not advance or close the tunnel"
            );
            finish_consuming_drain(reader, &stop_reader, &sink_got, &pattern);
        });
    }

    fn arm_read_direction_held_peer(
        serving: &mut ServingLoop,
        hold: usize,
    ) -> (TcpStream, TcpStream, Vec<u8>) {
        let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
        let sink_addr = sink.local_addr().expect("sink addr");
        let up = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
        let sink_stream = sink.accept().expect("accept sink side").0;
        let _ = sink_stream.set_nonblocking(true);

        let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
        let peer_addr = peer_l.local_addr().expect("peer addr");
        let client = mio::net::TcpStream::connect(peer_addr).expect("client connect");
        let mut peer_stream = peer_l.accept().expect("accept peer side").0;

        let pattern = test_offset_pattern(hold, 23);
        {
            let ws = &mut serving.slots[0];
            ws.upstream = Some(up);
            ws.client = Some(client);
            ws.stage = SlotStage::Relay;
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.fwd = 0;
            ws.buf_len = 0;
        }
        open_relay(serving, 0);
        serving.register_upstream(0).expect("register up");
        serving.register_client(0).expect("register client");

        peer_stream
            .write_all(&pattern)
            .expect("preload the full burst before the first real poll");
        (sink_stream, peer_stream, pattern)
    }

    fn drain_held_peer_until_forwarded(serving: &mut ServingLoop, hold: usize) -> usize {
        let mut progress_polls = 0usize;
        let mut last_fwd = 0usize;
        let deadline = Instant::now() + Duration::from_secs(5);
        while serving.slots[0].buf_base + serving.slots[0].fwd < hold {
            assert!(
                Instant::now() < deadline,
                "the held-peer read-direction drain stalled without a re-armed client \
             READABLE edge: fwd {} of {}",
                serving.slots[0].buf_base + serving.slots[0].fwd,
                hold
            );
            serving
                .run_once(Some(Duration::from_millis(5)))
                .expect("real poll drives the read-direction relay");
            if serving.slots[0].buf_base + serving.slots[0].fwd > last_fwd {
                progress_polls += 1;
                last_fwd = serving.slots[0].buf_base + serving.slots[0].fwd;
            }
        }
        progress_polls
    }

    fn wait_sink_flushed(sink_got: &std::sync::Mutex<Vec<u8>>, hold: usize) {
        let flush_deadline = Instant::now() + Duration::from_secs(5);
        while sink_got.lock().unwrap().len() < hold {
            assert!(
                Instant::now() < flush_deadline,
                "the sink reader never flushed all {hold} relayed bytes"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn assert_read_direction_drained(
        serving: &ServingLoop,
        got: &[u8],
        pattern: &[u8],
        progress_polls: usize,
    ) {
        assert_eq!(
            got,
            pattern,
            "the held-peer read-direction relay must reach the sink byte-exact: got {}B",
            got.len()
        );
        assert!(
            progress_polls >= 2,
            "the >64 KiB peer preload with a silent peer must cross at least one 64 KiB \
         budget split through a re-armed client READABLE edge, saw {progress_polls} \
         progress polls"
        );
        assert!(
            serving.slots[0].stage == SlotStage::Relay,
            "a budget-split read drain must not advance or close the tunnel"
        );
    }

    #[test]
    fn read_direction_held_peer_drains_across_budget_splits_without_new_edges() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let hold = 96 * 1024;
            let (sink_stream, peer_stream, pattern) = arm_read_direction_held_peer(serving, hold);

            let mut probe = vec![0u8; hold];
            let queue_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let queued = match serving.slots[0]
                    .client
                    .as_ref()
                    .expect("client present")
                    .peek(&mut probe)
                {
                    Ok(n) => n,
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                    Err(e) => panic!("peek exact queued length: {e}"),
                };
                if queued >= hold {
                    break;
                }
                assert!(
                    Instant::now() < queue_deadline,
                    "the proxy-side client fd never queued the full {hold}-byte preload, peeked \
                 {queued}"
                );
                std::thread::sleep(Duration::from_millis(1));
            }

            let stop_reader = Arc::new(AtomicBool::new(false));
            let sink_got = Arc::new(Mutex::new(Vec::new()));
            let reader =
                spawn_sink_collector(sink_stream, Arc::clone(&stop_reader), Arc::clone(&sink_got));

            let progress_polls = drain_held_peer_until_forwarded(serving, hold);
            wait_sink_flushed(&sink_got, hold);
            stop_reader.store(true, Ordering::SeqCst);
            reader.join().expect("sink reader");
            drop(peer_stream);
            let got = sink_got.lock().unwrap().clone();
            assert_read_direction_drained(serving, &got, &pattern, progress_polls);
        });
    }

    #[test]
    fn client_read_visit_shares_combined_read_write_budget() {
        run_budget_visit_fixture(ephemeral_port(), 96 * 1024, 32 * 1024, |serving, _index| {
            match serving.visit {
                VisitState::Live { ops, bytes, .. } => {
                    assert!(
                        ops <= 16 && bytes <= 65536,
                        "shared combined budget exceeded the independent norm: {ops} ops / {bytes} bytes"
                    );
                    assert!(
                        (2..=16).contains(&ops),
                        "a controlled full-window visit must stay within {ops} combined ops"
                    );
                    assert_eq!(
                        bytes, 65536,
                        "a controlled full-window read+flush must use the full shared 64 KiB budget"
                    );
                }
                VisitState::Idle => panic!("a client-readable visit must open a live visit"),
            }
            assert!(
                serving.visit.exhausted(),
                "a large read+write burst must exhaust the complete-visit budget in one visit"
            );
        });
    }

    #[test]
    fn partial_client_window_yields_legal_visit_residual_and_reschedules() {
        run_budget_visit_fixture(ephemeral_port(), 32664, 32664, |serving, _index| {
            match serving.visit {
                VisitState::Live { ops, bytes, .. } => {
                    assert!(
                        ops <= 16 && bytes <= 65536,
                        "shared combined budget exceeded the independent norm: {ops} ops / {bytes} bytes"
                    );
                    assert!(
                        (2..=16).contains(&ops),
                        "a legal partial visit must stay within {ops} combined ops"
                    );
                    assert_eq!(
                        bytes, 65328,
                        "a 32,664 read + 32,664 flush must leave the exact 65,328 shared-budget ledger"
                    );
                }
                VisitState::Idle => panic!("a client-readable visit must open a live visit"),
            }
            assert!(
                !serving.visit.exhausted(),
                "a 65,328-byte partial ledger is a legal residual below the combined budget"
            );
        });
    }

    #[derive(Clone, Copy, Debug)]
    enum RelayBudgetDirection {
        Upstream,
        Downstream,
    }

    struct RelayBurst {
        writer: TcpStream,
        reader: TcpStream,
    }

    struct FourMibBurst {
        writer: std::thread::JoinHandle<()>,
        reader: std::thread::JoinHandle<()>,
        received: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    }

    fn stage_four_mib_relay(
        serving: &mut ServingLoop,
        direction: RelayBudgetDirection,
    ) -> RelayBurst {
        let (upstream_peer, up) = sink_pair();
        let (client, client_peer) = relay_peer_pair();
        stage_relay_slot(serving, up, client);
        match direction {
            RelayBudgetDirection::Upstream => RelayBurst {
                writer: client_peer,
                reader: upstream_peer,
            },
            RelayBudgetDirection::Downstream => RelayBurst {
                writer: upstream_peer,
                reader: client_peer,
            },
        }
    }

    fn spawn_four_mib_burst(burst: RelayBurst, payload: &[u8]) -> FourMibBurst {
        let RelayBurst { writer, reader } = burst;
        let mut burst_writer = writer;
        let write_payload = payload.to_vec();
        let writer = std::thread::spawn(move || {
            burst_writer.write_all(&write_payload).expect("4 MiB burst");
            burst_writer
                .shutdown(std::net::Shutdown::Write)
                .expect("peer half-close");
        });
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reader = spawn_sink_collector(
            reader,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            std::sync::Arc::clone(&received),
        );
        FourMibBurst {
            writer,
            reader,
            received,
        }
    }

    fn dispatch_direction_visits(
        serving: &mut ServingLoop,
        direction: RelayBudgetDirection,
        generation: u64,
    ) {
        match direction {
            RelayBudgetDirection::Upstream => {
                serving
                    .dispatch_readiness(
                        client_token(generation, 0),
                        Readiness {
                            readable: true,
                            ..Readiness::none()
                        },
                    )
                    .expect("client-readable visit");
                serving
                    .dispatch_readiness(
                        upstream_token(generation, 0),
                        Readiness {
                            writable: true,
                            ..Readiness::none()
                        },
                    )
                    .expect("upstream-writable visit");
            }
            RelayBudgetDirection::Downstream => {
                serving
                    .dispatch_readiness(
                        upstream_token(generation, 0),
                        Readiness {
                            readable: true,
                            ..Readiness::none()
                        },
                    )
                    .expect("upstream-readable visit");
                serving
                    .dispatch_readiness(
                        client_token(generation, 0),
                        Readiness {
                            writable: true,
                            ..Readiness::none()
                        },
                    )
                    .expect("client-writable visit");
            }
        }
    }

    #[test]
    fn four_mib_up_stream_survives_budget_split_visits_byte_conserved() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let payload = test_offset_pattern(4 * 1024 * 1024, 3);
            let burst = spawn_four_mib_burst(
                stage_four_mib_relay(serving, RelayBudgetDirection::Upstream),
                &payload,
            );
            let generation = serving.slots[0].slot_gen;
            let start = Instant::now();
            while burst.received.lock().unwrap().len() < payload.len() {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "4 MiB up relay never reached the sink: got {}",
                    burst.received.lock().unwrap().len()
                );
                dispatch_direction_visits(serving, RelayBudgetDirection::Upstream, generation);
                if serving.slots[0].upstream.is_none() {
                    break;
                }
            }
            burst.writer.join().expect("peer writer");
            serving.close_slot(0);
            burst.reader.join().expect("sink reader");
            let got = burst.received.lock().unwrap().clone();
            assert_eq!(
                got.len(),
                payload.len(),
                "bytes relayed across budget-split visits must be conserved end to end"
            );
        });
    }

    #[test]
    fn four_mib_down_stream_survives_budget_split_visits_byte_conserved() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let payload = test_offset_pattern(4 * 1024 * 1024, 6);
            let burst = spawn_four_mib_burst(
                stage_four_mib_relay(serving, RelayBudgetDirection::Downstream),
                &payload,
            );
            let generation = serving.slots[0].slot_gen;
            let start = Instant::now();
            while burst.received.lock().unwrap().len() < payload.len() {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "4 MiB down relay never reached the client: got {}",
                    burst.received.lock().unwrap().len()
                );
                dispatch_direction_visits(serving, RelayBudgetDirection::Downstream, generation);
                if serving.slots[0].client.is_none() {
                    break;
                }
            }
            burst.writer.join().expect("origin writer");
            serving.close_slot(0);
            burst.reader.join().expect("client reader");
            let got = burst.received.lock().unwrap().clone();
            assert_eq!(
                got, payload,
                "down bytes relayed across budget-split visits must arrive byte-exact"
            );
        });
    }

    fn connect_orphan_client() -> mio::net::TcpStream {
        let peer_l = StdListener::bind("127.0.0.1:0").expect("peer bind");
        let peer_addr = peer_l.local_addr().expect("peer addr");
        mio::net::TcpStream::connect(peer_addr).expect("client connect")
    }

    fn stage_gateopening_drain(
        serving: &mut ServingLoop,
        up: mio::net::TcpStream,
        client: mio::net::TcpStream,
    ) {
        let index = 0;
        {
            let ws = &mut serving.slots[index];
            ws.upstream = Some(up);
            ws.client = Some(client);
            ws.stage = SlotStage::WritingHello;
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.fwd = 0;
            ws.gate.on_connect_head(4);
            ws.gate.on_authorized();
            ws.gate.on_upstream_connected();
            ws.gate.on_response_ok();
            ws.gate.on_hello_validated(ValidatedHello::test_new(1024));

            ws.buf[..4].copy_from_slice(b"HEAD");
            let hello_region = test_offset_pattern(1020, 11);
            ws.buf[4..1024].copy_from_slice(&hello_region);
            let payload_region = test_offset_pattern(HOLD_CAP - 1024, 12);
            let mut filled = 1024;
            while filled < ws.buf.len() {
                let chunk = (ws.buf.len() - filled).min(1024);
                let window = filled - 1024;
                ws.buf[filled..filled + chunk]
                    .copy_from_slice(&payload_region[window..window + chunk]);
                filled += chunk;
            }
            ws.buf_len = ws.buf.len();
        }
        serving.register_upstream(index).expect("register up");
        serving.register_client(index).expect("register client");
    }

    fn dispatch_one_gate_crossing_visit(
        serving: &mut ServingLoop,
        index: usize,
    ) -> (u16, u32, usize, bool, SlotStage) {
        serving.in_batch = true;
        serving.batch_gen = serving.batch_gen.wrapping_add(1);
        let token = upstream_token(serving.slots[index].slot_gen, index);
        serving
            .dispatch_readiness(
                token,
                Readiness {
                    writable: true,
                    ..Readiness::none()
                },
            )
            .expect("one gate-crossing upstream-writable token");
        let consumed = match serving.visit {
            VisitState::Live { ops, bytes, .. } => (ops, bytes),
            VisitState::Idle => {
                unreachable!("the gate-crossing visit stays live until end of batch")
            }
        };
        let fwd_after = serving.slots[index].fwd;
        let gate_open = serving.slots[index].gate.is_open();
        let stage_after = serving.slots[index].stage;
        serving.in_batch = false;
        (consumed.0, consumed.1, fwd_after, gate_open, stage_after)
    }

    #[test]
    fn second_gateopening_drain_shares_the_single_visit_budget() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let (sink_stream, up) = sink_pair();
            let _ = sink_stream.set_read_timeout(Some(Duration::from_millis(50)));
            let client = connect_orphan_client();
            let index = 0;
            stage_gateopening_drain(serving, up, client);
            assert!(
                !serving.slots[index].gate.is_open(),
                "the gate must still be closed before the crossing visit"
            );

            let _ = sink_stream.set_nonblocking(true);

            let (ops, bytes, fwd_after, gate_open, stage_after) =
                dispatch_one_gate_crossing_visit(serving, index);

            assert!(
                gate_open && matches!(stage_after, SlotStage::Relay),
                "the single visit must succeed in opening the gate prior to relay (gate={gate_open})"
            );
            assert!(
                ops <= 16 && bytes <= 64 * 1024,
                "pre-open drain + post-open second drain must share ONE visit budget: {ops} ops / {bytes} bytes"
            );
            assert!(
                fwd_after > 1024,
                "the crossing visit must forward past the validated hello boundary (fwd {fwd_after})"
            );
            assert_eq!(
                serving.slots[index].down_len, 0,
                "the up-flow gate must open before any downstream read occurs in the visit"
            );
        });
    }
}

mod sigterm_shutdown {
    use super::*;

    #[test]
    fn sigterm_first_observation_enters_draining_and_stops_admission() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let client = connect(port);
            pump_until_admitted(
                serving,
                "a connecting client must be admitted before the signal",
            );
            assert!(
                serving.listener.is_some(),
                "admission is open before the first SIGTERM"
            );

            serving
                .signal_wake_mut()
                .expect("the serving owns the self-pipe write end")
                .write_all(&[1])
                .expect("write the signal byte into the self-pipe");
            pump_until(
                serving,
                "a self-pipe signal to reach draining through the shared poll",
                ServingLoop::is_shutdown,
            );
            assert!(
                matches!(serving.shutdown(), Shutdown::Draining { .. }),
                "the first SIGTERM must enter the draining phase"
            );
            assert_eq!(
                serving.signal_read_error(),
                None,
                "a healthy self-pipe drain must not name a real read error"
            );
            assert!(
                serving.listener.is_none(),
                "the listener must be dropped, so no later connection can be accepted"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "a pending setup is closed at the first signal; established tunnels drain"
            );
            assert!(
                !serving.storage().dns().has_active_exchange(),
                "the retained DNS transport is cancelled at the first signal"
            );
            drop(client);
        });
    }

    #[test]
    fn sigterm_repeat_does_not_extend_the_deadline() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            serving.on_sigterm().expect("first SIGTERM observation");
            let Shutdown::Draining { deadline: first } = serving.shutdown() else {
                panic!("first SIGTERM must enter draining");
            };
            std::thread::sleep(Duration::from_millis(5));
            serving.on_sigterm().expect("second SIGTERM observation");
            let Shutdown::Draining { deadline: second } = serving.shutdown() else {
                panic!("state must stay draining after a second SIGTERM");
            };
            assert_eq!(
                first, second,
                "a later SIGTERM never extends the fixed shutdown deadline"
            );
        });
    }

    #[test]
    fn sigterm_clean_drain_exits_zero_when_no_tunnels() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            serving.on_sigterm().expect("first SIGTERM observation");
            assert_eq!(serving.storage().occupied(), 0);
            assert_eq!(
                serving.shutdown_exit(),
                Some(ShutdownExit::Drained),
                "an empty drain after the first signal is a clean exit"
            );
            assert_eq!(ShutdownExit::Drained.code(), 0);
        });
    }

    #[test]
    fn sigterm_deadline_force_closes_remaining_sockets_and_exits_seventy() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");
            serving.slots[0].stage = SlotStage::Relay;

            serving.on_sigterm().expect("first SIGTERM observation");
            assert_eq!(
                serving.storage().occupied(),
                1,
                "an established relay keeps draining and is not closed by the signal itself"
            );
            assert_eq!(
                serving.shutdown_exit(),
                None,
                "while a tunnel occupies a slot before the deadline, the owner keeps draining"
            );

            serving.set_shutdown_deadline(Instant::now() - Duration::from_millis(1));
            assert_eq!(
                serving.shutdown_exit(),
                Some(ShutdownExit::Forced),
                "once the fixed deadline passes, remaining sockets are closed as a failure"
            );
            assert_eq!(ShutdownExit::Forced.code(), 70);
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the forced closure releases every remaining occupied socket"
            );
            drop(client);
        });
    }

    #[test]
    fn sigterm_folds_shutdown_deadline_into_the_idle_poll_wait() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            assert_eq!(
                serving.poll_timeout(),
                None,
                "idle serving with no traffic/DNS/log has no wait"
            );
            serving.on_sigterm().expect("first SIGTERM observation");
            let wait = serving
                .poll_timeout()
                .expect("an idle drain must still wake at the shutdown deadline");
            assert!(
                wait <= Duration::from_secs(8),
                "the drain wait is bounded by the fixed 8s grace from the first observation, got {wait:?}"
            );
        });
    }

    #[test]
    fn sigterm_dispatch_priority_no_accept_after_first_signal() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let client = connect(port);
            pump_until_admitted(serving, "the connecting client must be admitted");

            serving.on_sigterm().expect("first SIGTERM observation");
            let raw = 0;
            serving
                .dispatch_readiness(
                    Token(raw),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("stale listener readiness after the signal");
            assert_eq!(
                serving.storage().occupied(),
                0,
                "no admissions may occur after the first signal"
            );
            assert!(
                matches!(serving.shutdown(), Shutdown::Draining { .. }),
                "the owner stays in draining after a stale listener wake"
            );
            drop(client);
        });
    }

    #[cfg(feature = "alloc-witness")]
    #[test]
    fn sigterm_shutdown_path_spends_zero_allocations() {
        std::thread::Builder::new()
            .name("shutdown-alloc-witness".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(shutdown_alloc_witness_body)
            .expect("spawn shutdown alloc witness")
            .join()
            .expect("shutdown alloc witness thread");
    }
}

mod enforcement {
    use super::*;

    #[test]
    fn any_illegal_all_latches_before_further_io_stops_admission_and_closes_pending() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "all", "notify", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let mut a = connect(port);
            a.write_all(b"CONNECT sub.example.org:44")
                .expect("partial head A");
            pump_until_admitted(
                serving,
                "a partial CONNECT head must hold an admitted pending seat",
            );
            assert!(!serving.storage().enforcement().block_all());

            let mut b = connect(port);
            b.write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("head B1");
            pump_until(
                serving,
                "the first offender's AnyIllegal fact to be counted",
                |serving| {
                    serving
                        .storage()
                        .enforcement()
                        .counters()
                        .facts_any_illegal(AnyIllegalCause::HostNotAllowlisted)
                        >= 1
                },
            );
            let mut b2 = connect(port);
            b2.write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("head B2");
            pump_until(
                serving,
                "the second offender's AnyIllegal fact to be counted",
                |serving| {
                    serving
                        .storage()
                        .enforcement()
                        .counters()
                        .facts_any_illegal(AnyIllegalCause::HostNotAllowlisted)
                        >= 2
                },
            );
            let mut b3 = connect(port);
            b3.write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("head B3");
            pump_until(
                serving,
                "the third AnyIllegal with scope all to latch",
                |serving| serving.storage().enforcement().block_all(),
            );
            assert!(
                serving.storage().enforcement().block_all(),
                "the third AnyIllegal with scope all must latch before erasure"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the latch must close the pending A seat and the offenders before any further I/O"
            );

            let bb = read_until(&mut b3, b"\r\n\r\n");
            assert!(
                bb.is_empty(),
                "after Block All the offender must receive no 403 and no bytes at all (EOF/RST), got {bb:?}"
            );

            a.set_nonblocking(true).expect("A nonblocking");
            let mut probe = [0u8; 8];
            match a.read(&mut probe) {
                Ok(0) => {}
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::ConnectionReset => {}
                other => panic!("pending A must be closed without a response, got {other:?}"),
            }

            serving
                .dispatch_readiness(
                    Token(0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("stale listener readiness after the latch");
            assert_eq!(
                serving.storage().occupied(),
                0,
                "no admission happens after the catch-all latch"
            );
        });
    }

    #[test]
    fn validated_early_data_flare_is_reporting_only_and_setup_still_terminates() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "connection", "notify", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let _client = connect(port);
            pump_until_admitted(serving, "boot traffic admitted");
            fabric_validated_early_data(serving, Some(5));
            {
                let ws = &mut serving.slots[0];
                ws.gate.on_response_ok();
                ws.gate.on_hello_validated(ValidatedHello::test_new(10));
            }
            let token = upstream_token(serving.slots[0].slot_gen, 0);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        writable: false,
                        ..Readiness::none()
                    },
                )
                .expect("early origin data");

            assert_eq!(
                serving.storage().occupied(),
                0,
                "Notify never delays the mandatory denial"
            );
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .actions_notify(ordinal),
                1
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .actions_domain_block(ordinal),
                0
            );
            assert!(
                !serving.storage().enforcement().is_blocked(ordinal),
                "Notify must not mark the domain blocked"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_unknown(UnknownReason::NotYetValidated),
                0
            );
        });
    }

    #[test]
    fn prevalidated_early_data_folds_unknown_without_any_block() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "connection", "block", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let _client = connect(port);
            pump_until_admitted(serving, "boot traffic admitted");
            fabric_validated_early_data(serving, Some(5));
            serving.slots[0].approved = None;
            let token = upstream_token(serving.slots[0].slot_gen, 0);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        writable: false,
                        ..Readiness::none()
                    },
                )
                .expect("pre-validated early data");

            assert_eq!(
                serving.storage().occupied(),
                0,
                "the anomaly still terminates setup as EvidenceInsufficient"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_unknown(UnknownReason::NotYetValidated),
                1,
                "missing validated identity folds Unknown(NotYetValidated), never a block verdict"
            );
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            assert!(
                !serving.storage().enforcement().is_blocked(ordinal),
                "EvidenceInsufficient must not mark any domain blocked"
            );
            assert!(
                !serving.storage().enforcement().block_all(),
                "EvidenceInsufficient must not set the All latch"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .actions_domain_block(ordinal),
                0
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_any_illegal_total(),
                0,
                "the anomaly is not AnyIllegal and carries no Block effect"
            );
        });
    }

    #[test]
    /// A validated early-data anomaly on a slot whose (host, port) pair is not an
    /// allowlist entry must fold to `Unattributed` — never a panic and never a
    /// wrong ordinal attribution (defensive fallback).
    fn early_data_on_unconfigured_pair_folds_unattributed() {
        let port = ephemeral_port();
        let cfg = cfg_two_ports(port, "block", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let _client = connect(port);
            pump_until_admitted(serving, "boot traffic admitted");
            fabric_validated_early_data_pair(serving, 0, b"a.example", 9999, Some(5));
            {
                let ws = &mut serving.slots[0];
                ws.gate.on_response_ok();
                ws.gate.on_hello_validated(ValidatedHello::test_new(10));
            }
            let token = upstream_token(serving.slots[0].slot_gen, 0);
            serving
                .dispatch_readiness(
                    token,
                    Readiness {
                        readable: true,
                        writable: false,
                        ..Readiness::none()
                    },
                )
                .expect("early origin data");

            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_unknown(UnknownReason::Unattributed),
                1,
                "an unconfigured pair folds Unattributed, never a fabricated ordinal"
            );
            let first = serving
                .storage()
                .ordinal_for_pair(
                    &ApprovedHostname::normalize(b"a.example").expect("normalize"),
                    443,
                )
                .expect("first ordinal");
            let second = serving
                .storage()
                .ordinal_for_pair(
                    &ApprovedHostname::normalize(b"a.example").expect("normalize"),
                    8443,
                )
                .expect("second ordinal");
            assert!(
                !serving.storage().enforcement().is_blocked(first)
                    && !serving.storage().enforcement().is_blocked(second),
                "an unconfigured pair must not block any configured ordinal"
            );
        });
    }

    pub(super) fn blocked_pair_config(port: u16) -> crate::config::Config {
        let doc = format!(
            "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"block\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[allowed_fqdn.\"a.example:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"block\", scope = \"fqdn\" }}\ndns_assurance = \"resolver_trusted\"\n[allowed_fqdn.\"a.example:8443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"block\", scope = \"fqdn\" }}\ndns_assurance = \"resolver_trusted\"\n"
        );
        crate::config::parse_config_document(&doc).expect("valid two-port ja4-block config")
    }

    fn seed_ja4_baseline_overflow(serving: &mut ServingLoop, blocked: DomainOrdinal) {
        for i in 0..MAX_ADDRESSES - 1 {
            let mut synthetic = [b'x'; 36];
            synthetic[0] = b'a' + u8::try_from(i).expect("addr index fits u8");
            assert_eq!(
                serving.ja4_baseline.record(blocked, synthetic),
                BaselineOutcome::Changed,
                "each fresh synthetic JA4 changes the exact pair's set"
            );
        }
    }

    fn assert_ja4_domain_latch(
        serving: &ServingLoop,
        blocked: DomainOrdinal,
        sibling: DomainOrdinal,
    ) {
        assert!(
            serving.storage().enforcement().is_blocked(blocked),
            "the Domain-scope ja4 decision must latch the exact 443 pair blocked"
        );
        assert!(
            !serving.storage().enforcement().is_blocked(sibling),
            "the sibling 8443 pair must stay unblocked"
        );
        assert_eq!(
            serving
                .storage()
                .enforcement()
                .counters()
                .actions_domain_block(blocked),
            1,
            "the Domain-scope ja4 decision counts one domain block"
        );
    }

    fn arm_blocked_pair_connect(serving: &mut ServingLoop, port: u16) -> (TcpStream, usize) {
        let client = connect(port);
        pump_until(
            serving,
            "an in-setup slot reading the blocked CONNECT head",
            |serving| {
                serving
                    .slots
                    .iter()
                    .any(|slot| slot.handle.is_some() && slot.stage == SlotStage::ReadingConnect)
            },
        );
        let index = serving
            .slots
            .iter()
            .position(|slot| slot.handle.is_some() && slot.stage == SlotStage::ReadingConnect)
            .expect("an in-setup slot reading the blocked CONNECT head");
        (client, index)
    }

    fn exhaust_blocked_pair_ledger(serving: &mut ServingLoop, index: usize) {
        use crate::dns::cache::Family;
        let handle = serving.slots[index].handle.take().expect("in-setup handle");
        for _ in 0..crate::runtime::tunnel::MAX_UPSTREAM_ATTEMPTS {
            serving
                .storage_mut()
                .record_attempt(&handle, Family::A)
                .expect("ledger record against the granted slot");
        }
        let request = serving.slots[index]
            .parser
            .result()
            .copied()
            .expect("parsed request")
            .expect("valid request");
        let resolved = serving.storage().resolve_request(&request);
        assert_eq!(
            serving
                .storage()
                .decide(&handle, &resolved, Instant::now())
                .expect("decision on the exhausted ledger"),
            AdmissionVerdict::CandidatesExhausted,
            "the exhausted ledger alone would refuse DialFailed/502"
        );
        serving.slots[index].handle = Some(handle);
        serving.run_decision(index).expect("blocked-pair decision");
    }

    fn assert_forbidden_refusal_record(serving: &ServingLoop, blocked: DomainOrdinal) {
        let text = last_reject_record(serving, "forbidden");
        assert!(
            text.contains("hostname=\"a.example\""),
            "the Forbidden reject record must carry the requested hostname: {text}"
        );
        assert_eq!(
            serving
                .storage()
                .enforcement()
                .counters()
                .refusals_blocked_domain(blocked),
            1,
            "the once-minted block precheck must record the blocked-domain refusal"
        );
    }

    #[test]
    fn blocked_pair_forbids_before_exhausted_ledger_through_real_decision() {
        use crate::inspection::connect::ConnectParseStep;
        let port = ephemeral_port();
        let cfg = blocked_pair_config(port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            let wire_a = hello_wire(b"a.example", false);
            let wire_b = hello_wire_ext(
                b"a.example",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x32])],
            );

            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_a, "a.example");
            let host = ApprovedHostname::normalize(b"a.example").expect("normalize");
            let blocked = serving
                .storage()
                .ordinal_for_pair(&host, 443)
                .expect("443 ordinal");
            let sibling = serving
                .storage()
                .ordinal_for_pair(&host, 8443)
                .expect("8443 ordinal");
            assert!(
                !serving.storage().enforcement().is_blocked(blocked),
                "a first-seen seeding must not latch the blocked bit"
            );

            seed_ja4_baseline_overflow(serving, blocked);

            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_b, "a.example");
            assert_ja4_domain_latch(serving, blocked, sibling);

            let (mut client, index) = arm_blocked_pair_connect(serving, port);
            match serving.slots[index]
                .parser
                .feed(b"CONNECT a.example:443 HTTP/1.1\r\n\r\n")
                .expect("blocked-pair head feed")
            {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("the full head must parse to completion"),
            }
            exhaust_blocked_pair_ledger(serving, index);
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 403"),
                "the blocked exact pair must Forbid (403) before the exhausted ledger 502, got {body:?}"
            );
            assert_forbidden_refusal_record(serving, blocked);
        });
    }

    /// Spends the single writable edge a fresh client registration delivers,
    /// while no downstream payload is staged. A payload staged afterwards can
    /// then only be drained by the arm a test dispatches on purpose, never by
    /// the registration's own edge.
    fn spend_registration_writable_edge(serving: &mut ServingLoop) {
        pump(serving, 2);
    }

    fn stage_blocked_relay_payload(serving: &mut ServingLoop, up: mio::net::TcpStream) {
        let index = 0;
        {
            let ws = &mut serving.slots[index];
            ws.upstream = Some(up);
            ws.head_len = 4;
            ws.buf_base = 0;
            ws.buf_len = 8;
            ws.fwd = 4;
            ws.buf[..8].copy_from_slice(b"UPSTRM00");
            ws.down[..16].copy_from_slice(b"DOWNSTRM00XXXXXX");
            ws.down_len = 16;
            ws.down_off = 0;
            ws.stage = SlotStage::Relay;
            ws.gate.on_connect_head(4);
            ws.gate.on_authorized();
            ws.gate.on_upstream_connected();
            ws.gate.on_response_ok();
        }
        serving.register_upstream(index).expect("register upstream");
    }

    fn assert_pending_relay_payload(serving: &ServingLoop) {
        let index = 0;
        assert_eq!(
            serving.slots[index].buf_len, 8,
            "a payload is pending client->upstream before the latch"
        );
        assert_eq!(
            serving.slots[index].down_len, 16,
            "a payload is pending upstream->client before the latch"
        );
    }

    fn drive_block_all_latch(serving: &mut ServingLoop, port: u16) {
        for _ in 0..3 {
            let mut evil = connect(port);
            evil.write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("evil head");
            pump(serving, 40);
        }
        pump_until(serving, "the AnyIllegal All latch to fire", |serving| {
            serving.storage().enforcement().block_all()
        });
    }

    fn dispatch_stale_client_writable(serving: &mut ServingLoop, index: usize) {
        let ctoken = client_token(serving.slots[index].slot_gen, index);
        serving
            .dispatch_readiness(
                ctoken,
                Readiness {
                    writable: true,
                    ..Readiness::none()
                },
            )
            .expect("stale client writable handled");
    }

    #[test]
    fn block_all_guard_refuses_pending_relay_write_after_latch() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "all", "notify", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let mut relay_client = connect(port);
            pump_until_admitted(serving, "relay client admitted before the latch");
            spend_registration_writable_edge(serving);
            let index = 0;
            let (_sink_stream, up) = sink_pair();
            stage_blocked_relay_payload(serving, up);
            assert_pending_relay_payload(serving);

            drive_block_all_latch(serving, port);
            assert!(
                serving.storage().enforcement().block_all(),
                "the AnyIllegal All latch fires"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the latch closed the relay slot and its pending payload"
            );

            dispatch_stale_client_writable(serving, index);
            assert_eq!(
                serving.storage().occupied(),
                0,
                "post-latch client writable refuses instead of draining the pending payload"
            );
            assert!(serving.storage().enforcement().block_all());

            relay_client
                .set_nonblocking(true)
                .expect("client nonblocking");
            let mut probe = [0u8; 32];
            match relay_client.read(&mut probe) {
                Ok(0) => {}
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::ConnectionReset => {}
                Ok(n) => panic!(
                    "the relay client must receive 0 of the pending payload after Block All, got {n} bytes {:?}",
                    &probe[..n]
                ),
                Err(other) => panic!("relay client read failed: {other:?}"),
            }
        });
    }

    fn trip_block_all_with_evil_connects(serving: &mut ServingLoop, port: u16) {
        for _ in 0..3 {
            let mut evil = connect(port);
            evil.write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("evil head");
            pump(serving, 30);
        }
        pump_until(serving, "the AnyIllegal All latch to fire", |serving| {
            serving.storage().enforcement().block_all()
        });
    }

    fn arm_latch_relay_slot(serving: &mut ServingLoop, client: mio::net::TcpStream) {
        let ws = &mut serving.slots[0];
        ws.client = Some(client);
        ws.down_off = 0;
        ws.down[..16].copy_from_slice(b"DOWNSTRM00XXXXXX");
        ws.down_len = 16;
        ws.stage = SlotStage::Relay;
        ws.gate.on_connect_head(4);
        ws.gate.on_authorized();
        ws.gate.on_upstream_connected();
        ws.gate.on_response_ok();
    }

    #[test]
    fn client_writable_latch_guard_closes_live_relay_without_draining() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "all", "notify", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            trip_block_all_with_evil_connects(serving, port);
            assert!(serving.storage().enforcement().block_all());
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the synchronous sweep closed every slot before the fault is injected"
            );

            let (client, mut reader) = relay_peer_pair();
            arm_latch_relay_slot(serving, client);
            assert!(
                serving.slots[0].client.is_some()
                    && matches!(serving.slots[0].stage, SlotStage::Relay),
                "the fault-injected relay slot is live after the sweep"
            );

            let ctoken = client_token(serving.slots[0].slot_gen, 0);
            serving
                .dispatch_readiness(
                    ctoken,
                    Readiness {
                        writable: true,
                        ..Readiness::none()
                    },
                )
                .expect("post-latch client writable handled through the guard");
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Idle | SlotStage::Closing),
                "the latch guard must close the live slot without any I/O"
            );
            assert!(
                serving.slots[0].client.is_none(),
                "the latch guard released the fault-injected slot"
            );

            reader.set_nonblocking(true).expect("reader nonblocking");
            let mut probe = [0u8; 32];
            match reader.read(&mut probe) {
                Ok(0) => {}
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::ConnectionReset => {}
                Ok(n) => panic!(
                    "the post-latch client-writable guard must not drain the pending payload, got {n} bytes"
                ),
                Err(other) => panic!("reader read failed: {other:?}"),
            }
        });
    }

    #[test]
    fn accept_all_latch_guard_holds_with_listener_re_attached() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "all", "notify", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            trip_block_all_with_evil_connects(serving, port);
            assert!(serving.storage().enforcement().block_all());
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the latch closed every admitted flow before the fault is injected"
            );

            let back_port = ephemeral_port();
            let listener = TcpListener::bind(SocketAddr::new(
                IpAddr::V4([127, 0, 0, 1].into()),
                back_port,
            ))
            .expect("re-attach bind");
            serving
                .attach_listener(listener)
                .expect("attach listener after the latch");
            let pending = connect(back_port);
            std::thread::sleep(Duration::from_millis(20));
            serving.progress.work_since_recheck = 0;
            serving
                .dispatch_readiness(
                    Token(0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("post-latch listener readiness handled through the guard");
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the accept_all latch guard must hold admission even with a live listener and a pending connection"
            );
            drop(pending);
        });
    }

    #[test]
    fn internal_missing_approval_is_unknown_closes_locally_and_unrelated_flow_survives() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "all", "notify", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let wire = hello_wire(b"sub.example.org", false);
            {
                let ws = &mut serving.slots[0];
                ws.buf_base = 0;
                ws.buf_len = wire.len();
                ws.buf[..wire.len()].copy_from_slice(&wire);
                ws.parse_rel = 0;
                ws.insp_rel = 0;
                ws.head_len = 0;
                ws.hello_consumed = 0;
                ws.fwd = 0;
                ws.approved = None;
                ws.stage = SlotStage::ValidatingHello;
                ws.gate.on_connect_head(0);
                ws.gate.on_authorized();
                ws.gate.on_upstream_connected();
                ws.gate.on_response_ok();
            }
            fabric_relay_slot(serving, 1, b"sub.example.org", b"KEEP-00");
            serving.buffer_and_validate(0, &[]);
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Idle),
                "the internal-fault slot closes locally"
            );
            assert!(
                matches!(serving.slots[1].stage, SlotStage::Relay),
                "an unrelated live flow survives the internal absence"
            );
            assert!(
                !serving.storage().enforcement().block_all(),
                "missing approved evidence must never latch Block All"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_any_illegal_total(),
                0,
                "no AnyIllegal folds for absent approved evidence"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_unknown(UnknownReason::MissingParseResult),
                1,
                "the absent approved evidence folds exactly one truthful Unknown"
            );
        });
    }

    #[test]
    fn internal_missing_complete_hello_is_unknown_and_never_latches() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "all", "notify", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            {
                let ws = &mut serving.slots[0];
                ws.approved = ApprovedHostname::normalize(b"sub.example.org");
                ws.stage = SlotStage::ValidatingHello;
                ws.gate.on_connect_head(0);
                ws.gate.on_authorized();
                ws.gate.on_upstream_connected();
                ws.gate.on_response_ok();
            }
            serving.hello_complete(0);
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Idle),
                "the internal-fault slot closes locally"
            );
            assert!(
                !serving.storage().enforcement().block_all(),
                "missing complete-hello evidence must never latch Block All"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_any_illegal_total(),
                0,
                "no AnyIllegal folds for absent hello-result evidence"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_unknown(UnknownReason::MissingParseResult),
                1,
                "the absent hello result folds exactly one truthful Unknown"
            );
        });
    }

    #[test]
    fn pre200_block_all_retains_available_reject_context() {
        check_pre200_block_all(b"GET / HTTP/1.1\r\n\r\n", "bad_request", "");
        check_pre200_block_all(
            b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n",
            "forbidden",
            " hostname=\"evil.example.net\"",
        );
    }

    fn check_pre200_block_all(head: &'static [u8], reason: &'static str, hostname: &'static str) {
        let cfg = cfg_doc1(1, "all", "notify", "connection").with_kernel_assigned_test_listener();
        with_serving_stack_cfg(0, cfg, move |serving| {
            let port = serving
                .listener
                .as_ref()
                .expect("listener")
                .local_addr()
                .expect("address")
                .port();
            for attempt in 1..=3 {
                let mut client = admitted_client(serving, port);
                let peer = client.local_addr().expect("admitted peer address");
                let before = serving.storage().logs().len();
                client.write_all(head).expect("write rejected head");
                pump_until_seats(serving, 0, "release rejected seat");
                assert_eq!(
                    serving.block_all_latched(),
                    attempt == 3,
                    "{reason} latch threshold"
                );
                client
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .expect("refusal timeout");
                let mut response = Vec::new();
                client.read_to_end(&mut response).expect("refusal EOF");
                let expected: &[u8] = match (attempt, reason) {
                    (3, _) => b"",
                    (_, "forbidden") => b"HTTP/1.1 403",
                    _ => b"HTTP/1.1 400",
                };
                assert_eq!(
                    &response[..response.len().min(expected.len().max(1))],
                    expected,
                    "{reason} wire reply"
                );
                assert_eq!(
                    serving.storage().logs().len(),
                    before + 1,
                    "one rejection warning"
                );
                let warning = last_reject_record(serving, reason);
                let fields = format!(" reason=\"{reason}\" client=\"{peer}\"{hostname}");
                assert!(
                    warning.starts_with("level=warn kind=reject ")
                        && warning.trim_end().ends_with(&fields),
                    "{reason} attempt {attempt}, expected {fields}: {warning}"
                );
            }
        });
    }

    #[test]
    fn block_all_tls_rejection_keeps_the_triggering_peer_and_hostname() {
        let cfg = cfg_doc1(1, "all", "notify", "connection").with_kernel_assigned_test_listener();
        with_serving_stack_cfg(0, cfg, |serving| {
            let port = serving
                .listener
                .as_ref()
                .expect("proxy listener")
                .local_addr()
                .expect("bound proxy address")
                .port();
            let wrong_sni = hello_wire(b"evil.example.net", false);
            for attempt in 1..=3 {
                let mut client = admitted_client(serving, port);
                let peer = client.local_addr().expect("triggering client address");
                let (mut origin, upstream) = sink_pair();
                wait_upstream_connected(&upstream);
                serving.slots[0].upstream = Some(upstream);
                serving.slots[0].dest_ip = Some(NumericAddr::V4([127, 0, 0, 1].into()));
                let logs_before = serving.storage().logs().len();
                let ja4_before = serving.storage().enforcement().counters().facts_ja4_seed();

                drive_hello(serving, &wrong_sni, "sub.example.org");

                assert_eq!(
                    serving.storage().enforcement().block_all(),
                    attempt == 3,
                    "only the third TLS rejection crosses the Block All threshold"
                );
                assert_eq!(
                    serving.storage().occupied(),
                    0,
                    "TLS denial releases the seat"
                );
                for stream in [&mut client, &mut origin] {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .expect("closure timeout");
                    assert_eq!(
                        stream.read(&mut [0]).expect("read closure"),
                        0,
                        "denial closes without forwarding bytes"
                    );
                }
                assert_eq!(
                    serving.storage().enforcement().counters().facts_ja4_seed(),
                    ja4_before,
                    "invalid SNI must not seed a JA4 baseline"
                );
                assert_eq!(
                    serving.storage().logs().len(),
                    logs_before + 1,
                    "each denial must enqueue one warning"
                );
                let warning = last_reject_record(serving, "tls_validation");
                assert!(
                    warning.starts_with("level=warn kind=reject ")
                        && warning.contains(&format!(" client=\"{peer}\""))
                        && warning.contains(" hostname=\"sub.example.org\""),
                    "TLS rejection {attempt} must retain its admitted peer {peer} and approved hostname: {warning}"
                );
            }
        });
    }

    #[test]
    fn genuine_malformed_hello_still_projects_any_illegal_and_latches_scope_all() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "all", "notify", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let wire = hello_wire(b"evil.example.net", false);
            let mut insp = ClientHelloInspector::new();
            assert!(matches!(
                insp.feed(&wire),
                Ok(HelloParseStep::Complete { .. })
            ));
            let approved = ApprovedHostname::normalize(b"sub.example.org");
            assert_eq!(
                client_hello::validate(
                    insp.hello().expect("parsed hello"),
                    &approved.expect("approx"),
                    false,
                ),
                Err(client_hello::ClientHelloError::ServerNameMismatch),
                "the fixture must fail validation only on the SNI, not on parsing"
            );
            for _ in 0..3 {
                drive_hello(serving, &wire, "sub.example.org");
            }
            assert!(
                serving.storage().enforcement().block_all(),
                "a genuine malformed-hello denial must still latch Block All at scope all"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_any_illegal(AnyIllegalCause::TlsProfile(
                        HelloRejectReason::ServerNameMismatch
                    )),
                3,
                "the genuine denial folds as AnyIllegal by its exact hello-reject discriminant"
            );
            assert_eq!(
                serving.storage().enforcement().counters().unknown_total(),
                0,
                "no Unknown folds for a genuine malformed-client denial"
            );
        });
    }

    #[cfg(all(test, feature = "alloc-witness"))]
    #[test]
    fn block_all_latch_closure_spends_zero_allocations() {
        enforcement_witness_thread(|| {
            let port = ephemeral_port();
            let cfg = cfg_doc1(port, "all", "notify", "connection");
            let mut serving = serve_on_cfg(port, &cfg);
            let mut pending = connect(port);
            pending
                .write_all(b"CONNECT sub.example.org:44")
                .expect("partial head A");
            pump(&mut serving, 20);
            assert_eq!(serving.storage().occupied(), 1, "pending seat admitted");

            let mut relay_client = connect(port);
            pump(&mut serving, 20);
            assert_eq!(serving.storage().occupied(), 2, "relay client admitted");
            fabric_relay_slot(&mut serving, 1, b"sub.example.org", b"DOWNSTRM00XXXXXX");
            assert!(
                serving.slots[1].down_len > 0,
                "the relay slot holds a pending downstream payload"
            );
            assert!(
                serving.slots[1].upstream.is_some() && serving.slots[1].client.is_some(),
                "the relay slot owns live client and upstream sockets"
            );

            let ((), counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
                let mut evil1 = connect(port);
                evil1
                    .write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                    .expect("head B1");
                pump(&mut serving, 30);
                assert!(
                    !serving.storage().enforcement().block_all(),
                    "the first AnyIllegal must stay BaselineOnly below the 3-fact latch (SP-001)"
                );

                let mut evil2 = connect(port);
                evil2
                    .write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                    .expect("head B2");
                pump(&mut serving, 30);
                assert!(
                    !serving.storage().enforcement().block_all(),
                    "the second AnyIllegal must stay BaselineOnly below the 3-fact latch (SP-001)"
                );

                let mut evil3 = connect(port);
                evil3
                    .write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                    .expect("head B3");
                pump(&mut serving, 30);
                assert!(
                    serving.storage().enforcement().block_all(),
                    "the third AnyIllegal with scope all must latch before erasure"
                );
                assert_eq!(
                    serving.storage().occupied(),
                    0,
                    "Block All closes the pending seat and the live relay slot"
                );
                drop(evil1);
                drop(evil2);
                drop(evil3);
            });
            assert!(
                counts.all_zero(),
                "the Block-All latch closure over real occupied slots must allocate/deallocate nothing: {counts:?}"
            );

            relay_client
                .set_nonblocking(true)
                .expect("client nonblocking");
            let mut probe = [0u8; 32];
            match relay_client.read(&mut probe) {
                Ok(0) => {}
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::ConnectionReset => {}
                Ok(n) => panic!(
                    "the live relay client must receive 0 of the pending payload after Block All, got {n} bytes"
                ),
                Err(other) => panic!("relay client read failed: {other:?}"),
            }
            drop(relay_client);
            drop(pending);
        });
    }

    #[cfg(all(test, feature = "alloc-witness"))]
    #[test]
    fn early_data_projection_spends_zero_allocations() {
        enforcement_witness_thread(|| {
            let port = ephemeral_port();
            let cfg = cfg_doc1(port, "connection", "block", "connection");
            let mut serving = serve_on_cfg(port, &cfg);

            serving.slots[0].client = Some(fresh_client_source());
            fabric_validated_early_data_at(&mut serving, 0, Some(5));
            {
                let ws = &mut serving.slots[0];
                ws.gate.on_response_ok();
                ws.gate.on_hello_validated(ValidatedHello::test_new(10));
            }

            let ((), counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
                let token = upstream_token(serving.slots[0].slot_gen, 0);
                serving
                    .dispatch_readiness(
                        token,
                        Readiness {
                            readable: true,
                            writable: false,
                            ..Readiness::none()
                        },
                    )
                    .expect("early origin data projects");
                assert_eq!(
                    serving.storage().occupied(),
                    0,
                    "early upstream data terminates setup"
                );
            });
            assert!(
                counts.all_zero(),
                "the early-data projection and close must allocate/deallocate nothing: {counts:?}"
            );
        });
    }

    #[cfg(all(test, feature = "alloc-witness"))]
    #[test]
    fn block_all_storm_sweeps_128_slots_alloc_free() {
        enforcement_witness_thread(|| {
            let port = ephemeral_port();
            let cfg = cfg_doc1(port, "all", "notify", "connection");
            let mut serving = serve_on_cfg(port, &cfg);
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            for ws in serving.slots.iter_mut() {
                ws.approved = Some(approved);
                ws.stage = SlotStage::Dialing;
            }
            let ((), counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
                for i in 0..3 {
                    let effect = serving.any_illegal(i, AnyIllegalCause::HostNotAllowlisted);
                    if i < 2 {
                        assert!(
                            matches!(effect, Effect::BaselineOnly),
                            "AnyIllegal facts below the 3-fact window must stay BaselineOnly (SP-001)"
                        );
                    } else {
                        assert!(
                            matches!(effect, Effect::Block { scope: Scope::All }),
                            "the third AnyIllegal fact latches Block All"
                        );
                    }
                }
                assert!(
                    serving.storage().enforcement().block_all(),
                    "the storm trigger latches Block All"
                );
                assert!(
                    serving
                        .slots
                        .iter()
                        .all(|s| s.stage == SlotStage::Idle || s.stage == SlotStage::Closing),
                    "the Block-All sweep must recycle every one of the 128 occupied workspaces"
                );
            });
            assert!(
                counts.all_zero(),
                "the 128-slot Block-All storm sweep must allocate/deallocate nothing: {counts:?}"
            );
        });
    }

    #[test]
    fn slot_capture_is_cleared_before_reuse_never_attributes_a_stale_generation() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "connection", "block", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            serving.storage_mut().publish_test_a(ordinal.get());

            let _first = connect(port);
            pump_until_admitted(serving, "pre-block peer admitted");
            assert!(
                serving.slots[0].capture.detail.is_none(),
                "a fresh slot carries no fact (generation {}), only the admit stamp",
                serving.slots[0].capture.generation
            );
            assert!(
                serving.slots[0].capture.generation != 0,
                "the admit stamps the slot's own new generation"
            );
            fire_early_data(serving, 0, Some(5));

            serving.close_slot(0);
            let _second = connect(port);
            pump_until_admitted(serving, "the reused slot to admit the second peer");
            assert!(
                serving.slots[0].capture.detail.is_none(),
                "a reused slot starts with no stale generation's fact"
            );
            assert_eq!(
                serving.slots[0].capture.generation, serving.slots[0].slot_gen,
                "the reused slot's capture is correlated to its own new generation"
            );
        });
    }

    #[test]
    fn production_detection_close_transfers_typed_capture_with_slot_identity_into_monitor() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "connection", "block", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            serving.storage_mut().publish_test_a(ordinal.get());

            let _first = connect(port);
            pump_until_admitted(serving, "first peer admitted");
            let _second = connect(port);
            pump_until_seats(
                serving,
                2,
                "a second peer occupies a non-zero slot so the identity pin discriminates",
            );
            assert!(
                serving.slots[1].handle.is_some(),
                "slots assign lowest-free first, so the second peer holds slot 1"
            );

            for _ in 0..3 {
                fire_early_data(serving, 1, Some(5));
            }
            let m = serving.storage().enforcement().monitor();
            assert_eq!(
                m.capture_detail_len(),
                3,
                "M3': close_slot consumed each stamped capture into the monitor (removal-sensitive)"
            );
            let cap = m.capture_detail(2).expect("correlated capture");
            assert_eq!(
                cap.slot, 1,
                "H1' pin: the capture carries the actual detection slot index 1, never ring position 0 or a hardcoded slot 0"
            );
            assert_eq!(
                cap.generation, serving.slots[1].slot_gen,
                "H1': the capture carries the per-slot generation at detection"
            );
            let detail = cap.detail;
            assert_eq!(
                detail.fact,
                CapturedFact::EarlyData(ordinal),
                "H1': the typed detection fact travels through detection -> close -> monitor"
            );
            assert_eq!(
                detail.effect,
                Effect::Block {
                    scope: Scope::Connection
                },
                "H1': the applied effect travels through detection -> close -> monitor"
            );
        });
    }

    #[test]
    fn second_detection_on_held_slot_is_suppressed_and_counted_first_relation_retained() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "connection", "block", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            serving.storage_mut().publish_test_a(ordinal.get());

            let _first = connect(port);
            pump_until_admitted(serving, "peer admitted on slot 0");
            assert!(
                serving.slots[0].capture.detail.is_none(),
                "an admitted slot carries no detection fact until the first violation"
            );

            let fact = CapturedFact::EarlyData(ordinal);
            let effect = Effect::Block {
                scope: Scope::Connection,
            };
            serving.stamp_capture(0, fact, effect);
            assert!(
                serving.slots[0].capture.detail.is_some(),
                "the first detection stamps the held slot"
            );
            assert_eq!(
                serving.storage().enforcement().monitor().capture_drops(),
                0,
                "RC2/RC3 serving: the first stamp is a real detection, never a suppression"
            );
            let generation = serving.slots[0].slot_gen;

            let second_fact = CapturedFact::AnyIllegal(AnyIllegalCause::HostNotAllowlisted);
            let second_effect = Effect::Block { scope: Scope::All };
            serving.stamp_capture(0, second_fact, second_effect);
            assert_eq!(
                serving.storage().enforcement().monitor().capture_drops(),
                1,
                "a second violation on the same still-held slot is suppressed and counted in capture_drops"
            );
            let held = serving.slots[0]
                .capture
                .detail
                .expect("the first relation stays held on the slot");
            assert_eq!(
                held.fact, fact,
                "docs/alumina-proxy.md:340 FIRST-wins: the first detection relation is retained, never overwritten by a later one"
            );
            assert_ne!(
                held.fact, second_fact,
                "a later relation with different fact never replaces the retained first"
            );
            assert_eq!(
                held.effect, effect,
                "the first relation's effect is retained"
            );
            assert_ne!(
                held.effect, second_effect,
                "a later relation's effect never replaces the retained first"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .monitor()
                    .capture_detail_len(),
                0,
                "a suppressed second detection never enters the consumed capture ring"
            );

            serving.close_slot(0);
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .monitor()
                    .capture_detail_len(),
                1,
                "close consumes exactly the one retained first capture"
            );
            let consumed = serving
                .storage()
                .enforcement()
                .monitor()
                .capture_detail(0)
                .expect("consumed first capture");
            assert_eq!(
                consumed.detail.fact, fact,
                "close consumes the retained FIRST relation, not the later suppressed one"
            );
            assert_eq!(
                consumed.detail.effect, effect,
                "consumed effect rides the first relation"
            );
            assert_eq!(consumed.slot, 0, "slot identity rides the retained capture");
            assert_eq!(
                consumed.generation, generation,
                "the detection generation rides the retained capture"
            );
        });
    }
}

mod admission {
    use super::*;

    #[test]
    /// The Peer-branch freshness fold latches the persistent
    /// "serving from a stale cache entry" monitor level bit on a Stale admission
    /// and clears it on a later Fresh admission. The helper is invoked directly
    /// against the real storage/cache/clock because a real `Peer` admission
    /// requires an actual eligible upstream dial, which is not hermetic; the
    /// one-line Peer-branch wiring itself is covered by review.
    fn peer_admission_freshness_folds_serving_stale_level_bit() {
        use crate::dns::cache::Family;
        use crate::eligibility::NumericAddr;
        use crate::inspection::connect::ConnectParseStep;
        use std::net::Ipv4Addr;
        let port = ephemeral_port();
        let upstream_port = ephemeral_port();
        let cfg = config_pair(port, upstream_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            let mut parser = crate::inspection::connect::ConnectParser::new();
            let head = format!("CONNECT sub.example.org:{upstream_port} HTTP/1.1\r\n\r\n");
            match parser.feed(head.as_bytes()).expect("head feed") {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("head should parse to completion"),
            }
            let request = parser
                .result()
                .copied()
                .expect("parsed request")
                .expect("valid request");
            let resolved = serving.storage().resolve_request(&request);
            let ordinal = resolved
                .ordinal()
                .and_then(|i| serving.storage().enforcement().control().ordinal(i));
            assert!(
                !serving.storage().enforcement().monitor().serving_stale(),
                "a fresh monitor must not be serving stale"
            );

            serving.storage_mut().publish_test_addr(
                0,
                NumericAddr::V4(Ipv4Addr::from([1, 1, 1, 1])),
                Family::A,
            );
            let receipt = serving.storage().cache_secs(Instant::now());
            let observed = serving
                .storage()
                .resolve_request(&request)
                .peer_state(Family::A, Instant::now());
            serving.note_peer_freshness(observed, ordinal, Instant::now(), 0);
            assert!(
                !serving.storage().enforcement().monitor().serving_stale(),
                "a fresh admission must not latch the stale-serving level bit"
            );

            serving
                .storage_mut()
                .mount_clock(Instant::now(), receipt + 601);
            let observed = serving
                .storage()
                .resolve_request(&request)
                .peer_state(Family::A, Instant::now());
            serving.note_peer_freshness(observed, ordinal, Instant::now(), 0);
            assert!(
                serving.storage().enforcement().monitor().serving_stale(),
                "a stale admission must latch the persistent stale-serving level bit"
            );

            serving
                .storage_mut()
                .mount_clock(Instant::now(), receipt + 259_801);
            let observed = serving
                .storage()
                .resolve_request(&request)
                .peer_state(Family::A, Instant::now());
            serving.note_peer_freshness(observed, ordinal, Instant::now(), 0);
            assert!(
                serving.storage().enforcement().monitor().serving_stale(),
                "a retired admission must not clear the persistent stale-serving level bit"
            );

            serving.storage_mut().mount_clock(Instant::now(), receipt);
            let observed = serving
                .storage()
                .resolve_request(&request)
                .peer_state(Family::A, Instant::now());
            serving.note_peer_freshness(observed, ordinal, Instant::now(), 0);
            assert!(
                !serving.storage().enforcement().monitor().serving_stale(),
                "a later fresh admission must clear the stale-serving level bit"
            );
        });
    }

    fn arm_stale_peer_setup(
        serving: &mut ServingLoop,
        port: u16,
        upstream_port: u16,
    ) -> (Instant, TcpStream, usize, ConnectParseStep) {
        let origin = Instant::now();
        let client = connect(port);
        pump_until(
            serving,
            "an in-setup slot reading the CONNECT head",
            |serving| {
                serving
                    .slots
                    .iter()
                    .any(|slot| slot.handle.is_some() && slot.stage == SlotStage::ReadingConnect)
            },
        );
        let index = serving
            .slots
            .iter()
            .position(|slot| slot.handle.is_some() && slot.stage == SlotStage::ReadingConnect)
            .expect("an in-setup slot reading the CONNECT head");
        let head = format!("CONNECT sub.example.org:{upstream_port} HTTP/1.1\r\n\r\n");
        let feed = serving.slots[index]
            .parser
            .feed(head.as_bytes())
            .expect("head feed");
        (origin, client, index, feed)
    }

    fn assert_not_serving_stale(serving: &ServingLoop) {
        assert!(
            !serving.storage().enforcement().monitor().serving_stale(),
            "a fresh monitor must not be serving stale"
        );
    }

    fn assert_serving_stale(serving: &ServingLoop) {
        assert!(
            serving.storage().enforcement().monitor().serving_stale(),
            "a real stale Peer grant must latch the serving-stale level bit"
        );
    }

    fn assert_incident_summary_counts_stale_once(serving: &mut ServingLoop, origin: Instant) {
        serving
            .storage_mut()
            .report_incident_if_due(origin + Duration::from_secs(3600));
        let record = serving
            .storage()
            .logs()
            .last_record_bytes()
            .expect("incident summary record");
        let text = String::from_utf8_lossy(record);
        assert!(
            text.contains("kind=incident_summary") && text.contains("stale=1"),
            "the summary must count the stale admission once per connection: {text}"
        );
    }

    fn seed_stale_binding(serving: &mut ServingLoop, origin: Instant) {
        use crate::dns::cache::Family;
        use crate::dns::transport::FailureReason;
        use crate::eligibility::NumericAddr;
        use std::net::Ipv4Addr;
        serving.storage_mut().mount_clock(origin, 1000);
        serving
            .storage_mut()
            .schedules_mut()
            .note_exchange_failure(0, Family::A, 1000, FailureReason::Timeout)
            .expect("open A incident");
        serving.storage_mut().report_incident_if_due(origin);
        serving.storage_mut().publish_test_addr(
            0,
            NumericAddr::V4(Ipv4Addr::from([1, 1, 1, 1])),
            Family::A,
        );
        serving.storage_mut().mount_clock(origin, 1601);
    }

    #[test]
    fn admitted_stale_peer_folds_through_real_decision_and_retry_does_not_recount() {
        let port = ephemeral_port();
        let upstream_port = ephemeral_port();
        let cfg = config_pair(port, upstream_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            use crate::inspection::connect::ConnectParseStep;
            let (origin, client, index, feed) = arm_stale_peer_setup(serving, port, upstream_port);
            match feed {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("the full head must parse to completion"),
            }
            seed_stale_binding(serving, origin);
            assert_not_serving_stale(serving);
            let request = serving.slots[index]
                .parser
                .result()
                .copied()
                .expect("parsed request")
                .expect("valid request");
            let handle = serving.slots[index].handle.take().expect("in-setup handle");
            let resolved = serving.storage().resolve_request(&request);
            let ordinal = resolved
                .ordinal()
                .and_then(|i| serving.storage().enforcement().control().ordinal(i));
            let now = Instant::now();
            let family = match serving
                .storage()
                .decide(&handle, &resolved, now)
                .expect("real stale-grant decision")
            {
                AdmissionVerdict::Peer { family, .. } => family,
                other => panic!("the stale binding must grant a peer, got {other:?}"),
            };
            let observed = resolved.peer_state(family, now);
            serving.note_peer_freshness(observed, ordinal, now, index);
            assert_serving_stale(serving);
            serving
                .storage_mut()
                .record_attempt(&handle, family)
                .expect("record the failed attempt onto the ledger");
            let fresh = serving.storage().resolve_request(&request);
            assert!(
                !matches!(
                    serving
                        .storage()
                        .decide(&handle, &fresh, now)
                        .expect("re-decision after the failed attempt"),
                    AdmissionVerdict::Peer { .. }
                ),
                "the exhausted single binding must not regrant a peer on retry"
            );
            assert_incident_summary_counts_stale_once(serving, origin);
            drop(client);
        });
    }

    #[test]
    /// The serving-path wiring seam for tunnel activity (M2): a committed relay
    /// peer's forwarded bytes are attributed to the name's incident window through
    /// `note_incident_tunnel_bytes`, and the boundary rotation emits them in the
    /// summary. Only `SlotStage::Relay` writes with a committed `report_name` count.
    fn incident_tunnel_bytes_counted_through_real_path() {
        use crate::dns::cache::Family;
        use crate::dns::transport::FailureReason;
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let origin = Instant::now();
            serving.storage_mut().mount_clock(origin, 1000);
            serving
                .storage_mut()
                .schedules_mut()
                .note_exchange_failure(0, Family::A, 1000, FailureReason::Timeout)
                .expect("open A incident");
            serving.storage_mut().report_incident_if_due(origin);
            // A committed relay peer attributes tunnel bytes to the name window.
            serving.slots[0].report_name = Some(0);
            serving.slots[0].stage = SlotStage::Relay;
            serving.note_incident_tunnel_bytes(0, 100, 1010);
            serving.note_incident_tunnel_bytes(0, 50, 1020);
            // The 3600s boundary rotation emits the summary with the counted
            // tunnel activity through the real path.
            serving
                .storage_mut()
                .report_incident_if_due(origin + Duration::from_secs(3600));
            let record = serving
                .storage()
                .logs()
                .last_record_bytes()
                .expect("incident summary record");
            let text = String::from_utf8_lossy(record);
            assert!(
                text.contains("kind=incident_summary")
                    && text.contains("tunnels=1")
                    && text.contains("bytes=150"),
                "the summary must count the distinct tunnel and its bytes: {text}"
            );
        });
    }

    #[test]
    /// The stale-admission wiring seam (M2): a first `Peer` admission on a stale
    /// entry records one stale admission in the name's incident window through
    /// `note_peer_freshness`; a retry (the slot already carries a `connect_family`)
    /// is not a new admission and must not double-count.
    fn stale_admission_counted_once_per_connection_through_real_path() {
        use crate::dns::cache::Family;
        use crate::dns::transport::FailureReason;
        use crate::eligibility::NumericAddr;
        use crate::inspection::connect::ConnectParseStep;
        use std::net::Ipv4Addr;
        let port = ephemeral_port();
        let upstream_port = ephemeral_port();
        let cfg = config_pair(port, upstream_port);
        with_serving_stack_cfg(port, cfg, move |serving| {
            let origin = Instant::now();
            serving.storage_mut().mount_clock(origin, 1000);
            serving
                .storage_mut()
                .schedules_mut()
                .note_exchange_failure(0, Family::A, 1000, FailureReason::Timeout)
                .expect("open A incident");
            serving.storage_mut().report_incident_if_due(origin);
            // A binding with receipt ~1000 and TTL 600: stale past secs 1600.
            serving.storage_mut().publish_test_addr(
                0,
                NumericAddr::V4(Ipv4Addr::from([1, 1, 1, 1])),
                Family::A,
            );
            serving.storage_mut().mount_clock(origin, 1601);
            let mut parser = crate::inspection::connect::ConnectParser::new();
            let head = format!("CONNECT sub.example.org:{upstream_port} HTTP/1.1\r\n\r\n");
            match parser.feed(head.as_bytes()).expect("head feed") {
                ConnectParseStep::Complete { .. } => {}
                ConnectParseStep::Incomplete => panic!("head should parse to completion"),
            }
            let request = parser
                .result()
                .copied()
                .expect("parsed request")
                .expect("valid request");
            let resolved = serving.storage().resolve_request(&request);
            let ordinal = resolved
                .ordinal()
                .and_then(|i| serving.storage().enforcement().control().ordinal(i));
            let observed = serving
                .storage()
                .resolve_request(&request)
                .peer_state(Family::A, origin);
            serving.note_peer_freshness(observed, ordinal, origin, 0);
            serving.slots[0].connect_family = Some(Family::A);
            let observed = serving
                .storage()
                .resolve_request(&request)
                .peer_state(Family::A, origin);
            serving.note_peer_freshness(observed, ordinal, origin, 0);
            // The boundary rotation emits the summary with stale=1.
            serving
                .storage_mut()
                .report_incident_if_due(origin + Duration::from_secs(3600));
            let record = serving
                .storage()
                .logs()
                .last_record_bytes()
                .expect("incident summary record");
            let text = String::from_utf8_lossy(record);
            assert!(
                text.contains("kind=incident_summary") && text.contains("stale=1"),
                "the summary must count the stale admission once per connection: {text}"
            );
        });
    }
}

mod coalescing {
    use super::*;

    #[test]
    /// A per-token dispatch would split slot 0's client and upstream arms across
    /// two visits and false-`!live_here` reschedule the upstream arm until a
    /// re-poll re-delivers it; the coalescer must keep both arms in one visit.
    #[expect(clippy::too_many_lines, reason = "long two-pass coalescing assertion")]
    fn two_pass_coalescing_dispatches_interleaved_pair_arms_contiguously() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let sink0 = StdListener::bind("127.0.0.1:0").expect("sink0 bind");
            let up0 = mio::net::TcpStream::connect(sink0.local_addr().expect("sink0 addr"))
                .expect("up0 connect");
            let mut sink0_stream = sink0.accept().expect("accept sink0").0;
            let sink1 = StdListener::bind("127.0.0.1:0").expect("sink1 bind");
            let up1 = mio::net::TcpStream::connect(sink1.local_addr().expect("sink1 addr"))
                .expect("up1 connect");
            let mut sink1_stream = sink1.accept().expect("accept sink1").0;

            let mut client0 = connect(port);
            let mut client1 = connect(port);
            pump_until_seats(serving, 2, "both relay clients must be admitted");

            serving.slots[0].upstream = Some(up0);
            open_relay(serving, 0);
            serving.slots[1].upstream = Some(up1);
            open_relay(serving, 1);

            client0.write_all(b"AB").expect("client0 queue");
            client1.write_all(b"CD").expect("client1 queue");
            sink0_stream.write_all(b"XY").expect("sink0 queue");
            sink1_stream.write_all(b"UV").expect("sink1 queue");
            wait_readable(
                serving.slots[0].client.as_ref().expect("client0 socket"),
                "proxy client0",
            );
            wait_readable(
                serving.slots[1].client.as_ref().expect("client1 socket"),
                "proxy client1",
            );
            wait_readable(
                serving.slots[0].upstream.as_ref().expect("up0 socket"),
                "proxy up0",
            );
            wait_readable(
                serving.slots[1].upstream.as_ref().expect("up1 socket"),
                "proxy up1",
            );

            let visits_before_0 = serving.slots[0].visits;
            let visits_before_1 = serving.slots[1].visits;
            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving.in_batch = true;
            let g0 = serving.slots[0].slot_gen;
            let g1 = serving.slots[1].slot_gen;
            let tokens = [
                (
                    client_token(g0, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
                (
                    client_token(g1, 1),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
                (
                    upstream_token(g0, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
                (
                    upstream_token(g1, 1),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
            ];
            serving
                .dispatch_coalesced_batch(&tokens)
                .expect("coalesced batch");

            assert_eq!(
                drain_prefix(&mut sink0_stream, 2),
                b"AB".to_vec(),
                "slot 0 client->upstream made it in the single coalesced batch"
            );
            assert_eq!(
                drain_prefix(&mut sink1_stream, 2),
                b"CD".to_vec(),
                "slot 1 client->upstream made it in the single coalesced batch"
            );
            assert_eq!(
                drain_prefix(&mut client0, 2),
                b"XY".to_vec(),
                "slot 0 upstream->client arm was not false-rescheduled by the interleave"
            );
            assert_eq!(
                drain_prefix(&mut client1, 2),
                b"UV".to_vec(),
                "slot 1 upstream->client arm was not false-rescheduled by the interleave"
            );
            assert_eq!(
                serving.slots[0].visits - visits_before_0,
                1,
                "each slot's client+upstream arms folded into one contiguous visit"
            );
            assert_eq!(
                serving.slots[1].visits - visits_before_1,
                1,
                "each slot's client+upstream arms folded into one contiguous visit"
            );
            assert!(
                !serving.in_batch,
                "the coalesced batch must close its batch state"
            );
        });
    }

    #[test]
    /// A payload far larger than the legacy 4 KiB chunk must land from one coarse
    /// read into the slab and pair-flush in the same visit, never stalling on a
    /// leftover that needs a re-poll.
    fn coarse_relay_read_moves_large_payload_in_one_visit_keeping_flush_balance() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let up = mio::net::TcpStream::connect(sink.local_addr().expect("sink addr"))
                .expect("up connect");
            let mut sink_stream = sink.accept().expect("accept sink").0;

            let mut client = connect(port);
            pump_until_admitted(serving, "relay client admitted");
            serving.slots[0].upstream = Some(up);
            open_relay(serving, 0);

            let payload = vec![0x5a_u8; 20 * 1024];
            client.write_all(&payload).expect("client payload");
            wait_readable(
                serving.slots[0].client.as_ref().expect("proxy client"),
                "coarse proxy client",
            );

            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving.in_batch = true;
            let token = client_token(serving.slots[0].slot_gen, 0);
            serving
                .dispatch_coalesced_batch(&[(
                    token,
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )])
                .expect("coarse client read");

            let mut got = drain_prefix(&mut sink_stream, payload.len());
            while got.len() < payload.len() {
                let more = drain_prefix(&mut sink_stream, payload.len() - got.len());
                if more.is_empty() {
                    break;
                }
                got.extend_from_slice(&more);
            }
            assert_eq!(
                got.len(),
                payload.len(),
                "a coarse relay read must relay the whole oversized payload without a re-poll"
            );
            assert_eq!(
                got, payload,
                "the coarse-relayed payload must be byte exact"
            );
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Relay),
                "the relay must stay open after the coarse read"
            );
            let ws = &serving.slots[0];
            assert_eq!(
                ws.fwd, ws.buf_len,
                "no accepted bytes may be left pending after the pair-flush"
            );
        });
    }

    #[test]
    /// A single-slot `[client, upstream]` batch must dispatch the client arm
    /// first (`client_first`), never the upstream arm: both directions shared one
    /// `coalesced.seen` order value in the old code, so the upstream of a
    /// client-first pair was wrongly ordered ahead and consumed the visit before
    /// the client arm could refuse its head.
    fn single_slot_client_first_batch_dispatches_client_arm_before_upstream() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            pump_until_admitted(
                serving,
                "the client must be admitted before the synthetic batch",
            );
            client
                .write_all(b"CONNECT nope.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("forbidden head queued");
            wait_readable(
                serving.slots[0].client.as_ref().expect("proxy client"),
                "h1 proxy client",
            );

            let visits_before = serving.slots[0].visits;
            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving.in_batch = true;
            let g0 = serving.slots[0].slot_gen;
            let tokens = [
                (
                    client_token(g0, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
                (
                    upstream_token(g0, 0),
                    Readiness {
                        error: true,
                        ..Readiness::none()
                    },
                ),
            ];
            serving
                .dispatch_coalesced_batch(&tokens)
                .expect("single-slot client-first batch");

            assert_eq!(
                read_all(&mut client),
                b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n".to_vec(),
                "the client arm must dispatch first and refuse the head; if the \
             upstream error arm closed the slot first, the 403 never arrives"
            );
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Idle),
                "the first arm's refusal close must leave the slot idle"
            );
            assert_eq!(
                serving.slots[0].visits - visits_before,
                1,
                "only the client arm may open a visit; the suppressed upstream arm adds none"
            );
            assert!(
                !serving.in_batch,
                "the coalesced batch must close its batch state"
            );
        });
    }

    #[test]
    /// When a single-slot `[upstream, client]` batch's first (upstream) arm closes
    /// the slot, the coalescer must suppress the remaining client arm instead of
    /// dispatching it onto the closed slot: no visit may open and no 403 may be
    /// emitted for a head that died with the closed connection.
    fn coalesced_batch_suppresses_second_arm_after_first_arm_closes_slot() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let _client = connect(port);
            pump_until_admitted(
                serving,
                "the client must be admitted before the synthetic batch",
            );

            let visits_before = serving.slots[0].visits;
            let gen_before = serving.slots[0].slot_gen;
            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving.in_batch = true;
            let g0 = serving.slots[0].slot_gen;
            let tokens = [
                (
                    upstream_token(g0, 0),
                    Readiness {
                        error: true,
                        ..Readiness::none()
                    },
                ),
                (
                    client_token(g0, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
            ];
            serving
                .dispatch_coalesced_batch(&tokens)
                .expect("single-slot upstream-first batch");

            assert!(
                serving.slots[0].client.is_none(),
                "the first arm's error close must drop the client handle"
            );
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Idle),
                "the first arm's error close must leave the slot idle"
            );
            assert_eq!(
                serving.slots[0].slot_gen, gen_before,
                "the suppressed client arm must not touch the slot generation"
            );
            assert_eq!(
                serving.slots[0].visits - visits_before,
                0,
                "the error first arm closes before opening a visit and the second \
             arm must not open one either"
            );
            assert!(
                !serving.in_batch,
                "the coalesced batch must close its batch state"
            );
            assert_eq!(serving.storage().occupied(), 0, "the slot stays released");
        });
    }

    #[test]
    /// Tokens folded for a slot carry the slot's generation at fold time, and the
    /// Pass 2 guard also refuses to dispatch onto `SlotStage::Idle` state; a stale
    /// token for an already-closed slot (the review's LISTENER-reuse generation
    /// case, reachable here as a closed slot at its old generation) must be dropped
    /// without folding, dispatching, or opening a visit.
    fn coalesced_batch_ignores_stale_tokens_for_closed_slot() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let _client = connect(port);
            pump_until_admitted(serving, "the client must be admitted before the batch");
            let gen_before = serving.slots[0].slot_gen;

            let visits_before = serving.slots[0].visits;
            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving.in_batch = true;
            let g0 = serving.slots[0].slot_gen;
            let tokens = [(
                upstream_token(g0, 0),
                Readiness {
                    error: true,
                    ..Readiness::none()
                },
            )];
            serving
                .dispatch_coalesced_batch(&tokens)
                .expect("error close batch");
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Idle),
                "the error token must close the admitted slot"
            );
            assert_eq!(
                serving.slots[0].visits - visits_before,
                0,
                "an error close opens no visit"
            );

            let visits_before = serving.slots[0].visits;
            serving.batch_gen = serving.batch_gen.wrapping_add(1);
            serving.in_batch = true;
            let stale = [
                (
                    client_token(gen_before, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
                (
                    upstream_token(gen_before, 0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                ),
            ];
            serving
                .dispatch_coalesced_batch(&stale)
                .expect("stale token batch");
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Idle),
                "a stale token for a closed slot must never re-arm it"
            );
            assert_eq!(
                serving.slots[0].visits - visits_before,
                0,
                "stale tokens for a closed slot must fold to nothing and open no visit"
            );
            assert!(
                !serving.in_batch,
                "the coalesced batch must close its batch state"
            );
            assert_eq!(serving.storage().occupied(), 0, "the slot stays released");
        });
    }

    #[test]
    /// The arrival-order chain folded by Pass 1 (`fold`) and popped by Pass 2
    /// (`next`) must dispatch slots in exact first-arrival order regardless of
    /// slot index, each seen slot exactly once, then stay exhausted: the chain
    /// walk replaces the former per-dispatch O(`MAX_TUNNELS`) min-scan with
    /// identical selection semantics (C1 arrival-order index).
    fn coalesced_batch_chain_dispatches_in_first_arrival_order_ignoring_slot_index() {
        let mut batch = CoalescedBatch::new();
        let ready = Readiness {
            readable: true,
            ..Readiness::none()
        };
        assert_eq!(batch.next(), None, "a fresh batch has nobody to dispatch");
        for index in [71usize, 3, 58, 71, 200, 3] {
            batch.fold(index, 7, true, ready);
        }
        for (i, expected) in [71usize, 3, 58, 200].into_iter().enumerate() {
            assert_eq!(
                batch.next(),
                Some(expected),
                "dispatch order {i} must be first-arrival, not slot-index"
            );
        }
        assert_eq!(
            batch.next(),
            None,
            "every seen slot dispatches exactly once, then the chain is exhausted"
        );
        assert_eq!(batch.next(), None, "the chain stays exhausted");
    }

    #[test]
    /// A freshly folded slot is unseen, a folded slot is seen, and the pop that
    /// dispatches it returns it to the unseen state; a fresh batch carries no
    /// chain links or folded readiness across batches (UNSEEN/seen invariant).
    fn coalesced_batch_pop_marks_slot_unseen_and_fresh_batch_is_clean() {
        let mut batch = CoalescedBatch::new();
        let ready = Readiness {
            readable: true,
            ..Readiness::none()
        };
        assert!(
            batch.slots.iter().all(|slot| !slot.seen()),
            "a fresh batch must fold no slot"
        );
        batch.fold(0, 1, false, ready);
        batch.fold(1, 1, false, ready);
        assert!(
            batch.slots[0].seen() && batch.slots[1].seen(),
            "a folded slot must be seen for the rest of its batch"
        );
        batch.next().expect("slot 0 pops first");
        assert!(
            !batch.slots[0].seen(),
            "a dispatched slot returns to the unseen state"
        );
        batch.next().expect("slot 1 pops second");
        assert!(
            !batch.slots[1].seen(),
            "the second dispatched slot is unseen again"
        );
        assert_eq!(batch.next(), None, "the batch is fully consumed");

        let mut fresh = CoalescedBatch::new();
        assert_eq!(
            fresh.next(),
            None,
            "a fresh batch starts with an empty, clean chain"
        );
        assert!(
            fresh.slots.iter().all(|slot| !slot.seen()),
            "no folded readiness leaks into a fresh batch"
        );
    }
}

mod ja4_baseline {
    use super::*;

    #[test]
    fn ja4_first_seen_records_baseline_without_signal() {
        with_serving_stack(ephemeral_port(), |serving| {
            let wire = hello_wire(b"sub.example.org", false);
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire, "sub.example.org");
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let entry = serving.ja4_baseline.entries[ordinal.get()][0];
            let ja4 = serving.slots[0].inspector.hello().expect("hello").ja4();
            assert_eq!(
                entry.ja4, *b"t13d010200_0f2cb44170f4_b9a491fefe05",
                "the full 36-byte JA4 literal for this fixture is stored at first-seen"
            );
            assert_eq!(
                entry.ja4, ja4,
                "and the stored bytes are what the inspector's own getter reports"
            );
            assert_eq!(
                serving.storage().enforcement().counters().facts_ja4_seed(),
                1,
                "first-seen records a seeding event"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                0,
                "first-seen records the baseline and never flares a change signal"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_value(ordinal),
                [0; 36],
                "first-seen records the baseline and never stores a changed JA4 value"
            );
        });
    }

    #[test]
    /// The JA4 baseline for a connection authorized on the second port of a
    /// same-hostname different-port pair must key the second port's own ordinal,
    /// never the first entry's.
    fn ja4_baseline_keys_second_port_ordinal() {
        let port = ephemeral_port();
        let cfg = cfg_two_ports(port, "notify", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let wire = hello_wire(b"a.example", false);
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            serving.slots[0].approved_port = 8443;
            drive_hello(serving, &wire, "a.example");
            let second = serving
                .storage()
                .ordinal_for_pair(
                    &ApprovedHostname::normalize(b"a.example").expect("normalize"),
                    8443,
                )
                .expect("second ordinal");
            let first = serving
                .storage()
                .ordinal_for_pair(
                    &ApprovedHostname::normalize(b"a.example").expect("normalize"),
                    443,
                )
                .expect("first ordinal");
            assert_eq!(
                serving.ja4_baseline.entries[second.get()][0].ja4,
                serving.slots[0].inspector.hello().expect("hello").ja4(),
                "the second port's connection keys its own ordinal's baseline row"
            );
            assert_eq!(
                serving.ja4_baseline.entries[first.get()][0].ja4,
                [0; 36],
                "the first port's row must stay empty for a second-port connection"
            );
        });
    }

    #[test]
    fn ja4_set_overflow_flares_signal_once_per_connection() {
        with_serving_stack(ephemeral_port(), |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            let wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x32])],
            );

            // conn1: first-seen seeds the ordinal's set with the real JA4.
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_a, "sub.example.org");
            let baseline = serving.ja4_baseline.entries[ordinal.get()][0].ja4;
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                0,
                "first-seen never flares"
            );

            // Fill the remaining 15 set slots with synthetic distinct JA4s so the
            // 16-entry set is full before the deviation arrives.
            for i in 0..MAX_ADDRESSES - 1 {
                let mut synthetic = [b'x'; 36];
                synthetic[0] = b'a' + u8::try_from(i).expect("addr index fits u8");
                assert_eq!(
                    serving.ja4_baseline.record(ordinal, synthetic),
                    BaselineOutcome::Changed,
                    "each fresh synthetic JA4 changes the set"
                );
            }

            // conn2: a 17th distinct JA4 overflows the full set and flares.
            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_b, "sub.example.org");
            let deviated = serving.slots[0].inspector.hello().expect("hello").ja4();
            assert_ne!(
                deviated, baseline,
                "the ALPN variant must produce a distinct JA4"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                1,
                "a 17th distinct JA4 overflows the full set and flares one change signal"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_value(ordinal),
                deviated,
                "the latest overflowed JA4 value is retained for the ordinal"
            );

            // At-most-once: a second record attempt on the same connection is inert.
            serving.maybe_record_ja4_baseline(0);
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                1,
                "the change signal fires at most once per connection"
            );

            // conn3: a fresh connection with the same overflowed JA4 flares again
            // (the overflowed JA4 is never added to the full set).
            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_b, "sub.example.org");
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                2,
                "a later connection with the overflowed JA4 flares again"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_value(ordinal),
                deviated,
                "the retained value stays the latest overflowed JA4"
            );
        });
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "long two-deviation overflow decision + loss-flag assertion"
    )]
    fn ja4_set_overflow_fires_decision_on_each_new_distinct_beyond_capacity() {
        with_serving_stack(ephemeral_port(), |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            let wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x32])],
            );
            let wire_c = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x33])],
            );

            // conn1: first-seen seeds the ordinal's set with the real JA4.
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_a, "sub.example.org");
            let baseline = serving.ja4_baseline.entries[ordinal.get()][0].ja4;
            assert!(
                !serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change_loss(ordinal),
                "a first-seen seeding never sets the detail-loss flag"
            );

            // Fill the remaining 15 set slots with synthetic distinct JA4s so the
            // 16-entry set is full before the deviations arrive.
            for i in 0..MAX_ADDRESSES - 1 {
                let mut synthetic = [b'x'; 36];
                synthetic[0] = b'a' + u8::try_from(i).expect("addr index fits u8");
                assert_eq!(
                    serving.ja4_baseline.record(ordinal, synthetic),
                    BaselineOutcome::Changed,
                    "each fresh synthetic JA4 changes the set"
                );
            }

            // conn2: a 17th distinct JA4 overflows the full set; the deviation
            // decision fires regardless of capacity and the loss flag latches.
            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_b, "sub.example.org");
            let deviated_b = serving.slots[0].inspector.hello().expect("hello").ja4();
            assert_ne!(
                deviated_b, baseline,
                "the ALPN h2 variant must produce a distinct JA4"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                1,
                "a 17th distinct JA4 fires the deviation decision regardless of set capacity"
            );
            assert!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change_loss(ordinal),
                "the overflowed baseline suppresses detail and latches the loss flag"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_value(ordinal),
                deviated_b,
                "the latest overflowed JA4 value is retained for the ordinal"
            );

            // conn3: an 18th DISTINCT JA4 fires the decision again; the loss flag
            // stays latched and the retained value follows the newest overflow.
            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_c, "sub.example.org");
            let deviated_c = serving.slots[0].inspector.hello().expect("hello").ja4();
            assert_ne!(
                deviated_c, deviated_b,
                "the ALPN h3 variant must be distinct from the h2 variant"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                2,
                "an 18th distinct JA4 fires the deviation decision again"
            );
            assert!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change_loss(ordinal),
                "the loss flag stays latched across further overflows"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_value(ordinal),
                deviated_c,
                "the retained value follows the newest overflowed JA4"
            );
        });
    }

    #[test]
    fn ja4_baseline_defers_until_dial_persists_dest_ip() {
        with_serving_stack(ephemeral_port(), |serving| {
            let wire = hello_wire(b"sub.example.org", false);
            drive_hello(serving, &wire, "sub.example.org");
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            assert!(
                serving.slots[0].ja4_pending,
                "a hello completed before the destination IP is known defers the baseline"
            );
            assert_eq!(
                serving.ja4_baseline.entries[ordinal.get()][0].ja4,
                [0; 36],
                "no baseline is recorded before the destination IP is known"
            );
            assert_eq!(
                serving.storage().enforcement().counters().facts_ja4_seed(),
                0,
                "a deferred baseline never seeds before the IP is known"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                0,
                "a deferred baseline never flares before the IP is known"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_value(ordinal),
                [0; 36],
                "a deferred baseline never stores a changed JA4 value before the IP is known"
            );
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            serving.maybe_record_ja4_baseline(0);
            assert!(
                !serving.slots[0].ja4_pending,
                "the deferred baseline resolves once the destination IP is known"
            );
            let entry = serving.ja4_baseline.entries[ordinal.get()][0];
            assert_eq!(
                entry.ja4,
                serving.slots[0].inspector.hello().expect("hello").ja4(),
                "the dial-persisted destination IP keys the deferred baseline"
            );
            assert_eq!(
                serving.storage().enforcement().counters().facts_ja4_seed(),
                1,
                "a deferred first-seen records exactly one seeding event"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                0,
                "a deferred first-seen still never flares a change signal"
            );
        });
    }

    #[test]
    fn ja4_baseline_set_overflow_suppresses_and_dedups_unchanged() {
        with_serving_stack(ephemeral_port(), |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let synthetic = |i: u8| {
                let mut j = [b'x'; 36];
                j[0] = b'a' + i;
                j
            };
            for i in 0..MAX_ADDRESSES {
                let outcome = serving.ja4_baseline.record(
                    ordinal,
                    synthetic(u8::try_from(i).expect("addr index fits u8")),
                );
                let expected = if i == 0 {
                    BaselineOutcome::Seed
                } else {
                    BaselineOutcome::Changed
                };
                assert_eq!(
                    outcome, expected,
                    "only the first distinct JA4 of an empty row seeds; each later one changes"
                );
            }
            assert_eq!(
                serving.ja4_baseline.record(ordinal, synthetic(16)),
                BaselineOutcome::Overflow,
                "a 17th distinct JA4 overflows the fixed 16-entry set"
            );
            assert_eq!(
                serving.ja4_baseline.record(ordinal, synthetic(0)),
                BaselineOutcome::Unchanged,
                "a JA4 already in the set is unchanged regardless of peer address"
            );
        });
    }

    #[test]
    fn ja4_set_unchanged_does_not_reseed_or_signal_across_ips() {
        with_serving_stack(ephemeral_port(), |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let wire = hello_wire(b"sub.example.org", false);

            // conn1: first-seen seeds the set with the JA4.
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire, "sub.example.org");
            assert_eq!(
                serving.storage().enforcement().counters().facts_ja4_seed(),
                1,
                "the first connection seeds the set once"
            );

            // conn2: the same JA4 from a different destination IP is unchanged.
            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 2])));
            drive_hello(serving, &wire, "sub.example.org");
            assert_eq!(
                serving.storage().enforcement().counters().facts_ja4_seed(),
                1,
                "a repeated JA4 from another IP never re-seeds the set"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                0,
                "a repeated JA4 from another IP never flares a change signal"
            );
        });
    }

    #[test]
    fn ja4_first_fingerprint_seeds_without_action() {
        let port = ephemeral_port();
        let cfg = cfg_ja4_block(port, "fqdn");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let wire = hello_wire(b"sub.example.org", false);
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire, "sub.example.org");

            let seeded = serving.ja4_baseline.entries[ordinal.get()][0].ja4;
            assert_ne!(seeded, [0; 36], "the empty row is seeded with the JA4");
            let counters = serving.storage().enforcement().counters();
            assert_eq!(
                counters.facts_ja4_seed(),
                1,
                "the first distinct fingerprint records one seeding event"
            );
            assert_eq!(
                counters.facts_ja4_change(ordinal),
                0,
                "a seed is a recording, never an action"
            );
            assert!(
                !counters.facts_ja4_change_loss(ordinal),
                "a seed suppresses no detail"
            );
            assert!(
                !serving.storage().enforcement().is_blocked(ordinal),
                "a seed never selects the configured block"
            );
        });
    }

    #[test]
    fn ja4_second_distinct_fingerprint_selects_configured_action() {
        let port = ephemeral_port();
        let cfg = cfg_ja4_block(port, "fqdn");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            let wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x32])],
            );

            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_a, "sub.example.org");
            let first = serving.ja4_baseline.entries[ordinal.get()][0].ja4;

            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_b, "sub.example.org");
            let second = serving.ja4_baseline.entries[ordinal.get()][1].ja4;
            assert_ne!(second, first, "the ALPN variant must be a distinct JA4");
            assert_ne!(second, [0; 36], "the in-capacity value is inserted");

            let counters = serving.storage().enforcement().counters();
            assert_eq!(
                counters.facts_ja4_seed(),
                1,
                "the second distinct fingerprint is not a seed"
            );
            assert_eq!(
                counters.facts_ja4_change(ordinal),
                1,
                "the second distinct fingerprint selects the configured action"
            );
            assert_eq!(
                counters.facts_ja4_value(ordinal),
                second,
                "the changed value is retained"
            );
            assert!(
                !counters.facts_ja4_change_loss(ordinal),
                "an in-capacity change suppresses no detail"
            );
            assert!(
                serving.storage().enforcement().is_blocked(ordinal),
                "the configured per-FQDN block is selected"
            );
        });
    }

    #[test]
    fn ja4_unchanged_fingerprint_selects_nothing() {
        let port = ephemeral_port();
        let cfg = cfg_ja4_block(port, "fqdn");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let wire = hello_wire(b"sub.example.org", false);

            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire, "sub.example.org");

            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 2])));
            drive_hello(serving, &wire, "sub.example.org");

            let counters = serving.storage().enforcement().counters();
            assert_eq!(
                counters.facts_ja4_seed(),
                1,
                "a repeated fingerprint never re-seeds"
            );
            assert_eq!(
                counters.facts_ja4_change(ordinal),
                0,
                "an unchanged fingerprint selects nothing"
            );
            assert!(
                !counters.facts_ja4_change_loss(ordinal),
                "an unchanged fingerprint suppresses no detail"
            );
            assert!(
                !serving.storage().enforcement().is_blocked(ordinal),
                "an unchanged fingerprint never selects the configured block"
            );
            assert_eq!(
                serving.ja4_baseline.entries[ordinal.get()][1].ja4,
                [0; 36],
                "an unchanged fingerprint occupies no second slot"
            );
        });
    }

    #[test]
    fn ja4_in_capacity_change_updates_value_peer_and_change_counter() {
        with_serving_stack(ephemeral_port(), |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            let wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x32])],
            );
            let wire_c = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x33])],
            );

            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_a, "sub.example.org");

            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 2])));
            drive_hello(serving, &wire_b, "sub.example.org");
            let second = serving.ja4_baseline.entries[ordinal.get()][1].ja4;
            assert_eq!(
                second, *b"t13d0103h2_0f2cb44170f4_b9a491fefe05",
                "the second baseline entry is the measured h2-fixture JA4 literal"
            );
            let counters = serving.storage().enforcement().counters();
            assert_eq!(
                counters.facts_ja4_change(ordinal),
                1,
                "an in-capacity deviation counts one change"
            );
            assert_eq!(
                counters.facts_ja4_value(ordinal),
                second,
                "the changed value is retained"
            );
            assert_eq!(
                counters.ja4_peer_ip(ordinal),
                NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 2])),
                "the change carries its own triggering peer"
            );

            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 3])));
            drive_hello(serving, &wire_c, "sub.example.org");
            let third = serving.ja4_baseline.entries[ordinal.get()][2].ja4;
            assert_eq!(
                third, *b"t13d0103h3_0f2cb44170f4_b9a491fefe05",
                "the third baseline entry is the measured h3-fixture JA4 literal"
            );
            let counters = serving.storage().enforcement().counters();
            assert_eq!(
                counters.facts_ja4_seed(),
                1,
                "ja4_seed counts at most one event per ordinal"
            );
            assert_eq!(
                counters.facts_ja4_change(ordinal),
                2,
                "the change counter counts every in-capacity deviation"
            );
            assert_eq!(
                counters.facts_ja4_value(ordinal),
                third,
                "the retained value follows the newest change"
            );
            assert_eq!(
                counters.ja4_peer_ip(ordinal),
                NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 3])),
                "the peer follows the newest change"
            );
            assert!(
                !counters.facts_ja4_change_loss(ordinal),
                "in-capacity changes suppress no detail"
            );
        });
    }

    #[test]
    fn ja4_ignore_suppresses_the_change_signal_but_keeps_the_baseline() {
        let port = ephemeral_port();
        let doc = format!(
            "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[allowed_fqdn.\"sub.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = \"ignore\"\ndns_assurance = \"resolver_trusted\"\n"
        );
        let cfg = crate::config::parse_config_document(&doc).expect("valid ja4 ignore config");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            let wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x32])],
            );
            let wire_c = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x33])],
            );

            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_a, "sub.example.org");

            // In capacity: ignore suppresses the change signal, never the record.
            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 2])));
            drive_hello(serving, &wire_b, "sub.example.org");
            let changed = serving.ja4_baseline.entries[ordinal.get()][1].ja4;
            assert_ne!(changed, [0; 36], "the baseline is still recorded");
            let counters = serving.storage().enforcement().counters();
            assert_eq!(
                counters.facts_ja4_change(ordinal),
                0,
                "ignore suppresses the in-capacity change signal"
            );

            // Fill the row, then overflow: the change signal and the loss latch
            // both stay suppressed, and the set still holds every insert.
            for i in 0..MAX_ADDRESSES - 2 {
                let mut synthetic = [b'x'; 36];
                synthetic[0] = b'a' + u8::try_from(i).expect("addr index fits u8");
                assert_eq!(
                    serving.ja4_baseline.record(ordinal, synthetic),
                    BaselineOutcome::Changed,
                    "each fresh synthetic JA4 changes the set"
                );
            }
            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 3])));
            drive_hello(serving, &wire_c, "sub.example.org");

            let counters = serving.storage().enforcement().counters();
            assert_eq!(
                counters.facts_ja4_seed(),
                1,
                "ignore still records the single seeding event"
            );
            assert_eq!(
                counters.facts_ja4_change(ordinal),
                0,
                "ignore suppresses the overflow change signal too"
            );
            assert!(
                !counters.facts_ja4_change_loss(ordinal),
                "ignore suppresses the detail-loss latch"
            );
            assert!(
                !serving.storage().enforcement().is_blocked(ordinal),
                "ignore selects no action"
            );
        });
    }

    #[test]
    fn ja4_set_overflow_emits_monitor_dnj_record() {
        with_serving_stack(ephemeral_port(), |serving| {
            let approved = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&approved, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            let wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x32])],
            );

            // conn1: first-seen seeds the ordinal's set with the real JA4.
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_a, "sub.example.org");
            let baseline = serving.ja4_baseline.entries[ordinal.get()][0].ja4;
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                0,
                "first-seen never flares"
            );

            // Fill the remaining 15 set slots so the 16-entry set is full.
            for i in 0..MAX_ADDRESSES - 1 {
                let mut synthetic = [b'x'; 36];
                synthetic[0] = b'a' + u8::try_from(i).expect("addr index fits u8");
                serving.ja4_baseline.record(ordinal, synthetic);
            }

            // conn2: a 17th distinct JA4 overflows the full set and flares.
            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_b, "sub.example.org");
            let deviated = serving.slots[0].inspector.hello().expect("hello").ja4();
            assert_ne!(
                deviated, baseline,
                "the ALPN variant must produce a distinct JA4"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_change(ordinal),
                1,
                "a 17th distinct JA4 overflows the full set and flares one change signal"
            );
            assert_eq!(
                serving
                    .storage()
                    .enforcement()
                    .counters()
                    .facts_ja4_value(ordinal),
                deviated,
                "the overflowed JA4 value is retained for the ordinal"
            );

            // The forced monitor family folds the flared counter into the dNj
            // per-ordinal field of the monitor_domain batch (the summary carries
            // no per-ordinal detail), and the latest overflow's peer IP rides
            // beside it as dNp. The family is the summary plus one nonzero
            // domain batch; this path creates no captures.
            let before = serving.storage().logs().len();
            let committed = serving
                .storage_mut()
                .report_monitor_if_due(Instant::now(), true);
            assert!(committed, "the forced monitor summary must commit");
            assert_eq!(
                serving.storage().logs().len(),
                before + 2,
                "the family is one summary plus one nonzero domain batch"
            );
            let record = serving
                .storage()
                .logs()
                .last_record_bytes()
                .expect("committed monitor record");
            let text = String::from_utf8_lossy(record);
            assert!(
                text.starts_with("level=info kind=monitor_domain"),
                "the newest family record is the monitor_domain batch: {text}"
            );
            let key = format!(" d{}j=1", ordinal.get());
            assert!(
                text.contains(&key),
                "the flared ja4-change counter reaches the monitor record as {key}: {text}"
            );
            let deviated_text = std::str::from_utf8(&deviated).expect("ja4 is ASCII");
            let value_key = format!(" d{}v=\"{deviated_text}\"", ordinal.get());
            assert!(
                text.contains(&value_key),
                "the overflowed 36-char JA4 value reaches the monitor record as {value_key}: {text}"
            );
            let peer_key = format!(" d{}p=\"cb007101\"", ordinal.get());
            assert!(
                text.contains(&peer_key),
                "the latest overflow's peer destination IP reaches the monitor record as {peer_key}: {text}"
            );
        });
    }

    fn cfg_ja4_block(port: u16, scope: &str) -> crate::config::Config {
        let doc = format!(
            "listen = \"127.0.0.1:{port}\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"block\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"connection\" }}\ntls_profile = {{ action = \"block\", scope = \"connection\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[bad_handshake]\nthreshold = 3\nwindow_secs = 60\n[illegal_fqdn]\nthreshold = 3\nwindow_secs = 60\n[ja4]\nthreshold = 3\nwindow_secs = 60\n[allowed_fqdn.\"sub.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"block\", scope = \"{scope}\" }}\ndns_assurance = \"resolver_trusted\"\n"
        );
        crate::config::parse_config_document(&doc).expect("valid ja4 block test config")
    }

    fn seed_full_ja4_set(serving: &mut ServingLoop, ordinal: DomainOrdinal, first_wire: &[u8]) {
        serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
        drive_hello(serving, first_wire, "sub.example.org");
        for i in 0..MAX_ADDRESSES - 1 {
            let mut synthetic = [b'x'; 36];
            synthetic[0] = b'a' + u8::try_from(i).expect("addr index fits u8");
            assert_eq!(
                serving.ja4_baseline.record(ordinal, synthetic),
                BaselineOutcome::Changed,
                "each fresh synthetic JA4 changes the set"
            );
        }
    }

    fn arm_ja4_all_gate(serving: &mut ServingLoop) {
        for alpn in [0x32u8, 0x33] {
            let wire = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, alpn])],
            );
            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire, "sub.example.org");
        }
    }

    fn drain_sink(sink: &mut TcpStream) -> Vec<u8> {
        std::thread::sleep(Duration::from_millis(20));
        let mut collected = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match sink.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => collected.extend_from_slice(&chunk[..n]),
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        collected
    }

    #[test]
    fn ja4_block_connection_stops_first_upstream_flush() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "connection", "block", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let host = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&host, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            seed_full_ja4_set(serving, ordinal, &wire_a);
            let wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x32])],
            );

            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let sink_addr = sink.local_addr().expect("sink addr");
            let upstream = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
            let mut sink_stream = sink.accept().expect("accept sink side").0;
            sink_stream.set_nonblocking(true).expect("sink nonblocking");
            serving.slots[0].upstream = Some(upstream);

            drive_hello(serving, &wire_b, "sub.example.org");

            let received = drain_sink(&mut sink_stream);
            assert!(
                received.is_empty(),
                "a Block Connection decision must stop the triggering ClientHello before the first upstream flush, got {} bytes",
                received.len()
            );
        });
    }

    #[test]
    fn ja4_block_all_stops_coalesced_trailing_bytes() {
        let port = ephemeral_port();
        let cfg = cfg_ja4_block(port, "all");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let host = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&host, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            seed_full_ja4_set(serving, ordinal, &wire_a);
            arm_ja4_all_gate(serving);
            assert!(
                !serving.storage().enforcement().block_all(),
                "the two pre-arm overflows must stay below the all-scope gate threshold"
            );

            let mut wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x34])],
            );
            wire_b.extend(std::iter::repeat_n(0x5a, 96 * 1024));

            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let sink_addr = sink.local_addr().expect("sink addr");
            let upstream = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
            let mut sink_stream = sink.accept().expect("accept sink side").0;
            sink_stream.set_nonblocking(true).expect("sink nonblocking");
            serving.slots[0].upstream = Some(upstream);

            drive_hello(serving, &wire_b, "sub.example.org");

            let received = drain_sink(&mut sink_stream);
            assert!(
                received.is_empty(),
                "a Block All decision must stop the ClientHello and its coalesced trailing bytes before any upstream write, got {} bytes",
                received.len()
            );
            assert!(
                serving.storage().enforcement().block_all(),
                "the threshold-crossing overflow must latch block-all"
            );
        });
    }

    #[test]
    fn ja4_block_all_stops_bytes_on_wouldblock_upstream() {
        use std::os::fd::AsRawFd;
        let port = ephemeral_port();
        let cfg = cfg_ja4_block(port, "all");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let host = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&host, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            seed_full_ja4_set(serving, ordinal, &wire_a);
            arm_ja4_all_gate(serving);

            let mut wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x34])],
            );
            wire_b.extend(std::iter::repeat_n(0x5a, 96 * 1024));

            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            let sink = StdListener::bind("127.0.0.1:0").expect("sink bind");
            let sink_addr = sink.local_addr().expect("sink addr");
            let upstream = mio::net::TcpStream::connect(sink_addr).expect("upstream connect");
            let mut sink_stream = sink.accept().expect("accept sink side").0;
            sink_stream.set_nonblocking(true).expect("sink nonblocking");
            let sndbuf: libc::c_int = 4096;
            // SAFETY: `setsockopt` requires a valid open socket fd (this connect's
            // upstream socket) and a readable buffer of at least the given length;
            // both hold for the `sndbuf` int for the duration of the call.
            let rc = unsafe {
                libc::setsockopt(
                    upstream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const sndbuf).cast::<libc::c_void>(),
                    libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                        .expect("an int-sized option length fits socklen_t"),
                )
            };
            assert_eq!(rc, 0, "setsockopt(SO_SNDBUF) must succeed");
            serving.slots[0].upstream = Some(upstream);

            drive_hello(serving, &wire_b, "sub.example.org");

            let received = drain_sink(&mut sink_stream);
            assert!(
                received.is_empty(),
                "a full upstream send buffer must never receive a blocked ClientHello or its coalesced tail, got {} bytes",
                received.len()
            );
            assert!(
                matches!(serving.slots[0].stage, SlotStage::Idle),
                "the blocked slot must be closed"
            );
            assert!(
                serving.slots[0].handle.is_none(),
                "the blocked slot must release its admission handle"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the blocked slot must stay released"
            );
            assert_eq!(
                serving.slots[0].buf_len, 0,
                "the blocked slot must retain no upstream bytes"
            );
        });
    }

    #[test]
    fn ja4_block_connection_closes_triggering_slot() {
        let port = ephemeral_port();
        let cfg = cfg_doc1(port, "connection", "block", "connection");
        with_serving_stack_cfg(port, cfg, move |serving| {
            let host = ApprovedHostname::normalize(b"sub.example.org").expect("normalize");
            let ordinal = serving
                .storage()
                .ordinal_for_pair(&host, 443)
                .expect("ordinal");
            let wire_a = hello_wire(b"sub.example.org", false);
            seed_full_ja4_set(serving, ordinal, &wire_a);
            let wire_b = hello_wire_ext(
                b"sub.example.org",
                false,
                &[(0x0010, &[0x00, 0x03, 0x02, 0x68, 0x32])],
            );

            serving.slots[0].reset();
            serving.slots[0].dest_ip = Some(NumericAddr::V4(Ipv4Addr::from([203, 0, 113, 1])));
            drive_hello(serving, &wire_b, "sub.example.org");

            assert!(
                matches!(serving.slots[0].stage, SlotStage::Idle),
                "a Block Connection decision must terminate the offending connection"
            );
            assert!(
                serving.slots[0].handle.is_none(),
                "the blocked slot must release its admission handle"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the triggering slot must stay released"
            );
        });
    }

    #[test]
    fn ja4_block_domain_closes_triggering_and_same_ordinal_slots() {
        let cfg = enforcement::blocked_pair_config(1).with_kernel_assigned_test_listener();
        with_serving_stack_cfg(0, cfg, |serving| {
            let port = serving
                .listener
                .as_ref()
                .expect("proxy listener")
                .local_addr()
                .expect("proxy listener address")
                .port();
            let host = ApprovedHostname::normalize(b"a.example").expect("normalize");
            let blocked = serving
                .storage()
                .ordinal_for_pair(&host, 443)
                .expect("blocked destination ordinal");
            let sibling = serving
                .storage()
                .ordinal_for_pair(&host, 8443)
                .expect("same-host different-port ordinal");
            assert_ne!(
                blocked, sibling,
                "the two configured pairs must be distinct"
            );
            let mut peers = Vec::new();
            for (index, (destination, ordinal)) in [(443, blocked), (443, blocked), (8443, sibling)]
                .into_iter()
                .enumerate()
            {
                let client = connect(port);
                pump_until_seats(serving, index + 1, "admit each selective-block client");
                let (sink, upstream) = sink_pair();
                wait_upstream_connected(&upstream);
                let slot = &mut serving.slots[index];
                let handle = slot.handle.take().expect("admitted setup handle");
                assert_eq!(
                    slot.client
                        .as_ref()
                        .expect("admitted client socket")
                        .peer_addr()
                        .expect("admitted peer address"),
                    client.local_addr().expect("client address"),
                    "slot {index} must own its admitted peer"
                );
                slot.upstream = Some(upstream);
                slot.approved = Some(host);
                slot.approved_port = destination;
                slot.report_name = Some(ordinal.get());
                open_relay(serving, index);
                serving.slots[index].tunnel = Some(serving.storage_mut().finish_setup(handle));
                peers.push((client, sink));
            }
            assert_eq!(
                serving.storage().occupied(),
                3,
                "all three relay seats are live"
            );
            assert_eq!(
                serving.project_tripwire(0, Violation::Ja4Change { ordinal: blocked }),
                Effect::Block {
                    scope: Scope::Domain
                },
                "the JA4 change must select Block FQDN"
            );
            for (client, sink) in &mut peers[..2] {
                for stream in [client, sink] {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .expect("closure timeout");
                    assert_eq!(
                        stream.read(&mut [0]).expect("read closure"),
                        0,
                        "blocked relay peer must see EOF"
                    );
                }
            }
            assert_eq!(
                serving.storage().occupied(),
                1,
                "only the live same-host different-port relay may retain its seat"
            );
            let (client, sink) = &mut peers[2];
            client
                .write_all(b"alive")
                .expect("write to the surviving client");
            wait_readable(
                serving.slots[2].client.as_ref().expect("sibling client"),
                "sibling client payload",
            );
            serving
                .client_readable(2)
                .expect("relay surviving client payload");
            assert_eq!(
                read_until(sink, b"alive"),
                b"alive",
                "the surviving relay must still forward"
            );
        });
    }
}

#[cfg(feature = "alloc-witness")]
struct IdleExpiryCase {
    serving: ServingLoop,
    reader: std::os::unix::net::UnixStream,
    boot: [u8; 8192],
}

#[cfg(feature = "alloc-witness")]
fn publish_idle_expiry_a(storage: &mut ServeStorage) {
    publish_idle_expiry_a_with_ttl(storage, 1);
}

/// The relay expiry fixture must still hold a live proof after an arbitrary
/// amount of setup, so it publishes a minutes-wide evidential window instead of
/// the idle fixture's one second; the test then advances the mounted clock to
/// the exact deadline rather than waiting for wall time to cross it.
#[cfg(feature = "alloc-witness")]
const RELAY_PROOF_TTL_SECS: u32 = 300;

#[cfg(feature = "alloc-witness")]
fn publish_idle_expiry_a_with_ttl(storage: &mut ServeStorage, supporting_ttl: u32) {
    use crate::dns::cache::evidence::{Evidence, ResolverSource};
    use crate::dns::cache::{Family, Generation, StagedPositive};
    use crate::eligibility::NumericAddr;
    let name = storage.cache().name_index(0).expect("cached name index");
    let proof = Evidence::new(
        false,
        false,
        false,
        ResolverSource::UNKNOWN,
        Some(supporting_ttl),
        1000,
    )
    .expect("A proof evidence");
    let staged = StagedPositive::stage_with_evidence(
        name,
        Family::A,
        Generation::INITIAL,
        &[NumericAddr::V4([8, 8, 8, 8].into())],
        1000,
        u64::from(supporting_ttl),
        Some(proof),
    )
    .expect("stage the A positive");
    storage
        .cache_mut()
        .publish_positive(&staged)
        .expect("publish the A positive");
}

#[cfg(feature = "alloc-witness")]
fn publish_idle_expiry_aaaa(storage: &mut ServeStorage) {
    use crate::dns::cache::evidence::{Evidence, ResolverSource};
    use crate::dns::cache::{Family, Generation, StagedPositive};
    use crate::eligibility::NumericAddr;
    let name = storage.cache().name_index(0).expect("cached name index");
    let proof = Evidence::new(false, false, false, ResolverSource::UNKNOWN, Some(2), 1000)
        .expect("Aaaa proof evidence");
    let staged = StagedPositive::stage_with_evidence(
        name,
        Family::Aaaa,
        Generation::INITIAL,
        &[NumericAddr::V6(
            [
                0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ]
            .into(),
        )],
        1000,
        2,
        Some(proof),
    )
    .expect("stage the Aaaa positive");
    storage
        .cache_mut()
        .publish_positive(&staged)
        .expect("publish the Aaaa positive");
}

#[cfg(feature = "alloc-witness")]
fn witnessed_idle_storage(
    config: &crate::config::Config,
) -> (ServeStorage, std::os::unix::net::UnixStream) {
    use std::os::unix::net::UnixStream;

    let mut storage = ServeStorage::boot(config).expect("boot the idle expiry storage");
    let (reader, writer) = UnixStream::pair().expect("unix log pair");
    reader.set_nonblocking(true).expect("reader nonblocking");
    writer.set_nonblocking(true).expect("writer nonblocking");
    *storage.logs_mut() =
        crate::log::LogStore::with_fd(&writer).expect("log store on the unix writer");
    storage
        .dns_mut()
        .begin_window(
            SocketAddr::from(([127, 0, 0, 1], 9)),
            *config.resolver_set(),
            1000,
            Duration::ZERO,
        )
        .expect("open the idle expiry DNS window");
    (storage, reader)
}

#[cfg(feature = "alloc-witness")]
fn seeded_idle_expiry_case(dual_family: bool) -> IdleExpiryCase {
    use crate::dns::transport::StartupReport;

    let config = config(1).with_kernel_assigned_test_listener();
    let (mut storage, mut reader) = witnessed_idle_storage(&config);
    publish_idle_expiry_a(&mut storage);
    if dual_family {
        publish_idle_expiry_aaaa(&mut storage);
    }
    let outcome = storage
        .settle_startup(1000, StartupReport::default(), 0, false)
        .expect("settle the seeded startup");
    let listener = outcome.into_listener().expect("seeded startup is serving");
    storage.logs_mut().drain_sink();
    let mut boot = [0u8; 8192];
    assert!(reader.read(&mut boot).unwrap() > 0);
    assert_eq!(storage.logs().len(), 0);
    let traffic = crate::inventory::TrafficStorage::allocate().expect("boot traffic storage");
    let serving =
        ServingLoop::new(storage, listener, traffic).expect("serving on the seeded storage");
    // Mounted at the DNS window origin: cache_secs at the origin reads now0.
    let origin = serving.storage().dns().window_start();
    assert_eq!(serving.storage().cache_secs(origin), 1000);
    IdleExpiryCase {
        serving,
        reader,
        boot,
    }
}

#[cfg(feature = "alloc-witness")]
fn fill_idle_log_queue(serving: &mut ServingLoop) {
    use crate::dns::cache::Family;
    for _ in 0..crate::log::QUEUE_SLOTS {
        serving.storage_mut().logs_mut().startup_warning_ctx(
            1000,
            "sub.example.org",
            Family::A,
            "timeout",
            None,
        );
    }
    assert!(serving.storage().logs().is_full());
}

#[cfg(feature = "alloc-witness")]
fn await_proof_expiry_gap(serving: &mut ServingLoop) {
    let before = Instant::now();
    let expiry = serving
        .storage()
        .assurance_wake(before)
        .expect("assurance wake query")
        .expect("valid proof has an expiry wake");
    // Fixture setup can outlive the proof window under load; the wake is then
    // immediate (`expiry == before`) and the gap is already open, so cross it
    // without sleeping. The post-gap assertions below stay exact either way.
    if expiry > before {
        std::thread::sleep(expiry.saturating_duration_since(before) + Duration::from_millis(25));
    }
    let after = Instant::now();
    assert!(after >= expiry);
    assert_eq!(
        serving
            .storage()
            .assurance_wake(after)
            .expect("post-gap assurance wake query"),
        Some(after),
        "an overdue, unobserved expiry remains immediate after crossing the clock gap"
    );
}

#[cfg(feature = "alloc-witness")]
fn check_idle_signal_effect(serving: &ServingLoop, signal_first: bool) {
    if signal_first {
        assert!(
            serving.is_shutdown(),
            "SIGTERM must take effect on the expiry turn"
        );
        assert!(
            serving.listener.is_none(),
            "SIGTERM must stop admission on the expiry turn"
        );
    } else {
        assert!(
            !serving.is_shutdown(),
            "expiry must wake before the safety signal"
        );
    }
}

#[cfg(feature = "alloc-witness")]
fn finish_idle_expiry_case(case: &mut IdleExpiryCase, full_queue: bool, signal_first: bool) {
    if !full_queue {
        case.serving.storage_mut().logs_mut().drain_sink();
        assert!(case.reader.read(&mut case.boot).unwrap() > 0);
        if !signal_first {
            assert!(
                case.serving.poll_timeout().is_none(),
                "no slot, DNS, log or refresh deadline remains"
            );
        }
    }
}

#[cfg(feature = "alloc-witness")]
fn run_idle_expiry_case(
    gap_after_preview: bool,
    full_queue: bool,
    dual_family: bool,
    signal_first: bool,
) {
    use std::io::Write as _;

    let mut case = seeded_idle_expiry_case(dual_family);
    if full_queue {
        fill_idle_log_queue(&mut case.serving);
    }
    let dropped_before = case.serving.storage().logs().dropped();
    if gap_after_preview {
        await_proof_expiry_gap(&mut case.serving);
    }
    let mut wake = case
        .serving
        .signal_wake_mut()
        .expect("signal wake writer")
        .try_clone()
        .expect("cloned signal wake writer");
    if signal_first {
        wake.write_all(&[1]).expect("pre-signalled wake byte");
    }
    let counts = watched_idle_turn(&mut case.serving, wake, Duration::from_secs(3));
    assert!(
        counts.all_zero(),
        "the actual idle expiry turn must not allocate: {counts:?}"
    );
    check_idle_expiry_log(&mut case.serving, full_queue, dual_family, dropped_before);
    check_idle_signal_effect(&case.serving, signal_first);
    if dual_family {
        check_second_family_expiry(&mut case.serving, &mut case.reader, &mut case.boot);
    }
    assert!(
        case.serving
            .storage()
            .assurance_wake(Instant::now())
            .unwrap()
            .is_none(),
        "an already observed expiry must not keep scheduling zero-time waits"
    );
    finish_idle_expiry_case(&mut case, full_queue, signal_first);
}

#[cfg(feature = "alloc-witness")]
#[test]
fn idle_run_once_observes_trusted_proof_expiry_without_dns_publication() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            for (gap_after_preview, full_queue, dual_family, signal_first) in [
                (false, false, false, false),
                (true, false, false, false),
                (true, true, false, false),
                (false, false, true, false),
                (true, false, false, true),
            ] {
                run_idle_expiry_case(gap_after_preview, full_queue, dual_family, signal_first);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(feature = "alloc-witness")]
fn check_second_family_expiry(
    serving: &mut ServingLoop,
    reader: &mut std::os::unix::net::UnixStream,
    boot: &mut [u8; 8192],
) {
    serving.storage_mut().logs_mut().drain_sink();
    assert!(reader.read(boot).unwrap() > 0);
    let (result, counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
        serving.run_once(Some(Duration::from_secs(3)))
    });
    result.expect("the dual-family expiry turn must complete");
    assert!(
        counts.all_zero(),
        "dual-family expiry turn allocated: {counts:?}"
    );
    let frame = std::str::from_utf8(
        serving
            .storage()
            .logs()
            .last_record_bytes()
            .expect("the expiry change record must be present"),
    )
    .expect("the expiry change record must be valid UTF-8");
    assert!(
        frame.contains("seq=2 phase=change") && frame.contains("aaaa_retained_time_valid=0"),
        "{frame}"
    );
}

#[cfg(feature = "alloc-witness")]
fn watched_idle_turn(
    serving: &mut ServingLoop,
    mut wake: std::os::unix::net::UnixStream,
    timeout: Duration,
) -> crate::alloc::Counts {
    use std::io::Write as _;
    let (done, cancelled) = std::sync::mpsc::channel::<()>();
    let guard = std::thread::spawn(move || {
        if cancelled.recv_timeout(timeout).is_err() {
            wake.write_all(&[1])
                .expect("the wake byte must reach the idle-expiry wake pipe");
        }
    });
    let (result, counts) =
        crate::alloc::run_phase(crate::alloc::Phase::Serving, || serving.run_once(None));
    let _ = done.send(());
    guard.join().unwrap();
    result.expect("the idle expiry turn must complete");
    counts
}

#[cfg(feature = "alloc-witness")]
fn check_idle_expiry_log(
    serving: &mut ServingLoop,
    full_queue: bool,
    dual_family: bool,
    dropped_before: u64,
) {
    if full_queue {
        assert_eq!(serving.storage().logs().dropped(), dropped_before + 1);
        serving
            .run_once(Some(Duration::ZERO))
            .expect("the full-queue expiry turn must complete");
        assert_eq!(
            serving.storage().logs().dropped(),
            dropped_before + 1,
            "dropped expiry must not retry"
        );
    } else {
        let frame = serving
            .storage()
            .logs()
            .last_record_bytes()
            .map_or("", |bytes| {
                std::str::from_utf8(bytes)
                    .expect("the idle expiry change record must be valid UTF-8")
            });
        assert!(
            frame.contains("phase=change")
                && frame.contains("a_current=\"trusted\"")
                && frame.contains("a_retained_time_valid=0"),
            "idle expiry must emit an owned change: {frame}"
        );
        if dual_family {
            assert!(frame.contains("aaaa_retained_time_valid=1"), "{frame}");
        }
    }
}

mod listener_backoff {
    use super::*;

    #[test]
    /// The accept backoff is a real pause, not advisory state: a listener
    /// readiness dispatch while the listener is paused must admit nothing, even
    /// with a client already queued in the kernel backlog.
    fn paused_listener_dispatch_accepts_nothing() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let _client = connect(port);
            std::thread::sleep(Duration::from_millis(20));
            serving.progress.work_since_recheck = 0;
            serving
                .pause_listener(Instant::now())
                .expect("pause the live listener");

            serving
                .dispatch_readiness(
                    Token(0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("paused listener readiness");

            assert_eq!(
                serving.storage().occupied(),
                0,
                "a paused listener must accept nothing while its backoff is in the future"
            );
        });
    }

    #[test]
    /// The paused listener must supply the poll wake: with the pause armed and
    /// no nearer deadline, `poll_timeout` returns a wait no longer than the
    /// remaining backoff, so the resume is guaranteed rather than advisory.
    fn paused_listener_folds_into_poll_timeout() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let base = serving.poll_timeout();
            assert!(
                base.is_none_or(|wait| wait > ACCEPT_BACKOFF),
                "the baseline wait must not already be bounded by the accept pause: {base:?}"
            );

            let seeded = Instant::now();
            serving
                .pause_listener(seeded)
                .expect("pause the live listener");
            let remaining = ACCEPT_BACKOFF.saturating_sub(seeded.elapsed());
            let folded = serving
                .poll_timeout()
                .expect("an armed accept pause must contribute a poll wait");
            assert!(
                folded > Duration::ZERO && folded <= remaining,
                "the folded wait {folded:?} must be positive and no longer than the remaining pause {remaining:?}"
            );
        });
    }

    #[test]
    /// Once the pause has elapsed, `resume_listener` clears it and re-registers
    /// the listener, and the client queued during the pause is admitted and
    /// served a real response instead of hanging.
    fn elapsed_listener_pause_resumes_and_serves_the_queued_client() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client
                .set_read_timeout(Some(Duration::from_millis(500)))
                .expect("client read timeout");
            std::thread::sleep(Duration::from_millis(20));
            serving
                .pause_listener(Instant::now())
                .expect("pause the live listener");
            pump(serving, 2);
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the paused listener must not admit the queued client early"
            );

            // The listener is already withdrawn; only the resume instant moves
            // into the past, exactly as the elapsed backoff would.
            serving.listener_arm = ListenerArm::Paused {
                at: Instant::now() - Duration::from_millis(1),
            };
            pump_until_admitted(
                serving,
                "an elapsed pause must resume admission of the queued client",
            );

            client
                .write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("write head");
            pump_until_client_ready(
                serving,
                &client,
                "the resumed listener to serve the queued client",
            );
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 403"),
                "the resumed listener must serve the queued client, got {body:?}"
            );
        });
    }

    #[test]
    /// The real pause cycle: pausing the live listener deregisters it, and the
    /// resume must re-arm it with the registration call that matches the
    /// deregistered state. On an epoll target a `reregister` of a withdrawn
    /// source fails with ENOENT, so an unguarded rearm breaks the first real
    /// accept error fatally; the re-armed listener must also accept and serve
    /// the client queued during the pause.
    fn listener_rearm_after_pause_registers_the_deregistered_listener() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let mut client = connect(port);
            client
                .set_read_timeout(Some(Duration::from_millis(500)))
                .expect("client read timeout");
            std::thread::sleep(Duration::from_millis(20));

            serving
                .pause_listener(Instant::now())
                .expect("pause the live listener");
            serving
                .resume_listener(Instant::now() + ACCEPT_BACKOFF + Duration::from_secs(1))
                .expect("the rearm must re-register the deregistered listener");

            pump_until_admitted(
                serving,
                "the re-armed listener must accept the client queued during the pause",
            );

            client
                .write_all(b"CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n")
                .expect("write head");
            pump_until_client_ready(
                serving,
                &client,
                "the re-armed listener to serve the queued client",
            );
            let body = read_until(&mut client, b"\r\n\r\n");
            assert!(
                body.starts_with(b"HTTP/1.1 403"),
                "the re-armed listener must serve the queued client, got {body:?}"
            );
        });
    }

    #[test]
    /// A connection-scoped accept failure (`ConnectionAborted`) must not arm the
    /// backoff or withdraw the listener: the same dispatch drains it and accepts
    /// the client already queued in the backlog, so a reachable peer cannot turn
    /// one aborted connection into a global admission throttle.
    fn aborted_accept_is_drained_and_the_queued_client_is_accepted() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let _client = connect(port);
            std::thread::sleep(Duration::from_millis(20));
            serving.inject_accept_fault(io::ErrorKind::ConnectionAborted);
            serving
                .dispatch_readiness(
                    Token(0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("listener dispatch after a connection-scoped accept error");
            assert_eq!(
                serving.storage().occupied(),
                1,
                "the queued client must be accepted in the same dispatch as the drained error"
            );
            assert!(
                matches!(serving.listener_arm, ListenerArm::Registered),
                "a connection-scoped accept error must leave the listener registered"
            );
        });
    }

    #[test]
    /// A resource-scoped accept failure still arms exactly the bounded backoff
    /// and withdraws the listener: the D10 pause/wake/rearm path is unchanged.
    fn resource_accept_failure_still_arms_the_backoff() {
        let port = ephemeral_port();
        with_serving_stack(port, move |serving| {
            let _client = connect(port);
            std::thread::sleep(Duration::from_millis(20));
            serving.inject_accept_fault(io::ErrorKind::OutOfMemory);
            let before = Instant::now();
            serving
                .dispatch_readiness(
                    Token(0),
                    Readiness {
                        readable: true,
                        ..Readiness::none()
                    },
                )
                .expect("listener dispatch after a resource accept failure");
            let after = Instant::now();
            let ListenerArm::Paused { at } = serving.listener_arm else {
                panic!("a resource accept failure must withdraw the listener");
            };
            assert!(
                at >= before + ACCEPT_BACKOFF && at <= after + ACCEPT_BACKOFF,
                "the pause must be armed exactly ACCEPT_BACKOFF from the resource failure"
            );
            assert_eq!(
                serving.storage().occupied(),
                0,
                "the queued client must not be accepted while the resource backoff is armed"
            );
        });
    }
}

#[cfg(test)]
mod refusals;

#[cfg(feature = "alloc-witness")]
fn seed_expired_negative_alongside_positive(storage: &mut ServeStorage, nx: bool) {
    use crate::dns::cache::evidence::{Evidence, ResolverSource};
    use crate::dns::cache::{Family, Generation, StagedPositive};
    use crate::eligibility::NumericAddr;

    let target = storage.cache().name_index(0).expect("the alpha name index");
    let other = storage.cache().name_index(1).expect("the beta name index");
    let proof = Evidence::new(false, false, false, ResolverSource::UNKNOWN, Some(1), 1000)
        .expect("the expiry proof evidence");
    let other_positive = StagedPositive::stage(
        other,
        Family::A,
        Generation::INITIAL,
        &[NumericAddr::V4([8, 8, 8, 8].into())],
        1000,
        60,
    )
    .expect("stage the positive binding");
    storage
        .cache_mut()
        .publish_positive(&other_positive)
        .expect("publish the positive binding");
    if nx {
        storage
            .cache_mut()
            .evict_nxdomain_evidenced(target, proof)
            .expect("evict the alpha name with NXDOMAIN evidence");
    } else {
        storage
            .cache_mut()
            .evict_nodata_evidenced(target, Family::A, proof)
            .expect("evict the alpha name with NODATA evidence");
    }
    assert!(
        storage
            .cache()
            .negative_projection(target, Family::A, 1000)
            .expect("the alpha name must retain a negative projection")
            .is_some()
    );
}

#[cfg(feature = "alloc-witness")]
#[test]
fn idle_negative_expiry_does_not_revive_positive_bindings() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use crate::dns::cache::Family;
            use crate::dns::transport::StartupReport;
            use crate::runtime::storage::{ServingMode, StartupDecision};

            for nx in [false, true] {
                let doc = "listen = \"127.0.0.1:9\"\nstartup_unresolved_allowance = 1\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = { action = \"notify\", scope = \"connection\" }\nhost_not_allowlisted = { action = \"block\", scope = \"all\" }\ntls_profile = { action = \"block\", scope = \"all\" }\nech = { action = \"block\", scope = \"connection\" }\n[allowed_fqdn.\"alpha.example.org:443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"resolver_trusted\"\n[allowed_fqdn.\"beta.example.org:443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"resolver_trusted\"\n";
                let config = crate::config::parse_config_document(doc).unwrap().with_kernel_assigned_test_listener();
                assert_eq!(config.allowlist().get(0).unwrap().as_str(), "alpha.example.org");
                let (mut storage, mut reader) = witnessed_idle_storage(&config);
                seed_expired_negative_alongside_positive(&mut storage, nx);
                let outcome = storage.settle_startup(1000, StartupReport::default(), 0, false).unwrap();
                assert_eq!(outcome.decision(), StartupDecision::Serve(ServingMode::Degraded));
                let listener = outcome.into_listener().unwrap();
                storage.logs_mut().drain_sink();
                let mut bytes = [0u8; 16384];
                assert!(reader.read(&mut bytes).unwrap() > 0);
                assert_eq!(storage.logs().len(), 0);
                let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
                let mut serving = ServingLoop::new(storage, listener, traffic).unwrap();
                // Mounted at the DNS window origin: cache_secs at the origin reads now0.
                let origin = serving.storage().dns().window_start();
                assert_eq!(serving.storage().cache_secs(origin), 1000);
                let wake = serving.signal_wake_mut().unwrap().try_clone().unwrap();
                let counts = watched_idle_turn(&mut serving, wake, Duration::from_secs(3));
                assert!(counts.all_zero(), "idle negative expiry turn allocated: {counts:?}");
                assert!(!serving.is_shutdown(), "expiry must precede watchdog signal");
                let frame = std::str::from_utf8(serving.storage().logs().last_record_bytes().unwrap()).unwrap();
                assert!(frame.contains("name=\"alpha.example.org\"") && frame.contains("seq=1 phase=change"), "{frame}");
                assert!(frame.contains("a_retained_time_valid=0") && frame.contains("a_outcome=\"unknown\""), "{frame}");
                if nx {
                    assert!(frame.contains("a_retained_kind=\"nx\"") && frame.contains("aaaa_retained_kind=\"nx\"") && frame.contains("aaaa_retained_time_valid=0"), "{frame}");
                } else {
                    assert!(frame.contains("a_retained_kind=\"nodata\"") && frame.contains("aaaa_retained=\"none\""), "{frame}");
                }
                let now = serving.storage().cache_secs(Instant::now());
                let target = serving.storage().cache().name_index(0).unwrap();
                for family in Family::ALL {
                    assert_eq!(serving.storage().cache().entry(target, family).unwrap().bindings(), &[]);
                    assert!(serving.storage().cache().negative_projection(target, family, now).unwrap().is_none());
                }
                assert!(serving.storage().assurance_wake(Instant::now()).unwrap().is_none());
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(feature = "alloc-witness")]
fn seed_strong_proof_names(storage: &mut ServeStorage) -> crate::eligibility::NumericAddr {
    use crate::dns::cache::evidence::{Evidence, ResolverSource};
    use crate::dns::cache::{Family, Generation, StagedPositive};
    use crate::eligibility::NumericAddr;

    let addr = NumericAddr::V4([8, 8, 8, 8].into());
    for (ordinal, delegated) in [(0, false), (1, true)] {
        let name = storage.cache().name_index(ordinal).expect("name index");
        let proof = Evidence::new(
            delegated,
            true,
            delegated,
            ResolverSource::index(0).expect("the unknown resolver source"),
            Some(1),
            1000,
        )
        .expect("the proof evidence for the seeded name");
        storage
            .cache()
            .check_publication_requirement(name, Some(proof), 1000)
            .expect("the seeded name meets the publication requirement");
        let staged = StagedPositive::stage_with_evidence(
            name,
            Family::A,
            Generation::INITIAL,
            &[addr],
            1000,
            1,
            Some(proof),
        )
        .expect("stage the seeded positive binding");
        storage
            .cache_mut()
            .publish_positive(&staged)
            .expect("publish the seeded positive binding");
        assert!(
            storage
                .cache()
                .is_name_admissible(name, 1000)
                .expect("the seeded name must be admissible")
        );
        assert!(
            storage
                .cache()
                .is_peer_admissible(name, Family::A, addr, 1000)
                .expect("the seeded peer must be admissible")
        );
    }
    addr
}

#[cfg(feature = "alloc-witness")]
#[test]
fn idle_strong_proof_expiry_denies_new_peer_admission() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use crate::dns::cache::Family;
            use crate::dns::transport::StartupReport;
            use crate::runtime::storage::{ServingMode, StartupDecision};

            let doc = "listen = \"127.0.0.1:9\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1#cloudflare-dns.com#pin-sha256=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"]\nrecursive_dnssec_policy = \"root_validating_no_stale\"\n[any_illegal]\nconnect_parse = { action = \"notify\", scope = \"connection\" }\nhost_not_allowlisted = { action = \"block\", scope = \"all\" }\ntls_profile = { action = \"block\", scope = \"all\" }\nech = { action = \"block\", scope = \"connection\" }\n[allowed_fqdn.\"a.example:443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"resolver_authenticated\"\n[allowed_fqdn.\"a.example:8443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"delegated_dnssec\"\n";
            let config = crate::config::parse_config_document(doc).unwrap().with_kernel_assigned_test_listener();
            let (mut storage, mut reader) = witnessed_idle_storage(&config);
            let addr = seed_strong_proof_names(&mut storage);
            let outcome = storage.settle_startup(1000, StartupReport::default(), 0, false).unwrap();
            assert_eq!(outcome.decision(), StartupDecision::Serve(ServingMode::Full));
            let listener = outcome.into_listener().unwrap();
            storage.logs_mut().drain_sink();
            let mut bytes = [0u8; 16384];
            assert!(reader.read(&mut bytes).unwrap() > 0);
            assert_eq!(storage.logs().len(), 0);
            let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
            let mut serving = ServingLoop::new(storage, listener, traffic).unwrap();
            // Mounted at the DNS window origin: cache_secs at the origin reads now0.
            let origin = serving.storage().dns().window_start();
            assert_eq!(serving.storage().cache_secs(origin), 1000);
            let wake = serving.signal_wake_mut().unwrap().try_clone().unwrap();
            let counts = watched_idle_turn(&mut serving, wake, Duration::from_secs(3));
            assert!(counts.all_zero(), "strong expiry turn allocated: {counts:?}");
            assert!(!serving.is_shutdown(), "expiry must precede watchdog signal");
            let now = serving.storage().cache_secs(Instant::now());
            assert!(now >= 1001);
            for ordinal in 0..2 {
                let name = serving.storage().cache().name_index(ordinal).unwrap();
                assert!(serving.storage().cache().entry(name, Family::A).unwrap().bindings().contains(&addr));
                assert!(!serving.storage().cache().is_name_admissible(name, now).unwrap());
                assert!(!serving.storage().cache().is_peer_admissible(name, Family::A, addr, now).unwrap());
            }
            serving.storage_mut().logs_mut().drain_sink();
            let n = reader.read(&mut bytes).unwrap();
            let text = std::str::from_utf8(&bytes[..n]).unwrap();
            let frames: Vec<_> = text.lines().filter(|line| line.contains("kind=dns_assurance ")).collect();
            assert_eq!(frames.len(), 2, "{text}");
            assert!(frames.iter().any(|frame| frame.contains("port=443 ") && frame.contains("a_retained_class=\"authenticated\"") && frame.contains("a_retained_time_valid=0")), "{text}");
            assert!(frames.iter().any(|frame| frame.contains("port=8443 ") && frame.contains("a_retained_class=\"delegated\"") && frame.contains("a_retained_time_valid=0")), "{text}");
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(feature = "alloc-witness")]
#[test]
fn waiting_dns_exchange_does_not_mask_idle_proof_expiry() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use crate::dns::transport::StartupReport;
            use crate::dns::transport::tests::{Step, spawn_bounded_responder};
            use std::io::Write as _;
            use std::os::unix::net::UnixStream;

            let responder = spawn_bounded_responder(vec![vec![
                Step::Stall(Duration::from_secs(3)),
                Step::PositiveA {
                    ttl: 60,
                    octets: [9, 9, 9, 9],
                },
            ]]);
            let config = config(1).with_kernel_assigned_test_listener();
            let mut storage = ServeStorage::boot(&config).unwrap();
            let (mut reader, writer) = UnixStream::pair().unwrap();
            reader.set_nonblocking(true).unwrap();
            writer.set_nonblocking(true).unwrap();
            *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).unwrap();
            let peer = SocketAddr::from(([127, 0, 0, 1], responder.port()));
            storage
                .dns_mut()
                .begin_window(peer, *config.resolver_set(), 1000, Duration::ZERO)
                .unwrap();
            // A long supporting TTL keeps the evidential marker un-observed
            // across setup, which under CPU oversubscription can outlive a
            // one-second proof window; advance_to_proof_expiry then mounts the
            // clock exactly at the retained deadline so the expiry is due.
            publish_idle_expiry_a_with_ttl(&mut storage, RELAY_PROOF_TTL_SECS);
            let outcome = storage
                .settle_startup(1000, StartupReport::default(), 0, false)
                .unwrap();
            let listener = outcome.into_listener().unwrap();
            storage.logs_mut().drain_sink();
            let mut bytes = [0u8; 8192];
            assert!(reader.read(&mut bytes).unwrap() > 0);
            let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
            let mut serving = ServingLoop::new(storage, listener, traffic).unwrap();
            let exchange_deadline = start_waiting_dns_exchange(&mut serving);
            // The mounted deadline falls before the exchange deadline by
            // construction, so a waiting DNS exchange must not mask the expiry.
            let now = advance_to_proof_expiry(&mut serving);
            let expiry = serving
                .storage()
                .assurance_wake(now)
                .expect("the assurance wake must be computed")
                .expect("the idle proof expiry must still be pending");
            assert!(expiry < exchange_deadline);
            let mut wake = serving.signal_wake_mut().unwrap().try_clone().unwrap();
            let (done, cancelled) = std::sync::mpsc::channel::<()>();
            let guard = std::thread::spawn(move || {
                if cancelled.recv_timeout(Duration::from_secs(2)).is_err() {
                    wake.write_all(&[1]).unwrap();
                }
            });
            let (result, counts) =
                crate::alloc::run_phase(crate::alloc::Phase::Serving, || serving.run_once(None));
            let _ = done.send(());
            guard.join().unwrap();
            result.unwrap();
            assert!(
                counts.all_zero(),
                "waiting-DNS expiry turn allocated: {counts:?}"
            );
            assert!(!serving.is_shutdown());
            assert!(
                serving.storage().dns().test_active_receiving(),
                "DNS exchange must still be waiting"
            );
            let frame =
                std::str::from_utf8(serving.storage().logs().last_record_bytes().unwrap()).unwrap();
            assert!(
                frame.contains("phase=change") && frame.contains("a_retained_time_valid=0"),
                "{frame}"
            );
            responder.finish().unwrap();
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(feature = "alloc-witness")]
fn start_waiting_dns_exchange(serving: &mut ServingLoop) -> Instant {
    use crate::dns::transport::{ExchangeClass, TurnResult};
    serving
        .attach_dns_shared()
        .expect("the serving DNS shared block must attach");
    let exchange_deadline = Instant::now() + Duration::from_secs(5);
    serving
        .storage_mut()
        .start_dns_exchange(0, Family::A, exchange_deadline, ExchangeClass::Serving)
        .expect("the serving DNS exchange must start");
    serving
        .sync_dns_shared()
        .expect("the serving DNS shared block must stay synchronized");
    for _ in 0..32 {
        if serving.storage().dns().test_active_receiving() {
            break;
        }
        assert!(matches!(
            serving.storage_mut().advance_dns_serving().unwrap(),
            (Some(TurnResult::Pending), _)
        ));
        serving
            .sync_dns_shared()
            .expect("the serving DNS shared block must stay synchronized");
        if serving.storage().dns().needs_wait() && !serving.storage().dns().test_active_receiving()
        {
            serving
                .run_once(Some(Duration::from_millis(100)))
                .expect("the DNS wait turn must complete");
        }
    }
    assert!(serving.storage().dns().test_active_receiving());
    exchange_deadline
}

#[cfg(feature = "alloc-witness")]
#[test]
fn primed_live_relay_survives_idle_expiry_and_full_log_drop() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use crate::dns::transport::StartupReport;

            for full_queue in [false, true] {
                let config = config(1).with_kernel_assigned_test_listener();
                let (mut storage, mut reader) = witnessed_idle_storage(&config);
                publish_idle_expiry_a_with_ttl(&mut storage, RELAY_PROOF_TTL_SECS);
                let outcome = storage
                    .settle_startup(1000, StartupReport::default(), 0, false)
                    .unwrap();
                let listener = outcome.into_listener().unwrap();
                storage.logs_mut().drain_sink();
                let mut boot = [0u8; 8192];
                assert!(reader.read(&mut boot).unwrap() > 0);
                let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
                let mut serving = ServingLoop::new(storage, listener, traffic).unwrap();
                let (mut sink_stream, up) = sink_pair();
                sink_stream
                    .set_read_timeout(Some(Duration::from_millis(40)))
                    .unwrap();
                let (client, mut peer) = relay_peer_pair();
                prime_expiry_relay(&mut serving, up, client);
                if full_queue {
                    fill_relay_log_until_expiry(&mut serving);
                } else {
                    advance_to_proof_expiry(&mut serving);
                }
                let dropped = serving.storage().logs().dropped();
                let wake = serving.signal_wake_mut().unwrap().try_clone().unwrap();
                let counts = watched_idle_turn(&mut serving, wake, Duration::from_secs(3));
                assert!(counts.all_zero(), "relay expiry turn allocated: {counts:?}");
                assert!(!serving.is_shutdown());
                assert!(matches!(serving.slots[0].stage, SlotStage::Relay));
                assert!(serving.slots[0].client.is_some() && serving.slots[0].upstream.is_some());
                if full_queue {
                    assert_eq!(serving.storage().logs().dropped(), dropped + 1);
                } else {
                    let frame =
                        std::str::from_utf8(serving.storage().logs().last_record_bytes().unwrap())
                            .unwrap();
                    assert!(
                        frame.contains("phase=change") && frame.contains("a_retained_time_valid=0"),
                        "{frame}"
                    );
                }
                assert_expiry_relay_forwards(&mut serving, &mut peer, &mut sink_stream);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(feature = "alloc-witness")]
fn fill_relay_log_until_expiry(serving: &mut ServingLoop) {
    for _ in 0..crate::log::QUEUE_SLOTS {
        serving.storage_mut().logs_mut().startup_warning_ctx(
            1000,
            "sub.example.org",
            Family::A,
            "timeout",
            None,
        );
    }
    assert!(serving.storage().logs().is_full());
    let now = advance_to_proof_expiry(serving);
    assert_eq!(
        serving
            .storage()
            .assurance_wake(now)
            .expect("the assurance wake must be computed"),
        Some(now),
        "a filled log queue must leave a pending assurance wake at the proof expiry"
    );
}

/// Advances the mounted serving clock to the seeded proof's retained
/// evidential deadline, so the expiry is due at the returned instant however
/// much wall time fixture setup consumed. The deadline is a cache-seconds
/// value, so mounting `now0` at it is exact rather than a wall-clock guess.
#[cfg(feature = "alloc-witness")]
fn advance_to_proof_expiry(serving: &mut ServingLoop) -> Instant {
    let deadline = serving
        .storage()
        .cache()
        .retained_evidential_deadline(
            serving
                .storage()
                .cache()
                .name_index(0)
                .expect("cached name index"),
            Family::A,
        )
        .expect("the proof deadline must be readable")
        .expect("the seeded proof must carry an evidential deadline");
    let now = Instant::now();
    serving.storage_mut().mount_clock(now, deadline);
    now
}

#[cfg(feature = "alloc-witness")]
fn prime_expiry_relay(
    serving: &mut ServingLoop,
    up: mio::net::TcpStream,
    client: mio::net::TcpStream,
) {
    let slot = &mut serving.slots[0];
    slot.upstream = Some(up);
    slot.client = Some(client);
    slot.head_len = 4;
    slot.buf_base = 0;
    slot.buf_len = 0;
    slot.idle_deadline = Some(Instant::now() + Duration::from_secs(30));
    open_relay(serving, 0);
    serving.sync_live_deadline(0);
    serving
        .register_upstream(0)
        .expect("the primed relay upstream must register");
    serving
        .register_client(0)
        .expect("the primed relay client must register");
    serving
        .run_once(Some(Duration::ZERO))
        .expect("the zero-timeout primed relay turn must complete");
    assert!(matches!(serving.slots[0].stage, SlotStage::Relay));
    assert!(serving.slots[0].client.is_some() && serving.slots[0].upstream.is_some());
}

#[cfg(feature = "alloc-witness")]
fn assert_expiry_relay_forwards(
    serving: &mut ServingLoop,
    peer: &mut TcpStream,
    sink_stream: &mut TcpStream,
) {
    use std::io::Write as _;
    peer.write_all(b"ping")
        .expect("the relay peer ping must reach the proxy");
    let mut got = [0u8; 4];
    let mut received = 0;
    for _ in 0..100 {
        let (result, counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
            serving.run_once(Some(Duration::from_millis(20)))
        });
        result.expect("the relay forwarding turn must complete");
        assert!(counts.all_zero(), "relay forwarding allocated: {counts:?}");
        let read = sink_stream.read(&mut got[received..]);
        let retryable = matches!(
            read,
            Err(ref error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                )
        );
        assert!(
            read.is_ok() || retryable,
            "the sink read must complete or be retryable: {read:?}"
        );
        if let Ok(n) = read {
            received += n;
        }
        if received == got.len() {
            break;
        }
    }
    assert_eq!(&got, b"ping");
    assert!(matches!(serving.slots[0].stage, SlotStage::Relay));
}

#[cfg(feature = "alloc-witness")]
#[test]
fn actual_client_setup_deadline_precedes_idle_proof_expiry() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use crate::dns::cache::evidence::{Evidence, ResolverSource};
            use crate::dns::cache::{Family, Generation, StagedPositive};
            use crate::dns::transport::StartupReport;
            use crate::eligibility::NumericAddr;
            use std::os::unix::net::UnixStream;

            let config = config(1).with_kernel_assigned_test_listener();
            let mut storage = ServeStorage::boot(&config).unwrap();
            let (mut reader, writer) = UnixStream::pair().unwrap();
            reader.set_nonblocking(true).unwrap();
            writer.set_nonblocking(true).unwrap();
            *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).unwrap();
            storage
                .dns_mut()
                .begin_window(
                    SocketAddr::from(([127, 0, 0, 1], 9)),
                    *config.resolver_set(),
                    1000,
                    Duration::ZERO,
                )
                .unwrap();
            let name = storage.cache().name_index(0).unwrap();
            let proof = Evidence::new(false, false, false, ResolverSource::UNKNOWN, Some(12), 1000)
                .unwrap();
            let staged = StagedPositive::stage_with_evidence(
                name,
                Family::A,
                Generation::INITIAL,
                &[NumericAddr::V4([8, 8, 8, 8].into())],
                1000,
                12,
                Some(proof),
            )
            .unwrap();
            storage.cache_mut().publish_positive(&staged).unwrap();
            let listener = storage
                .settle_startup(1000, StartupReport::default(), 0, false)
                .unwrap()
                .into_listener()
                .unwrap();
            let address = listener.local_addr().unwrap();
            storage.logs_mut().drain_sink();
            let mut log_bytes = [0u8; 8192];
            assert!(reader.read(&mut log_bytes).unwrap() > 0);
            let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
            let mut serving = ServingLoop::new(storage, listener, traffic).unwrap();
            let mut client = TcpStream::connect(address).unwrap();
            client
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            serving.run_once(Some(Duration::from_secs(2))).unwrap();
            assert_eq!(serving.storage().occupied(), 1);
            assert!(matches!(serving.slots[0].stage, SlotStage::ReadingConnect));
            serving.run_once(Some(Duration::ZERO)).unwrap();
            let client_deadline = serving.slots[0].setup_deadline.unwrap();
            let proof_deadline = serving
                .storage()
                .assurance_wake(Instant::now())
                .unwrap()
                .unwrap();
            assert!(client_deadline < proof_deadline);
            assert_client_deadline_precedes_proof(
                &mut serving,
                name,
                client_deadline,
                proof_deadline,
            );
            let mut response = [0u8; 512];
            let n = client.read(&mut response).unwrap();
            assert!(response[..n].starts_with(b"HTTP/1.1 504"));
            serving.storage_mut().logs_mut().drain_sink();
            match reader.read(&mut log_bytes) {
                Ok(n) => assert!(
                    !std::str::from_utf8(&log_bytes[..n])
                        .unwrap()
                        .contains("phase=change")
                ),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("log read: {error}"),
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(feature = "alloc-witness")]
fn assert_client_deadline_precedes_proof(
    serving: &mut ServingLoop,
    name: crate::dns::cache::NameIndex,
    client_deadline: Instant,
    proof_deadline: Instant,
) {
    let hard_limit = Instant::now() + Duration::from_secs(11);
    for _ in 0..16 {
        if serving.storage().occupied() == 0 {
            break;
        }
        let remaining = hard_limit.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let (result, counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
            serving.run_once(Some(remaining))
        });
        result.expect("the setup-deadline turn must complete");
        assert!(
            counts.all_zero(),
            "client deadline turn allocated: {counts:?}"
        );
    }
    let observed = Instant::now();
    assert_eq!(
        serving.storage().occupied(),
        0,
        "actual setup deadline must release client"
    );
    assert!(observed >= client_deadline && observed < proof_deadline);
    let now = serving.storage().cache_secs(observed);
    assert!(
        serving
            .storage()
            .cache()
            .family_retained(name, Family::A, now)
            .unwrap()
            .unwrap()
            .time_valid()
    );
    assert!(
        serving
            .storage()
            .assurance_wake(observed)
            .unwrap()
            .is_some_and(|wake| wake > observed)
    );
}

#[cfg(feature = "alloc-witness")]
#[test]
fn synthetic_expiry_clock_fault_is_reported_without_losing_poll_buffer() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use crate::dns::cache::evidence::{Evidence, ResolverSource};
            use crate::dns::cache::{Family, Generation, StagedPositive};
            use crate::dns::transport::StartupReport;
            use crate::eligibility::NumericAddr;
            use crate::runtime::storage::AssuranceObservation;
            use std::os::unix::net::UnixStream;

            let config = config(1).with_kernel_assigned_test_listener();
            let mut storage = ServeStorage::boot(&config).unwrap();
            let (mut reader, writer) = UnixStream::pair().unwrap();
            reader.set_nonblocking(true).unwrap();
            writer.set_nonblocking(true).unwrap();
            *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).unwrap();
            storage
                .dns_mut()
                .begin_window(
                    SocketAddr::from(([127, 0, 0, 1], 9)),
                    *config.resolver_set(),
                    1000,
                    Duration::ZERO,
                )
                .unwrap();
            let name = storage.cache().name_index(0).unwrap();
            let proof = Evidence::new(false, false, false, ResolverSource::UNKNOWN, Some(60), 1000)
                .unwrap();
            let staged = StagedPositive::stage_with_evidence(
                name,
                Family::A,
                Generation::INITIAL,
                &[NumericAddr::V4([8, 8, 8, 8].into())],
                1000,
                60,
                Some(proof),
            )
            .unwrap();
            storage.cache_mut().publish_positive(&staged).unwrap();
            let listener = storage
                .settle_startup(1000, StartupReport::default(), 0, false)
                .unwrap()
                .into_listener()
                .unwrap();
            storage.logs_mut().drain_sink();
            let mut boot = [0u8; 8192];
            assert!(reader.read(&mut boot).unwrap() > 0);
            let future = storage.dns().window_start() + Duration::from_secs(5);
            assert!(future > Instant::now());
            assert_eq!(
                storage.emit_assurance(0, future),
                Ok(AssuranceObservation::Unchanged)
            );
            let traffic = crate::inventory::TrafficStorage::allocate().unwrap();
            let mut serving = ServingLoop::new(storage, listener, traffic).unwrap();
            let sink = StdListener::bind("127.0.0.1:0").unwrap();
            let upstream = mio::net::TcpStream::connect(sink.local_addr().unwrap()).unwrap();
            let (_sink_peer, _) = sink.accept().unwrap();
            let client_listener = StdListener::bind("127.0.0.1:0").unwrap();
            let client =
                mio::net::TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
            let (_client_peer, _) = client_listener.accept().unwrap();
            serving.slots[0].upstream = Some(upstream);
            serving.slots[0].client = Some(client);
            open_relay(&mut serving, 0);
            assert_expiry_clock_fault_preserves_poll_buffer(&mut serving);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(feature = "alloc-witness")]
fn assert_expiry_clock_fault_preserves_poll_buffer(serving: &mut ServingLoop) {
    let length = serving.storage().logs().len();
    serving
        .storage_mut()
        .observe_assurance_expiry(Instant::now());
    assert_eq!(serving.storage().logs().len(), length + 1);
    let frame = std::str::from_utf8(
        serving
            .storage()
            .logs()
            .last_record_bytes()
            .expect("the first clock-fault record must be present"),
    )
    .expect("the first clock-fault record must be valid UTF-8");
    assert!(
        frame.contains("kind=dns_assurance_fault")
            && frame.contains("ordinal=0")
            && frame.contains("phase=\"expiry\"")
            && frame.contains("reason=\"clock_regressed\""),
        "{frame}"
    );
    assert!(!serving.is_shutdown() && serving.listener.is_some());
    assert!(matches!(serving.slots[0].stage, SlotStage::Relay));
    assert!(serving.slots[0].client.is_some() && serving.slots[0].upstream.is_some());
    let (result, counts) = crate::alloc::run_phase(crate::alloc::Phase::Serving, || {
        serving.run_once(Some(Duration::ZERO))
    });
    assert_eq!(result.unwrap_err().kind, io::ErrorKind::Other);
    assert_eq!(serving.storage().logs().len(), length + 2);
    let frame = std::str::from_utf8(
        serving
            .storage()
            .logs()
            .last_record_bytes()
            .expect("the second clock-fault record must be present"),
    )
    .expect("the second clock-fault record must be valid UTF-8");
    assert!(
        frame.contains("kind=dns_assurance_fault")
            && frame.contains("ordinal=0")
            && frame.contains("phase=\"expiry\"")
            && frame.contains("reason=\"clock_regressed\""),
        "{frame}"
    );
    assert!(
        counts.all_zero(),
        "fault path must retain the poll batch: {counts:?}"
    );
}

/// The multi-client poll-batch coalescer as a stateful model-based machine.
///
/// The subject is the production [`CoalescedBatch`]: Pass 1's `fold` merges
/// every drawn `(index, generation, direction, readiness)` token into per-index
/// accumulation in first-arrival order, and Pass 2's `next` pops the
/// arrival-order chain. The model keeps its own record of the first token of
/// each fold epoch, the expected per-direction accumulation, and the full
/// arrival sequence; every invariant compares the subject's observations
/// against that record instead of re-walking the chain as an oracle.
///
/// Invariants (each `#[invariant(always_run)]`):
/// - Q1 `next()` dispatches the folded indices in exact first-arrival order and
///   each folded `(index, generation)` epoch exactly once.
/// - Q2 a token whose generation differs from the epoch's first generation
///   contributes no readiness bit: the subject's per-direction accumulation is
///   unchanged across such a fold.
/// - Q3 the merged readiness observed for a dispatched index is the union of
///   every accepted token the model folded at that index (the subject never
///   clears accumulation on a pop, and the model mirrors that), per direction,
///   and `client_first` is the direction of that epoch's first arrival.
/// - Q4 a dispatched index is unseen again, and a `next()` call the model
///   already knows to be exhausted returns `None`.
/// - Q5 a fresh batch exposes no chain and no folded readiness.
///
/// Independence: Q1's expectation is the model's own `(epoch, index)` fold
/// history, not a second chain walk; Q2 is evidence captured across one fold
/// (before and after accumulation); Q3 compares the subject's exposed
/// accumulation against the model's union, with `client_first` read from the
/// subject and compared to the model's first-arrival direction; Q4 is evidence
/// captured at each pop; Q5 is structural evidence sampled right after the
/// batch swap. No invariant re-calls `fold`/`next` to derive its expectation.
///
/// Interleaving restriction: the machine models the caller's documented
/// two-pass protocol — every token is folded in Pass 1 and the chain is popped
/// only afterwards — so a `fold` drawn after a successful pop in the same
/// batch is skipped. That order is unreachable through
/// [`ServingLoop::dispatch_coalesced_batch`], which folds the whole token snapshot
/// before it pops any slot, and it is deliberately not modelled because a
/// re-folded index would reuse its stale `next` link. Token order, generation
/// changes, directions and readiness values themselves stay fully drawn.
///
/// Documented non-claims (covered elsewhere, never by this machine): a refused
/// client's bytes never reach an upstream (the byte-pinned 400/403/502 reactor
/// tests); shutdown observed by every live tunnel (the owner/runtime
/// alloc-witness turns and the e2e shutdown gate); no peer buffer is reused
/// while live (the buffer is boot-transferred and cursor-managed, so only the
/// stale-generation token hazard is machine-covered here).
mod coalescer_machine {
    use super::*;
    use hegel::TestCase;
    use hegel::generators as gs;

    /// Generations a rule may draw: two values make a stale token (one whose
    /// generation differs from the epoch's first) exactly as likely as a merge,
    /// so both the drop and the union paths are exercised in every case.
    const GENERATIONS: [u64; 2] = [0, 1];

    /// The five readiness bits as a plain comparable value, so the model can
    /// state the expected union without depending on the subject's type.
    #[expect(
        clippy::struct_excessive_bools,
        reason = "the five bits are the subject's own readiness register mirrored for comparison; a bitfield would obscure which bit a failure names"
    )]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct Ready {
        readable: bool,
        writable: bool,
        error: bool,
        read_closed: bool,
        write_closed: bool,
    }

    impl Ready {
        const fn of(ready: Readiness) -> Ready {
            Ready {
                readable: ready.readable,
                writable: ready.writable,
                error: ready.error,
                read_closed: ready.read_closed,
                write_closed: ready.write_closed,
            }
        }

        const fn union(self, other: Ready) -> Ready {
            Ready {
                readable: self.readable || other.readable,
                writable: self.writable || other.writable,
                error: self.error || other.error,
                read_closed: self.read_closed || other.read_closed,
                write_closed: self.write_closed || other.write_closed,
            }
        }

        const fn from_bits(bits: u8) -> Ready {
            Ready {
                readable: bits & 1 != 0,
                writable: bits & 2 != 0,
                error: bits & 4 != 0,
                read_closed: bits & 8 != 0,
                write_closed: bits & 16 != 0,
            }
        }

        const fn into_readiness(self) -> Readiness {
            Readiness {
                readable: self.readable,
                writable: self.writable,
                error: self.error,
                read_closed: self.read_closed,
                write_closed: self.write_closed,
            }
        }
    }

    /// One index as the model remembers it: the per-direction accumulation the
    /// subject also never clears on a pop, the generation of the first token
    /// folded since the last dispatch (`None` while the index is unseen), and
    /// whether that first token was the client arm.
    #[derive(Clone)]
    struct Slot {
        client: Option<Ready>,
        upstream: Option<Ready>,
        epoch: Option<u64>,
        client_first: bool,
    }

    impl Slot {
        const fn fresh() -> Slot {
            Slot {
                client: None,
                upstream: None,
                epoch: None,
                client_first: false,
            }
        }

        fn accumulate(&mut self, upstream: bool, ready: Ready) {
            let slot = if upstream {
                &mut self.upstream
            } else {
                &mut self.client
            };
            let prior = *slot;
            *slot = Some(prior.map_or(ready, |earlier| earlier.union(ready)));
        }
    }

    /// The per-direction accumulation exactly as the subject exposes it.
    type Accumulation = (Option<Ready>, Option<Ready>);

    /// One fold's effect on the subject's accumulation. `stale` marks a token
    /// whose generation differed from the epoch's first generation; Q2 reads
    /// `before == after` for exactly those records.
    struct FoldEvidence {
        index: usize,
        stale: bool,
        before: Accumulation,
        after: Accumulation,
    }

    /// One `next()` observation, with the model's expectation captured at the
    /// same moment so the invariants can compare after the rule returns.
    enum Pop {
        Dispatched {
            epoch: usize,
            index: usize,
            observed: Accumulation,
            observed_client_first: bool,
            still_seen: bool,
            expected: Accumulation,
            expected_client_first: bool,
        },
        /// `next()` returned `None`; `model_remaining` is how many arrivals the
        /// model still expected at that moment.
        Empty { model_remaining: usize },
    }

    /// A fresh batch's structural emptiness, sampled right after the swap.
    #[expect(
        clippy::struct_excessive_bools,
        reason = "each independent structural claim about the fresh batch is its own named flag so a failure names the exact leak"
    )]
    struct ResetEvidence {
        head_none: bool,
        tail_none: bool,
        seen_zero: bool,
        no_slot_seen: bool,
        no_readiness: bool,
    }

    pub(super) struct Coalescer {
        batch: CoalescedBatch,
        slots: Vec<Slot>,
        epoch: usize,
        /// True once the current epoch has dispatched (Pass 2 has begun), so no
        /// further token can be folded into it.
        pass_two: bool,
        /// `(epoch, index)` for every fresh fold that opened an epoch.
        arrivals: Vec<(usize, usize)>,
        folds: Vec<FoldEvidence>,
        pops: Vec<Pop>,
        resets: Vec<ResetEvidence>,
    }

    impl Coalescer {
        pub(super) fn start() -> Coalescer {
            Coalescer {
                batch: CoalescedBatch::new(),
                slots: vec![Slot::fresh(); MAX_TUNNELS],
                epoch: 0,
                pass_two: false,
                arrivals: Vec::new(),
                folds: Vec::new(),
                pops: Vec::new(),
                resets: Vec::new(),
            }
        }

        fn observe(batch: &CoalescedBatch, index: usize) -> Accumulation {
            let slot = &batch.slots[index];
            (slot.client.map(Ready::of), slot.upstream.map(Ready::of))
        }

        fn model_remaining(&self) -> usize {
            let arrivals = self
                .arrivals
                .iter()
                .filter(|(arrival_epoch, _)| *arrival_epoch == self.epoch)
                .count();
            let dispatched = self
                .pops
                .iter()
                .filter(|pop| matches!(pop, Pop::Dispatched { epoch, .. } if *epoch == self.epoch))
                .count();
            arrivals.saturating_sub(dispatched)
        }

        /// Pops one dispatch and records the subject's observation against the
        /// model's expectation, including the post-pop unseen state.
        fn record_pop(&mut self, tc: &TestCase) {
            let remaining = self.model_remaining();
            let Some(index) = self.batch.next() else {
                tc.event("exhausted_no_chain");
                self.pops.push(Pop::Empty {
                    model_remaining: remaining,
                });
                return;
            };
            let observed = Self::observe(&self.batch, index);
            let still_seen = self.batch.slots[index].seen();
            let observed_client_first = self.batch.slots[index].client_first;
            self.pass_two = true;
            let (expected, expected_client_first) =
                self.slots
                    .get_mut(index)
                    .map_or(((None, None), false), |slot| {
                        let expected = (slot.client, slot.upstream);
                        slot.epoch = None;
                        (expected, slot.client_first)
                    });
            if expected.0.is_some() && expected.1.is_some() {
                tc.event("dispatch_both_directions");
            }
            if !expected_client_first {
                tc.event("dispatch_upstream_first");
            }
            let dispatched = self
                .pops
                .iter()
                .filter(|pop| matches!(pop, Pop::Dispatched { epoch, .. } if *epoch == self.epoch))
                .count();
            if dispatched > 1 {
                tc.event("dispatch_multi_slot_epoch");
            }
            self.pops.push(Pop::Dispatched {
                epoch: self.epoch,
                index,
                observed,
                observed_client_first,
                still_seen,
                expected,
                expected_client_first,
            });
        }
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "the hegel state-machine macro hands each rule its own TestCase by value"
    )]
    #[hegel::state_machine]
    impl Coalescer {
        /// Folds one drawn token: index, generation, direction and the five
        /// readiness bits are all drawn here, and the model records what the
        /// subject did to that index's accumulation.
        #[rule(weight = 40.0)]
        fn fold(&mut self, tc: TestCase) {
            if self.pass_two {
                return;
            }
            let index = tc.draw(
                gs::integers::<usize>()
                    .min_value(0)
                    .max_value(MAX_TUNNELS - 1),
            );
            let generation = tc.draw(gs::sampled_from(&GENERATIONS[..]));
            let upstream = tc.draw(gs::booleans());
            let bits = tc.draw(gs::integers::<usize>().min_value(0).max_value(31));
            let ready = Ready::from_bits(u8::try_from(bits).expect("a five-bit readiness mask"));

            let before = Self::observe(&self.batch, index);
            let stale = self.slots[index]
                .epoch
                .is_some_and(|epoch_generation| epoch_generation != generation);
            self.batch
                .fold(index, generation, upstream, ready.into_readiness());

            if stale {
                tc.event("stale_generation_dropped");
            } else {
                let fresh = self.slots[index].epoch.is_none();
                if fresh {
                    tc.event("fresh_fold");
                    self.slots[index].epoch = Some(generation);
                    self.slots[index].client_first = !upstream;
                    self.arrivals.push((self.epoch, index));
                } else {
                    tc.event("generation_merged");
                }
                self.slots[index].accumulate(upstream, ready);
            }
            let after = Self::observe(&self.batch, index);
            self.folds.push(FoldEvidence {
                index,
                stale,
                before,
                after,
            });
        }

        /// Pops one dispatch through the production `next`.
        #[rule(weight = 6.0)]
        fn next(&mut self, tc: TestCase) {
            self.record_pop(&tc);
        }

        /// Replaces the batch with a fresh one and records its structural
        /// emptiness, then probes the empty chain once so Q4 and Q5 see the
        /// `None`.
        #[rule(weight = 2.0)]
        fn reset_to_fresh_batch(&mut self, tc: TestCase) {
            self.batch = CoalescedBatch::new();
            self.slots = vec![Slot::fresh(); MAX_TUNNELS];
            self.epoch += 1;
            self.pass_two = false;
            let evidence = ResetEvidence {
                head_none: self.batch.head == CoalescedBatch::NONE,
                tail_none: self.batch.tail == CoalescedBatch::NONE,
                seen_zero: self.batch.seen == 0,
                no_slot_seen: self.batch.slots.iter().all(|slot| !slot.seen()),
                no_readiness: self
                    .batch
                    .slots
                    .iter()
                    .all(|slot| slot.client.is_none() && slot.upstream.is_none()),
            };
            tc.event("fresh_batch_swap");
            self.resets.push(evidence);
            self.record_pop(&tc);
        }

        #[invariant(always_run)]
        fn q1_dispatch_order_is_first_arrival_and_once(&self, _: TestCase) {
            for epoch in 0..=self.epoch {
                let expected: Vec<usize> = self
                    .arrivals
                    .iter()
                    .filter(|(arrival_epoch, _)| *arrival_epoch == epoch)
                    .map(|(_, index)| *index)
                    .collect();
                let observed: Vec<usize> = self
                    .pops
                    .iter()
                    .filter_map(|pop| match pop {
                        Pop::Dispatched {
                            epoch: pop_epoch,
                            index,
                            ..
                        } if *pop_epoch == epoch => Some(*index),
                        _ => None,
                    })
                    .collect();
                assert!(
                    observed.len() <= expected.len(),
                    "Q1: epoch {epoch} dispatched {} slots but only {} were folded",
                    observed.len(),
                    expected.len()
                );
                assert_eq!(
                    observed[..],
                    expected[..observed.len()],
                    "Q1: epoch {epoch} dispatch order must be the exact first-arrival order, each folded slot once"
                );
            }
        }

        #[invariant(always_run)]
        fn q2_stale_generation_contributes_no_bit(&self, _: TestCase) {
            for fold in &self.folds {
                if fold.stale {
                    assert_eq!(
                        fold.before, fold.after,
                        "Q2: a stale-generation token at index {} changed the merged readiness",
                        fold.index
                    );
                }
            }
        }

        #[invariant(always_run)]
        fn q3_dispatch_merges_the_epoch_union(&self, _: TestCase) {
            for pop in &self.pops {
                if let Pop::Dispatched {
                    index,
                    observed,
                    observed_client_first,
                    expected,
                    expected_client_first,
                    ..
                } = pop
                {
                    assert_eq!(
                        observed, expected,
                        "Q3: dispatched slot {index} merged readiness disagrees with the model union"
                    );
                    assert_eq!(
                        observed_client_first, expected_client_first,
                        "Q3: dispatched slot {index} direction order disagrees with its first arrival"
                    );
                }
            }
        }

        #[invariant(always_run)]
        fn q4_dispatch_consumes_and_exhaustion_is_none(&self, _: TestCase) {
            for pop in &self.pops {
                match pop {
                    Pop::Dispatched {
                        index, still_seen, ..
                    } => {
                        assert!(
                            !still_seen,
                            "Q4: slot {index} is still seen after it was dispatched"
                        );
                    }
                    Pop::Empty {
                        model_remaining, ..
                    } => {
                        assert_eq!(
                            *model_remaining, 0,
                            "Q4: next() returned None while the model still expected {model_remaining} arrivals"
                        );
                    }
                }
            }
        }

        #[invariant(always_run)]
        fn q5_fresh_batch_exposes_no_chain_or_readiness(&self, _: TestCase) {
            for reset in &self.resets {
                assert!(reset.head_none, "Q5: a fresh batch exposes a chain head");
                assert!(reset.tail_none, "Q5: a fresh batch exposes a chain tail");
                assert!(reset.seen_zero, "Q5: a fresh batch counts folded slots");
                assert!(reset.no_slot_seen, "Q5: a fresh batch marks a slot seen");
                assert!(
                    reset.no_readiness,
                    "Q5: a fresh batch carries folded readiness"
                );
            }
        }
    }
}

/// The multi-client poll-batch coalescer as a state machine over drawn token
/// interleavings: model-based coverage of first-arrival dispatch order,
/// once-only dispatch, stale-generation drop and per-direction readiness merge,
/// driving the same production [`CoalescedBatch`] the scripted tests above
/// drive. Its invariant list, independence argument and documented non-claims
/// are on [`coalescer_machine`]; `hegel.toml` owns the case count.
#[hegel::test(derandomize = true)]
fn reactor_coalescer_keeps_first_arrival_dispatch_and_generation_wins(tc: hegel::TestCase) {
    hegel::stateful::machine(coalescer_machine::Coalescer::start())
        .steps(250)
        .run(tc);
}
