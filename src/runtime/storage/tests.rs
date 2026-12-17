use super::*;
use crate::dns::cache::evidence::{Evidence, ResolverSource};
use crate::dns::cache::{Generation, StagedPositive};
use crate::dns::schedule::ScheduleError;
use crate::eligibility::NumericAddr;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The canonical accept-reported peer used by the storage admission seam.
fn test_peer() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
}

const FRESH: u64 = 1000;
const TTL: u64 = 10;
const RETIREMENT: u64 = FRESH + TTL + crate::dns::cache::STALE_GRACE;

fn idx(cache: &Cache, ordinal: usize) -> NameIndex {
    cache.name_index(ordinal).expect("admitted name ordinal")
}

fn v4(octets: [u8; 4]) -> NumericAddr {
    NumericAddr::V4(Ipv4Addr::from(octets))
}

fn v6(octets: [u8; 16]) -> NumericAddr {
    NumericAddr::V6(Ipv6Addr::from(octets))
}

#[cfg(feature = "alloc-witness")]
pub(crate) struct ExpirySeed {
    pub(crate) name: NameIndex,
    pub(crate) proof: Evidence,
    pub(crate) ttl: u64,
}

#[cfg(feature = "alloc-witness")]
pub(crate) fn expiry_family_matrix() -> [(Family, NumericAddr); 2] {
    [
        (Family::A, v4([8, 8, 8, 8])),
        (
            Family::Aaaa,
            v6([
                0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ]),
        ),
    ]
}

#[cfg(feature = "alloc-witness")]
pub(crate) fn stage_expiry_family(
    seed: &ExpirySeed,
    family: Family,
    address: NumericAddr,
) -> Result<StagedPositive, CacheError> {
    StagedPositive::stage_with_evidence(
        seed.name,
        family,
        Generation::INITIAL,
        &[address],
        1000,
        seed.ttl,
        Some(seed.proof),
    )
}

fn config_with_allowance(count: usize, allowance: u8) -> Config {
    let names = match count {
        1 => vec!["alpha.example.org:443"],
        2 => vec!["alpha.example.org:443", "beta.example.org:443"],
        3 => vec![
            "alpha.example.org:443",
            "beta.example.org:443",
            "gamma.example.org:443",
        ],
        _ => panic!("test allowlist helper supports 1..=3 names"),
    };
    let mut doc = format!(
        "listen = \"0.0.0.0:8080\"\nstartup_unresolved_allowance = {allowance}\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n"
    );
    for name in names {
        let _ = write!(
            doc,
            "[allowed_fqdn.\"{name}\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
        );
    }
    crate::config::parse_config_document(&doc).expect("valid test config")
}

fn booted(count: usize, allowance: u8) -> ServeStorage {
    ServeStorage::boot(&config_with_allowance(count, allowance)).expect("boot serving storage")
}

fn with_boot_stack(body: impl FnOnce() + Send + 'static) {
    let t = std::thread::Builder::new()
        .name("boot-test".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(body)
        .expect("spawn boot thread");
    t.join().expect("boot thread");
}

fn publish_a(cache: &mut Cache, ordinal: usize, receipt: u64, ttl: u64) {
    let name = cache.name_index(ordinal).expect("admitted name ordinal");
    let addrs = [v4([1, 1, 1, 1])];
    let staged = StagedPositive::stage(name, Family::A, Generation::INITIAL, &addrs, receipt, ttl)
        .expect("stage A binding");
    cache.publish_positive(&staged).expect("publish A binding");
}

fn publish_aaaa(cache: &mut Cache, ordinal: usize, receipt: u64, ttl: u64) {
    let name = cache.name_index(ordinal).expect("admitted name ordinal");
    let addrs = [v6([
        0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11,
        0x11,
    ])];
    let staged = StagedPositive::stage(
        name,
        Family::Aaaa,
        Generation::INITIAL,
        &addrs,
        receipt,
        ttl,
    )
    .expect("stage AAAA binding");
    cache
        .publish_positive(&staged)
        .expect("publish AAAA binding");
}

fn seed_eligibility_incident(report: &mut crate::dns::incident_report::IncidentReport) {
    report.note_incident_open(0, FRESH, [None, None]);
    report.note_exchange_attempt(0, Family::A, FRESH);
    report.note_exchange_failure(0, Family::A, FRESH, "timeout", None);
    report.note_positive(0, Family::A, FRESH);
    report.note_tunnel_bytes(0, 0, 7, 42, FRESH);
    report.note_stale_admission(0, FRESH);
    assert_eq!(report.note_eligible_state(0, true), None);
}

#[test]
fn foreign_cache_lookup_error_is_unknown_without_fabricated_loss() {
    with_boot_stack(|| {
        let mut storage = booted(1, 0);
        publish_a(&mut storage.cache, 0, FRESH, TTL);
        seed_eligibility_incident(&mut storage.incident_report);
        let mut mirror = crate::dns::incident_report::IncidentReport::new();
        seed_eligibility_incident(&mut mirror);

        let foreign = Cache::new(2).unwrap().name_index(1).unwrap();
        let unknown = usable_name(&storage.cache, foreign, FRESH);
        assert_eq!(unknown, Err(CacheError::NameOutOfRange));
        let before = storage.logs.len();
        storage.reconcile_incident_eligibility(0, FRESH, unknown);
        assert_eq!(storage.logs.len(), before + 1);
        let fault = std::str::from_utf8(storage.logs.last_record_bytes().unwrap()).unwrap();
        assert!(fault.contains("kind=dns_assurance_fault"), "{fault}");
        assert!(fault.contains("phase=\"incident\""), "{fault}");
        assert!(fault.contains("reason=\"name_out_of_range\""), "{fault}");
        assert_eq!(storage.incident_report.note_eligible_state(0, true), None);
        storage.incident_report.note_tunnel_bytes(0, 0, 7, 5, FRESH);
        mirror.note_tunnel_bytes(0, 0, 7, 5, FRESH);
        assert_eq!(
            storage.incident_report.close_window(0, FRESH + 1),
            mirror.close_window(0, FRESH + 1)
        );

        let empty = Cache::new(1).unwrap();
        let unavailable = usable_name(&empty, idx(&empty, 0), FRESH);
        assert_eq!(unavailable, Ok(false));
        storage.reconcile_incident_eligibility(0, FRESH + 1, unavailable);
        assert_eq!(storage.logs.len(), before + 2);
        let lost = std::str::from_utf8(storage.logs.last_record_bytes().unwrap()).unwrap();
        assert!(lost.contains("kind=incident_eligible_loss"), "{lost}");
        let available = usable_name(&storage.cache, idx(&storage.cache, 0), FRESH);
        assert_eq!(available, Ok(true));
        storage.reconcile_incident_eligibility(0, FRESH + 2, available);
        assert_eq!(storage.logs.len(), before + 3);
        let recovered = std::str::from_utf8(storage.logs.last_record_bytes().unwrap()).unwrap();
        assert!(
            recovered.contains("kind=incident_eligible_recovered"),
            "{recovered}"
        );
    });
}

#[test]
fn incident_eligibility_fault_full_ring_drops_once_without_retry_or_loss() {
    with_boot_stack(|| {
        let mut storage = booted(1, 0);
        seed_eligibility_incident(&mut storage.incident_report);
        let foreign = Cache::new(2).unwrap().name_index(1).unwrap();
        let unknown = usable_name(&storage.cache, foreign, FRESH);
        assert_eq!(unknown, Err(CacheError::NameOutOfRange));
        for _ in 0..crate::log::QUEUE_SLOTS {
            storage.logs.startup_warning_ctx(
                FRESH,
                "alpha.example.org",
                Family::A,
                "timeout",
                None,
            );
        }
        assert!(storage.logs.is_full());
        let dropped = storage.logs.dropped();
        storage.reconcile_incident_eligibility(0, FRESH, unknown);
        assert_eq!(storage.logs.dropped(), dropped + 1);
        assert_eq!(storage.logs.len(), crate::log::QUEUE_SLOTS);
        storage.reconcile_incident_eligibility(0, FRESH + 1, Ok(true));
        assert_eq!(
            storage.logs.dropped(),
            dropped + 1,
            "no retry or false transition"
        );
        assert_eq!(
            storage.incident_report.note_eligible_state(0, false),
            Some(EligibleTransition::Lost)
        );
    });
}

#[cfg(feature = "alloc-witness")]
#[test]
fn incident_eligibility_error_loss_and_recovery_spend_zero_allocations() {
    with_boot_stack(|| {
        use crate::alloc::{Phase, run_phase};
        let mut storage = booted(1, 0);
        publish_a(&mut storage.cache, 0, FRESH, TTL);
        seed_eligibility_incident(&mut storage.incident_report);
        let foreign = Cache::new(2).unwrap().name_index(1).unwrap();
        let empty = Cache::new(1).unwrap();
        let empty_name = idx(&empty, 0);
        let owner_name = idx(&storage.cache, 0);
        let ((), counts) = run_phase(Phase::Serving, || {
            let unknown = usable_name(&storage.cache, foreign, FRESH);
            storage.reconcile_incident_eligibility(0, FRESH, unknown);
            let unavailable = usable_name(&empty, empty_name, FRESH);
            storage.reconcile_incident_eligibility(0, FRESH + 1, unavailable);
            let available = usable_name(&storage.cache, owner_name, FRESH);
            storage.reconcile_incident_eligibility(0, FRESH + 2, available);
        });
        assert!(
            counts.all_zero(),
            "incident fault and transitions allocated: {counts:?}"
        );
        assert_eq!(storage.logs.len(), 3);
        let last = std::str::from_utf8(storage.logs.last_record_bytes().unwrap()).unwrap();
        assert!(last.contains("kind=incident_eligible_recovered"), "{last}");
    });
}

#[test]
fn empty_cache_names_are_unresolved() {
    let cache = Cache::new(1).unwrap();
    assert_eq!(usable_name(&cache, idx(&cache, 0), 0), Ok(false));
}

#[test]
fn fresh_positive_binding_makes_name_usable() {
    let mut cache = Cache::new(1).unwrap();
    publish_a(&mut cache, 0, FRESH, TTL);
    assert_eq!(usable_name(&cache, idx(&cache, 0), FRESH), Ok(true));
}

#[test]
fn stale_positive_binding_remains_usable() {
    let mut cache = Cache::new(1).unwrap();
    publish_a(&mut cache, 0, FRESH, TTL);
    let stale = FRESH + TTL + 1;
    assert!(stale < RETIREMENT);
    assert_eq!(usable_name(&cache, idx(&cache, 0), stale), Ok(true));
}

#[test]
fn retired_binding_is_unresolved() {
    let mut cache = Cache::new(1).unwrap();
    publish_a(&mut cache, 0, FRESH, TTL);
    assert_eq!(usable_name(&cache, idx(&cache, 0), RETIREMENT), Ok(false));
}

#[test]
fn drain_dns_anomalies_accumulates_into_the_enforcement_monitor() {
    let mut storage = booted(1, 0);
    storage
        .dns
        .note_dns_anomaly(DnsAnomalyKind::BailiwickViolation);
    storage
        .dns
        .note_dns_anomaly(DnsAnomalyKind::BailiwickViolation);
    storage
        .dns
        .note_dns_anomaly(DnsAnomalyKind::ResolverPeerMismatch);
    storage.dns.note_dns_anomaly(DnsAnomalyKind::ExtremeTtl);
    storage.drain_dns_anomalies();
    assert_eq!(
        storage
            .enforcement
            .monitor()
            .facts_dns_anomaly(DnsAnomalyKind::BailiwickViolation),
        2
    );
    assert_eq!(
        storage
            .enforcement
            .monitor()
            .facts_dns_anomaly(DnsAnomalyKind::ResolverPeerMismatch),
        1
    );
    assert_eq!(
        storage
            .enforcement
            .monitor()
            .facts_dns_anomaly(DnsAnomalyKind::ExtremeTtl),
        1
    );
    storage.drain_dns_anomalies();
    assert_eq!(
        storage
            .enforcement
            .monitor()
            .facts_dns_anomaly(DnsAnomalyKind::BailiwickViolation),
        2,
        "a second drain must not double-count a drained anomaly"
    );
}

#[test]
fn either_family_positive_makes_name_usable() {
    let mut cache = Cache::new(1).unwrap();
    publish_aaaa(&mut cache, 0, FRESH, TTL);
    assert_eq!(usable_name(&cache, idx(&cache, 0), FRESH + 5), Ok(true));
}

#[test]
fn nxdomain_eviction_makes_name_unresolved() {
    let mut cache = Cache::new(1).unwrap();
    publish_a(&mut cache, 0, FRESH, TTL);
    cache.evict_nxdomain(idx(&cache, 0)).unwrap();
    assert_eq!(usable_name(&cache, idx(&cache, 0), FRESH + 5), Ok(false));
}

#[test]
fn all_names_usable_decides_full_serve() {
    let mut storage = booted(2, 0);
    publish_a(&mut storage.cache, 0, FRESH, TTL);
    publish_a(&mut storage.cache, 1, FRESH, TTL);
    assert_eq!(
        storage.startup_decision(FRESH + 5),
        Ok(StartupDecision::Serve(ServingMode::Full))
    );
}

#[test]
fn unresolved_within_allowance_serves_degraded() {
    let mut storage = booted(2, 1);
    publish_a(&mut storage.cache, 0, FRESH, TTL);
    let decision = storage.startup_decision(FRESH + 5).unwrap();
    assert_eq!(decision, StartupDecision::Serve(ServingMode::Degraded));
}

#[test]
fn allowance_zero_requires_every_name_usable() {
    let mut storage = booted(2, 0);
    publish_a(&mut storage.cache, 0, FRESH, TTL);
    let decision = storage.startup_decision(FRESH + 5).unwrap();
    assert_eq!(decision, StartupDecision::Exit75 { unresolved: 1 });
}

#[test]
fn trailing_unresolved_name_counts_against_allowance() {
    with_boot_stack(|| {
        let mut strict = booted(2, 0);
        publish_a(&mut strict.cache, 0, FRESH, TTL);
        let decision = strict.startup_decision(FRESH + 5).unwrap();
        assert_eq!(decision, StartupDecision::Exit75 { unresolved: 1 });
        let mut tolerant = booted(2, 1);
        publish_a(&mut tolerant.cache, 0, FRESH, TTL);
        let decision = tolerant.startup_decision(FRESH + 5).unwrap();
        assert_eq!(decision, StartupDecision::Serve(ServingMode::Degraded));
    });
}

#[test]
fn trailing_last_name_unresolved_is_counted() {
    with_boot_stack(|| {
        let mut strict = booted(3, 0);
        publish_a(&mut strict.cache, 0, FRESH, TTL);
        publish_a(&mut strict.cache, 1, FRESH, TTL);
        let decision = strict.startup_decision(FRESH + 5).unwrap();
        assert_eq!(decision, StartupDecision::Exit75 { unresolved: 1 });
        let mut tolerant = booted(3, 1);
        publish_a(&mut tolerant.cache, 0, FRESH, TTL);
        publish_a(&mut tolerant.cache, 1, FRESH, TTL);
        let decision = tolerant.startup_decision(FRESH + 5).unwrap();
        assert_eq!(decision, StartupDecision::Serve(ServingMode::Degraded));
    });
}

#[test]
fn retired_everywhere_is_exit75_with_exact_unresolved_count() {
    let mut storage = booted(2, 1);
    publish_a(&mut storage.cache, 0, FRESH, TTL);
    publish_a(&mut storage.cache, 1, FRESH, TTL);
    let decision = storage.startup_decision(RETIREMENT).unwrap();
    assert_eq!(decision, StartupDecision::Exit75 { unresolved: 2 });
}

#[test]
fn binding_published_strictly_before_deadline_counts_at_the_snapshot() {
    let mut storage = booted(1, 0);
    publish_a(&mut storage.cache, 0, 1089, 1);
    assert_eq!(
        storage.startup_decision(1090).unwrap(),
        StartupDecision::Serve(ServingMode::Full)
    );
}

#[test]
fn owned_startup_readiness_limits_strong_owner_to_authenticated_bindings() {
    let mut storage = booted(2, 0);
    let req = crate::dns::cache::evidence::AssuranceRequirement::ResolverAuthenticated;
    storage.cache = Cache::with_requirement(2, req).unwrap();
    publish_a(&mut storage.cache, 0, FRESH, TTL);
    publish_a(&mut storage.cache, 1, FRESH, TTL);
    let decision = storage.startup_decision(FRESH + 5).unwrap();
    assert_eq!(
        decision,
        StartupDecision::Exit75 { unresolved: 2 },
        "an Auth-owned cache over ordinary positives must not serve Full"
    );
}

#[test]
fn serve_storage_boot_corresponds_allowlist_at_boundary() {
    let config = config_with_allowance(2, 1);
    let storage = ServeStorage::boot(&config).expect("boot serving storage");
    assert_eq!(storage.cache().name_count(), config.allowlist().len());
    assert_eq!(storage.schedules().name_count(), config.allowlist().len());
    assert_eq!(
        storage.cache().name_count(),
        storage.schedules().name_count()
    );
}

#[test]
fn work_view_is_bound_to_the_owning_storages_state() {
    use crate::inspection::connect::{ConnectParseStep, ConnectParser};
    use crate::runtime::tunnel::{AdmissionVerdict, Deadline};
    use std::time::Instant;
    let mut storage = booted(1, 0);
    publish_a(&mut storage.cache, 0, FRESH + 5, TTL);
    let t0 = Instant::now();
    let now = t0 + Duration::from_secs(1);
    let mut parser = ConnectParser::new();
    let head = b"CONNECT alpha.example.org:443 HTTP/1.1\r\n\r\n";
    match parser.feed(head).expect("valid connect head") {
        ConnectParseStep::Complete { .. } => {}
        ConnectParseStep::Incomplete => panic!("head should parse to completion"),
    }
    let req = *parser
        .result()
        .copied()
        .expect("connect result present")
        .as_ref()
        .expect("valid connect request");
    let slot = storage
        .accept(t0, test_peer())
        .expect("admitted via the owned seam");
    let phase = storage
        .decide(&slot, &storage.resolve_request(&req), now)
        .expect("decision via the owned seam");
    assert!(
        matches!(
            phase,
            AdmissionVerdict::Peer {
                family: Family::A,
                ..
            }
        ),
        "the owned seam must authorize this storage's own cache: {phase:?}"
    );
    assert_eq!(phase.status(), 200);
    assert_eq!(
        storage.setup_deadline(&slot),
        Some(Deadline::setup(t0)),
        "the accepted slot carries its own setup deadline"
    );
    storage.release(slot);
    assert_eq!(storage.occupied(), 0);
}

#[test]
fn storage_cache_secs_is_mounted_on_the_dns_epoch() {
    use std::time::Instant;
    const DNS_EPOCH: u64 = 1_700_000_000;
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, DNS_EPOCH);
    let later = origin + Duration::from_secs(7);
    assert_eq!(
        storage.cache_secs(later),
        DNS_EPOCH + 7,
        "serving cache seconds must continue from the mounted DNS epoch"
    );
    assert_eq!(
        storage.cache_secs(origin),
        DNS_EPOCH,
        "the mounted origin evaluates to the epoch itself, not zero"
    );
}

#[test]
fn storage_decide_reads_slot_deadline_and_epoch_scale() {
    use crate::inspection::connect::{ConnectParseStep, ConnectParser};
    use crate::runtime::tunnel::AdmissionVerdict;
    use std::time::Instant;
    const DNS_EPOCH: u64 = 1_700_000_000;
    let mut storage = booted(1, 0);
    storage.mount_clock(Instant::now(), DNS_EPOCH);
    publish_a(&mut storage.cache, 0, DNS_EPOCH + 1, 1);
    let t0 = Instant::now();
    let slot = storage.accept(t0, test_peer()).expect("admitted");
    let mut parser = ConnectParser::new();
    let head = b"CONNECT alpha.example.org:443 HTTP/1.1\r\n\r\n";
    match parser.feed(head).expect("valid connect head") {
        ConnectParseStep::Complete { .. } => {}
        ConnectParseStep::Incomplete => panic!("head should parse to completion"),
    }
    let req = *parser
        .result()
        .copied()
        .expect("connect result present")
        .as_ref()
        .expect("valid connect request");
    let phase = storage
        .decide(&slot, &storage.resolve_request(&req), t0)
        .expect("decision");
    assert!(
        matches!(
            phase,
            AdmissionVerdict::Peer {
                family: Family::A,
                ..
            }
        ),
        "fresh on the DNS scale must authorize the peer: {phase:?}"
    );
    let AdmissionVerdict::Peer {
        connect_deadline, ..
    } = phase
    else {
        panic!("expected Peer");
    };
    assert_eq!(
        connect_deadline.limit(),
        t0 + Duration::from_secs(crate::runtime::tunnel::CONNECT_DEADLINE_SECS),
        "the per-attempt deadline clips to the slot's setup deadline from its own fresh span"
    );
    storage.release(slot);
    assert_eq!(storage.occupied(), 0);
}

#[test]
fn monitor_report_emits_at_whole_second_cadence_clears_on_commit_and_admits_ring_full_summary() {
    use crate::enforcement::action::FirstIllegalLatch;
    use crate::enforcement::policy::{AnyIllegalCause, Violation};
    use std::time::Instant;
    const DNS_EPOCH: u64 = 1_700_000_000;
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, DNS_EPOCH);

    assert!(
        !storage.report_monitor_if_due(origin, false),
        "a clean monitor is never due"
    );

    let secs = storage.cache_secs(origin);
    storage.enforcement_mut().decide(
        &mut FirstIllegalLatch::new(),
        Violation::AnyIllegal {
            cause: AnyIllegalCause::HostNotAllowlisted,
        },
        secs,
    );
    assert!(
        storage.report_monitor_if_due(origin, false),
        "a dirty monitor is due at the whole-second boundary"
    );
    assert_eq!(
        storage.enforcement().monitor().report_drops(),
        0,
        "an unforced successful commit is not detail loss"
    );
    assert!(
        !storage.report_monitor_if_due(origin, false),
        "the same second suppresses the re-emission"
    );
    let one_second = origin + Duration::from_secs(1);
    assert!(
        !storage.report_monitor_if_due(one_second, false),
        "H1: no new event between seconds, a committed aggregate is not due again"
    );

    let secs = storage.cache_secs(one_second);
    storage.enforcement_mut().decide(
        &mut FirstIllegalLatch::new(),
        Violation::AnyIllegal {
            cause: AnyIllegalCause::HostNotAllowlisted,
        },
        secs,
    );
    assert!(
        storage.report_monitor_if_due(one_second, false),
        "a fresh event re-dirties the aggregate at the next whole second"
    );

    {
        let ring = storage.logs_mut();
        for _ in 0..(crate::log::QUEUE_SLOTS) {
            ring.startup_warning_ctx(DNS_EPOCH, "sub.example.org", Family::A, "timeout", None);
        }
    }
    let next = one_second + Duration::from_secs(1);
    let secs = storage.cache_secs(next);
    storage.enforcement_mut().decide(
        &mut FirstIllegalLatch::new(),
        Violation::AnyIllegal {
            cause: AnyIllegalCause::HostNotAllowlisted,
        },
        secs,
    );
    assert!(
        storage.report_monitor_if_due(next, false),
        "a ring-full summary is still due at the next whole second"
    );
    assert_eq!(
        storage.enforcement().monitor().report_drops(),
        0,
        "SP-010: the reserved summary is admitted on the full ring, so no detail loss"
    );
    assert!(
        !storage.report_monitor_if_due(next + Duration::from_secs(1), false),
        "SP-010: the admitted summary clears the aggregate, so no re-emission without a fresh event"
    );
}

#[cfg(all(test, feature = "alloc-witness"))]
#[test]
fn startup_split_emission_over_full_allowlist_spends_zero_allocations() {
    use crate::alloc::{Phase, run_phase};
    use crate::config::ALLOWLIST_MAX;
    use crate::dns::transport::{FailureReason, NameOutcome, StartupReport};
    let mut doc = String::from(
        "listen = \"0.0.0.0:8080\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = { action = \"notify\", scope = \"connection\" }\nhost_not_allowlisted = { action = \"block\", scope = \"all\" }\ntls_profile = { action = \"block\", scope = \"all\" }\nech = { action = \"block\", scope = \"connection\" }\n",
    );
    for ordinal in 0..ALLOWLIST_MAX {
        let _ = write!(
            doc,
            "[allowed_fqdn.\"n{ordinal}.example.org:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
        );
    }
    let config = crate::config::parse_config_document(&doc).expect("32-name config");
    let mut storage = ServeStorage::boot(&config).expect("boot serving storage");
    let report = StartupReport {
        exchanges: 64,
        failed: 64,
        cancelled: 0,
        not_attempted: 0,
        resolved_names: 0,
        outcomes: [NameOutcome::Failed(FailureReason::Timeout); ALLOWLIST_MAX],
        attempted: [[true; 2]; ALLOWLIST_MAX],
        family_results: [[Some(Err(FailureReason::Timeout)); 2]; ALLOWLIST_MAX],
        first_failure: None,
    };
    let ((), counts) = run_phase(Phase::Logging, || {
        storage.emit_startup_records(9, &report, StartupDecision::Serve(ServingMode::Degraded));
    });
    assert!(
        counts.all_zero(),
        "32 startup_name attempts + the summary record allocate nothing: {counts:?}"
    );
    assert_eq!(
        storage.logs().dropped(),
        0,
        "the full-allowlist split enqueues all 33 records"
    );
}

#[cfg(all(test, feature = "alloc-witness"))]
#[test]
fn monitor_detection_report_and_drain_paths_spend_zero_allocations() {
    use crate::alloc::{Phase, run_phase};
    use crate::enforcement::action::FirstIllegalLatch;
    use crate::enforcement::policy::{AnyIllegalCause, Violation};
    const DNS_EPOCH: u64 = 1_700_000_000;
    let mut storage = booted(1, 0);
    storage.mount_clock(Instant::now(), DNS_EPOCH);
    let cause = AnyIllegalCause::HostNotAllowlisted;
    let ((), counts) = run_phase(Phase::Serving, || {
        for _ in 0..256 {
            storage.enforcement_mut().decide(
                &mut FirstIllegalLatch::new(),
                Violation::AnyIllegal { cause },
                DNS_EPOCH,
            );
        }
    });
    assert!(
        counts.all_zero(),
        "the detection fold (facts + first-slot action) allocates nothing: {counts:?}"
    );
    let ((), counts) = run_phase(Phase::Logging, || {
        for _ in 0..4 {
            let now = Instant::now();
            storage.report_monitor_if_due(now, false);
            storage.logs_mut().drain_sink();
        }
    });
    assert!(
        counts.all_zero(),
        "the summary report encode + ring + sink drain allocate nothing: {counts:?}"
    );
}

#[cfg(all(test, feature = "alloc-witness"))]
#[test]
fn monitor_nonempty_detail_ring_report_and_drain_spend_zero_allocations() {
    use crate::alloc::{Phase, run_phase};
    use crate::enforcement::action::Scope;
    use crate::enforcement::monitor::{CapturedDetail, CapturedFact, SlotCapture};
    use crate::enforcement::policy::{AnyIllegalCause, Effect};
    const DNS_EPOCH: u64 = 1_700_000_000;
    let mut storage = booted(1, 0);
    storage.mount_clock(Instant::now(), DNS_EPOCH);
    let cause = AnyIllegalCause::HostNotAllowlisted;
    let effect = Effect::Block {
        scope: Scope::Connection,
    };
    for slot in 0..crate::enforcement::monitor::CAPTURE_DETAIL_LEN {
        storage
            .enforcement_mut()
            .note_consumed_capture(SlotCapture {
                slot,
                generation: slot as u64,
                detail: Some(CapturedDetail {
                    fact: CapturedFact::AnyIllegal(cause),
                    effect,
                }),
            });
    }
    assert_eq!(
        storage.enforcement().monitor().capture_detail_len(),
        crate::enforcement::monitor::CAPTURE_DETAIL_LEN,
        "the witness populates a nonempty correlated-detail ring"
    );
    let ((), counts) = run_phase(Phase::Logging, || {
        for _ in 0..4 {
            let now = Instant::now();
            storage.report_monitor_if_due(now, false);
            storage.logs_mut().drain_sink();
        }
    });
    assert!(
        counts.all_zero(),
        "the correlated-detail x-segment encode + drain allocate nothing on a populated ring: {counts:?}"
    );
}

fn connect_request(head: &[u8]) -> crate::inspection::connect::ConnectRequest {
    use crate::inspection::connect::{ConnectParseStep, ConnectParser};
    let mut parser = ConnectParser::new();
    match parser.feed(head).expect("valid connect head") {
        ConnectParseStep::Complete { .. } => {}
        ConnectParseStep::Incomplete => panic!("head should parse to completion"),
    }
    *parser
        .result()
        .copied()
        .expect("connect result present")
        .as_ref()
        .expect("valid connect request")
}

#[test]
fn resolve_request_binds_exact_port_to_allowlist_position_without_re_resolution() {
    let storage = booted(2, 1);
    let exact = connect_request(b"CONNECT alpha.example.org:443 HTTP/1.1\r\n\r\n");
    let resolved_exact = storage.resolve_request(&exact);
    assert_eq!(
        resolved_exact.ordinal(),
        Some(0),
        "the exact allowlist pair binds to its shared allowlist position"
    );
    assert_eq!(
        resolved_exact
            .ordinal()
            .and_then(|i| storage.enforcement().control().ordinal(i)),
        storage.enforcement().control().ordinal(0),
        "the minted raw position converts to the exact entry's enforcement ordinal"
    );
    let other_port = connect_request(b"CONNECT alpha.example.org:8443 HTTP/1.1\r\n\r\n");
    let resolved_other = storage.resolve_request(&other_port);
    assert_eq!(
        resolved_other.ordinal(),
        None,
        "same hostname on an unlisted port binds to no position (9t6w B1)"
    );
}

#[test]
fn schedule_due_instant_saturates_instead_of_collapsing_to_now() {
    use std::time::Instant;
    let storage = booted(1, 0);
    let far = storage.schedule_due_instant(u64::MAX);
    assert!(
        far > Instant::now(),
        "overflow must saturate to the farthest instant, never collapse to now"
    );
}

/// I06 owner-path fault characterisation, selection-overflow branch: a due
/// selection whose start-rate guard cannot be represented on the DNS clock
/// (`now == u64::MAX`) surfaces the typed wrapped overflow
/// `StartupDnsError::Schedule(ScheduleError::DeadlineOverflow)` through the
/// moved owner op before any slot or family marker is mutated and before any
/// transport I/O begins. The runtime forwards the same typed error via
/// `ServeError::from` unchanged (runtime.rs:284), and `select_due` documents
/// "no slot is changed" on overflow (schedule.rs `select_due`).
#[test]
fn owner_path_select_overflow_surfaces_typed_schedule_error_without_mutation() {
    let mut storage = booted(1, 0);
    storage
        .schedules_mut()
        .overwrite_due_at(0, Family::A, u64::MAX)
        .expect("due the A slot at the clock maximum");
    storage.dns_mut().force_now_overflow_for_test();
    let before = *storage.schedules();
    assert_eq!(
        storage.start_due_serving_refresh(),
        Err(StartupDnsError::Schedule(ScheduleError::DeadlineOverflow)),
        "the owner path must surface the typed selection overflow untouched"
    );
    assert_eq!(
        *storage.schedules(),
        before,
        "an overflowing selection must not mutate any schedule slot"
    );
    assert_eq!(
        storage.schedules().due_time(0, Family::A).unwrap(),
        Some(u64::MAX),
        "the due time must remain exactly as scheduled"
    );
    assert!(
        storage.active_exchange_family.is_none(),
        "an overflow before selection leaves no active-family residue"
    );
    assert!(
        !storage.dns().has_active_exchange(),
        "an overflowing selection must never begin transport I/O"
    );
}

/// I06 owner-path fault characterisation, immediate-start-refusal branch: once
/// `select_due` commits the SELECTED `pending/not_before/rotation` state, an
/// immediate `TokenExhausted` from `start_dns_exchange` surfaces typed and
/// leaves the exact legacy residue — the consumed pending slot (not
/// re-selectable, dropped from the selectable horizon, due untouched), the
/// `active_exchange_family` marker seated with no active DNS exchange, and no
/// attempt recorded in an open incident window. `start_dns_exchange` seats the
/// marker before the fallible start and the attempt note is reached only on
/// success, so a refusal is not an attempt and there is no auto cleanup.
#[test]
fn owner_path_start_refusal_leaves_typed_token_exhausted_residue() {
    let mut storage = booted(1, 0);
    let secs = storage.dns().now_u64();
    storage
        .schedules_mut()
        .overwrite_due_at(0, Family::A, secs)
        .expect("due the A slot now");
    storage
        .incident_report
        .note_incident_open(0, secs, [None, None]);
    assert_eq!(
        storage
            .schedules()
            .next_selectable_due(secs.saturating_add(1)),
        Some(secs.saturating_add(1)),
        "the due A slot must sit on the selectable horizon before the refusal"
    );
    storage.dns_mut().exhaust_tokens_for_test();

    let err = storage
        .start_due_serving_refresh()
        .expect_err("token exhaustion must refuse the immediate start");
    assert!(
        matches!(err, StartupDnsError::TokenExhausted),
        "the refusal must surface the typed token-exhaustion error: {err:?}"
    );
    assert_eq!(
        storage.schedules_mut().select_due(secs).unwrap(),
        None,
        "the consumed pending slot must not be re-selectable at the selection second"
    );
    assert_eq!(
        storage
            .schedules_mut()
            .select_due(secs.saturating_add(2))
            .unwrap(),
        None,
        "the pending residue must still block re-selection after the start guard"
    );
    assert_eq!(
        storage
            .schedules()
            .next_selectable_due(secs.saturating_add(2)),
        None,
        "the refused start must drop the consumed slot from the selectable horizon"
    );
    assert_eq!(
        storage.schedules().due_time(0, Family::A).unwrap(),
        Some(secs),
        "the refusal must leave the due time untouched"
    );
    assert_eq!(
        storage.active_exchange_family,
        Some(Family::A),
        "the family marker seated before the fallible start must remain"
    );
    assert!(
        !storage.dns().has_active_exchange(),
        "a refused start must never begin transport I/O or touch the active state"
    );
    let closed = storage
        .incident_report
        .close_window(0, secs)
        .expect("the incident window is open");
    assert_eq!(
        closed.per_type[0].attempts.value, 0,
        "a TokenExhausted refusal must not be recorded as an exchange attempt"
    );
    assert_eq!(
        storage.start_due_serving_refresh(),
        Ok(()),
        "with the slot stuck pending the next owner turn finds no due work"
    );
    assert_eq!(
        storage.active_exchange_family,
        Some(Family::A),
        "the family residue must not be auto-cleaned by a later idle turn"
    );
    assert!(!storage.dns().has_active_exchange());
}

#[test]
fn first_serving_summary_excludes_family_recovered_in_startup() {
    use crate::dns::transport::WindowLedger;
    use crate::dns::{BindingList, ExchangeOutcome, apply_outcome};

    let config = config_with_allowance(1, 0).with_kernel_assigned_test_listener();
    let mut storage = ServeStorage::boot(&config).expect("boot storage");
    let mut ledger = WindowLedger::new(1);
    for (family, secs) in [(Family::A, 12), (Family::Aaaa, 15)] {
        ledger.track_attempt(0, family);
        ledger.mark_failed(0, family, FailureReason::Timeout);
        storage
            .schedules
            .note_exchange_failure(0, family, secs, FailureReason::Timeout)
            .expect("startup failure");
        storage.note_turn_incident(0, family, secs, &TurnResult::Failed(FailureReason::Timeout));
    }
    let positive = ExchangeOutcome::Positive {
        family: Family::A,
        bindings: BindingList::from_slice(&[v4([8, 8, 8, 8])]).expect("A binding"),
        ttl: 120,
    };
    let kind = PublishedKind::ResolvedPositive;
    ledger.track_attempt(0, Family::A);
    apply_outcome(
        &mut storage.cache,
        &mut storage.schedules,
        0,
        Generation::INITIAL,
        30,
        30,
        &positive,
    )
    .expect("publish recovered A");
    ledger.mark_published(0, Family::A, kind);
    storage.note_turn_incident(0, Family::A, 30, &TurnResult::Published(kind));
    assert_eq!(
        storage.logs().len(),
        0,
        "startup transitions do not emit serving logs"
    );
    ledger
        .refresh_resolved(&storage.cache, 90)
        .expect("resolve startup ledger");
    let origin = storage.dns().window_start();
    let outcome = storage
        .settle_startup(0, ledger.finish(), 90, false)
        .expect("settle startup");
    assert!(
        outcome.into_listener().is_some(),
        "recovered A permits serving handoff"
    );
    storage.report_incident_if_due(origin + Duration::from_secs(3690));
    let record = storage
        .logs()
        .last_record_bytes()
        .expect("first hourly summary");
    let text = std::str::from_utf8(record).expect("log text");
    assert!(
        text.starts_with("level=error kind=incident_summary ")
            && text.contains("window_start=90 window_end=3690"),
        "first serving window epoch: {text}"
    );
    assert!(
        text.contains("types=\"aaaa\"")
            && !text.contains(" a_start=")
            && text.contains("aaaa_start=15"),
        "only the still-open startup family belongs in the serving window: {text}"
    );
}

#[test]
fn incident_window_uses_serving_open_or_startup_handoff() {
    for (opened, handoff, epoch) in [(3607, None, 3607), (12, Some(90), 90)] {
        let config = config_with_allowance(1, 0).with_kernel_assigned_test_listener();
        let mut storage = ServeStorage::boot(&config).expect("boot storage");
        storage
            .schedules
            .note_exchange_failure(0, Family::A, opened, FailureReason::Timeout)
            .expect("open A");
        let origin = storage.dns().window_start();
        storage.mount_clock(origin, 0);
        if let Some(handoff) = handoff {
            let mut ledger = crate::dns::transport::WindowLedger::new(1);
            ledger.track_attempt(0, Family::A);
            ledger.mark_failed(0, Family::A, FailureReason::Timeout);
            publish_aaaa(&mut storage.cache, 0, handoff, 120);
            ledger.track_attempt(0, Family::Aaaa);
            ledger.mark_published(0, Family::Aaaa, PublishedKind::ResolvedPositive);
            ledger
                .refresh_resolved(&storage.cache, handoff)
                .expect("resolve startup ledger");
            let outcome = storage
                .settle_startup(0, ledger.finish(), handoff, false)
                .expect("settle startup");
            assert!(
                outcome.into_listener().is_some(),
                "serving handoff binds listener"
            );
        }
        assert!(
            storage.incident_report.take_pending_summary(0).is_none(),
            "no pre-serving summary"
        );
        storage.report_incident_if_due(origin + Duration::from_secs(epoch + 1));
        storage
            .schedules
            .note_exchange_failure(0, Family::Aaaa, epoch + 10, FailureReason::Connect)
            .expect("open overlapping AAAA");
        let before = storage.logs().len();
        storage.report_incident_if_due(origin + Duration::from_secs(epoch + 3599));
        assert_eq!(storage.logs().len(), before, "no early hourly summary");
        storage.report_incident_if_due(origin + Duration::from_secs(epoch + 3600));
        assert_eq!(
            storage.logs().len(),
            before + 1,
            "summary at the original epoch's boundary"
        );
        let record = storage.logs().last_record_bytes().expect("hourly record");
        let text = std::str::from_utf8(record).expect("encoded text");
        assert!(
            text.starts_with("level=error kind=incident_summary ")
                && text.contains(&format!("window_start={epoch} window_end={}", epoch + 3600))
                && text.contains(&format!("a_start={opened}")),
            "window epoch must differ from inherited metadata when appropriate: {text}"
        );
    }
}

#[test]
fn report_incident_if_due_emits_window_summary_through_real_path() {
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 1000);
    // Open the A incident and its reporting window at secs 1000.
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 1000, FailureReason::Timeout)
        .expect("open A incident");
    storage.report_incident_if_due(origin);
    // A second failure inside the window updates the latest reason.
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 2000, FailureReason::Connect)
        .expect("update A incident");
    // The 3600s boundary rotation must emit the error summary for the
    // closed window through the real orchestration path (M2).
    storage.report_incident_if_due(origin + Duration::from_secs(3600));
    let record = storage
        .logs()
        .last_record_bytes()
        .expect("incident summary record");
    let text = String::from_utf8_lossy(record);
    assert!(
        text.contains("kind=incident_summary") && text.contains("level=error"),
        "the boundary rotation must emit the error summary: {text}"
    );
    assert!(
        text.contains("window_start=1000")
            && text.contains("window_end=4600")
            && text.contains("duration=3600"),
        "the summary must span the full closed window: {text}"
    );
    assert!(
        text.contains("types=\"a\"") && text.contains("a_start=1000"),
        "the summary must report the window's A incident: {text}"
    );
    assert!(
        text.contains("a_reason=\"connect\""),
        "the summary must carry the latest failure reason: {text}"
    );
}

#[test]
/// G4 — delayed/skipped reporting windows identify the skipped interval in
/// the record instead of merging it into a purported one-hour report: a
/// rotation observed 2.5 windows after the window opened spans both full
/// intervals (`window_end = start + 2*W`, `duration = 2*W`) and sets
/// `skipped=1`, the exact shape D1/D2 build on
/// (§Configuration & DNS).
fn delayed_window_summary_reports_skip_count_instead_of_one_hour_merger() {
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 1000);
    // Open the A incident and its reporting window at secs 1000.
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 1000, FailureReason::Timeout)
        .expect("open A incident");
    storage.report_incident_if_due(origin);
    // No report turn until 2.5 windows later: two full windows elapsed with
    // the second never observed until now.
    storage.report_incident_if_due(origin + Duration::from_secs(2 * 3600 + 1800));
    let record = storage
        .logs()
        .last_record_bytes()
        .expect("delayed summary record");
    let text = String::from_utf8_lossy(record);
    assert!(
        text.contains("kind=incident_summary")
            && text.contains("window_start=1000")
            && text.contains("window_end=8200")
            && text.contains("duration=7200")
            && text.contains("skipped=1"),
        "the record must span both intervals and mark the skipped window: {text}"
    );
    // Pin the fresh window's start to the last rotation boundary, never the
    // observation time: a mutation that anchored the next window at `now`
    // (10000) would pass the closed-record checks above while silently
    // dropping every byte in [8200,10000) from this report onward.
    // Activity inside the skipped-over gap must land in the next window.
    storage
        .incident_report_mut()
        .note_tunnel_bytes(0, 0, 1, 60, 9000);
    storage
        .incident_report_mut()
        .note_tunnel_bytes(0, 0, 1, 5, 9000);
    let next = storage
        .incident_report_mut()
        .close_window(0, 9600)
        .expect("close window 2");
    assert_eq!(
        next.window_start, 8200,
        "fresh window opens at the rotation boundary, never at now"
    );
    assert_eq!(
        next.activity.tunnels.value, 1,
        "two gap writes on one generation are one tunnel"
    );
    assert_eq!(
        next.activity.bytes.value, 65,
        "gap bytes reach the report instead of being dropped"
    );
}

#[test]
/// G4 — enqueue failure: a full log ring drops the closed-window summary
/// exactly once (drop accounting increments) but the rotation already reset
/// the window counters, so the next window starts fresh and later activity
/// is not merged into the dropped window. The incident-report pass never
/// changes authorization or retry scheduling: the schedule still holds the
/// open A incident after the failed enqueue (§Lifecycle).
fn enqueue_failure_drops_summary_resets_window_and_counts_drop() {
    use crate::dns::schedule::TypeIncident;
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 1000);
    // Open the A incident and its reporting window at secs 1000.
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 1000, FailureReason::Timeout)
        .expect("open A incident");
    storage.report_incident_if_due(origin);
    // Activity in window 1: one exchange failure, one forwarded tunnel byte.
    storage
        .incident_report_mut()
        .note_exchange_failure(0, Family::A, 1010, "timeout", None);
    storage
        .incident_report_mut()
        .note_tunnel_bytes(0, 0, 1, 50, 1020);
    // Fill the log ring to capacity: the closed-window summary cannot fit.
    {
        let ring = storage.logs_mut();
        for _ in 0..crate::log::QUEUE_SLOTS {
            ring.startup_warning_ctx(1, "sub.example.org", Family::A, "timeout", None);
        }
    }
    assert!(storage.logs().is_full(), "ring must be at capacity");
    let before = storage.logs().dropped();
    // Rotate at the boundary: the window closes and its counters reset, then
    // the summary enqueue fails on the full ring and is dropped exactly once
    // (drop accounting increments by one, never more).
    storage.report_incident_if_due(origin + Duration::from_secs(3600));
    assert_eq!(
        storage.logs().dropped(),
        before + 1,
        "enqueue failure is dropped whole and counted exactly once"
    );
    // Pin record identity, not just the counter: a reserved displacement
    // path would also bump `dropped` by one yet COMMIT the summary into the
    // ring (log.rs `displace_reserved`). The newest slot must therefore
    // still hold a fill-time startup_warning, proving the closed-window
    // summary was dropped whole and never entered the ring.
    let newest = storage
        .logs()
        .last_record_bytes()
        .expect("ring holds a record after fill");
    let newest_text = String::from_utf8_lossy(newest);
    assert!(
        newest_text.contains("kind=startup_warning")
            && !newest_text.contains("kind=incident_summary"),
        "the closed-window summary must be dropped whole, never displaced \
             into the ring: {newest_text}"
    );
    // The rotation reset the window counters regardless of the enqueue
    // outcome: new activity lands in the fresh window starting at 4600 with
    // none of window-1's bytes or failures carried forward.
    storage
        .incident_report_mut()
        .note_tunnel_bytes(0, 1, 2, 100, 4700);
    let partial = storage
        .incident_report_mut()
        .close_window(0, 4800)
        .expect("new-window partial summary");
    assert_eq!(partial.window_start, 1000 + 3600);
    assert_eq!(partial.activity.tunnels.value, 1, "only the new tunnel");
    assert_eq!(partial.activity.bytes.value, 100, "window-1 bytes reset");
    assert_eq!(
        partial.per_type[0].failures.value, 0,
        "window-1 failures reset"
    );
    // The incident-report pass never changes authorization or retry
    // scheduling: the A incident stays open and keeps being reported.
    assert!(
        matches!(
            storage.schedules().incident(0, Family::A),
            Some(TypeIncident::Open { .. })
        ),
        "the report pass must not close or reschedule the incident"
    );
}

#[test]
fn boundary_recovery_coincidence_reports_window_incident_activity() {
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 1000);
    // Open the A incident and its reporting window at secs 1000.
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 1000, FailureReason::Timeout)
        .expect("open A incident");
    storage.report_incident_if_due(origin);
    // A full recovery detected at the boundary turn: both incidents clear.
    storage
        .schedules_mut()
        .clear_exchange_incident(0, Family::A, 1000 + 3600)
        .expect("clear A incident");
    storage.report_incident_if_due(origin + Duration::from_secs(3600));
    // M1: the window's error summary must reflect the window's actual A
    // incident activity even though the incident recovered at the boundary
    // turn; L1: the zero-duration info summary must be suppressed, so the
    // error summary is the last record.
    let record = storage
        .logs()
        .last_record_bytes()
        .expect("incident summary record");
    let text = String::from_utf8_lossy(record);
    assert!(
        text.contains("kind=incident_summary") && text.contains("level=error"),
        "the boundary rotation must emit the error summary: {text}"
    );
    assert!(
        text.contains("types=\"a\"") && text.contains("a_start=1000"),
        "the error summary must report the window's A incident, not types=none: {text}"
    );
    assert!(
        text.contains("window_start=1000") && text.contains("window_end=4600"),
        "the error summary must span the full closed window: {text}"
    );
}

#[test]
fn summary_reports_remaining_freshness_and_retirement_deadlines() {
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 1000);
    // A binding with receipt 1000 and TTL 10: freshness deadline 1010,
    // retirement deadline 1010 + STALE_GRACE = 260210.
    storage.publish_test_a(0);
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 1000, FailureReason::Timeout)
        .expect("open A incident");
    storage.report_incident_if_due(origin);
    // Full recovery closes the partial window at secs 1500.
    storage
        .schedules_mut()
        .clear_exchange_incident(0, Family::A, 1500)
        .expect("clear A incident");
    storage.report_incident_if_due(origin + Duration::from_secs(500));
    let record = storage
        .logs()
        .last_record_bytes()
        .expect("info summary record");
    let text = String::from_utf8_lossy(record);
    assert!(
        text.contains("kind=incident_summary") && text.contains("level=info"),
        "the recovery must emit the info summary: {text}"
    );
    // L2: the deadlines are reported as remaining seconds (deadline - secs),
    // not the absolute monotonic deadlines. The summary's secs is the
    // emission-time clock read (1000 here): freshness 1010 - 1000 = 10,
    // retirement 260210 - 1000 = 259210.
    assert!(
        text.contains("a_freshness=10") && text.contains("a_retirement=259210"),
        "a_freshness/a_retirement must be remaining seconds, not absolute: {text}"
    );
}

#[test]
fn startup_warning_first_emits_typed_reason_on_probe_branch() {
    let mut storage = booted(1, 0);
    storage
        .cache
        .evict_nodata_evidenced(
            idx(&storage.cache, 0),
            Family::A,
            Evidence::new(
                false,
                true,
                false,
                ResolverSource::index(1).unwrap(),
                Some(600),
                0,
            )
            .expect("admitted NoData evidence"),
        )
        .expect("preseed NoData-A lease");
    storage.startup_warning_first(1, 0, Family::Aaaa, "pin_mismatch");
    assert_eq!(
        storage.logs().len(),
        1,
        "prod-branch first warning emits exactly one record"
    );
    let text = String::from_utf8_lossy(
        storage
            .logs()
            .last_record_bytes()
            .expect("one warning queued"),
    );
    assert!(
        text.contains("kind=startup_warning")
            && text.contains("reason=\"pin_mismatch\"")
            && text.contains("context=\"a\""),
        "prod-branch first warning must carry the typed reason and the current lease context: {text}"
    );
}

#[test]
fn owner_path_refresh_wake_projects_pure_wake_none_and_now_cases() {
    with_boot_stack(|| {
        fn with_store(now: Instant) -> (ServeStorage, Instant) {
            let origin = now - Duration::from_millis(980);
            let mut storage = booted(1, 0);
            storage.mount_clock(origin, 1000);
            (storage, origin)
        }
        fn check(
            storage: &ServeStorage,
            now: Instant,
            overdue_suspended: bool,
            want: Option<Instant>,
            what: &str,
        ) {
            let before = *storage.schedules();
            assert_eq!(storage.refresh_wake(now, overdue_suspended), want, "{what}");
            assert_eq!(
                *storage.schedules(),
                before,
                "{what}: the pure wake query must not mutate any schedule slot"
            );
        }

        let now = Instant::now();
        {
            let (at, _origin) = with_store(now);
            check(&at, now, false, None, "no selectable due folds no wake");
            check(
                &at,
                now,
                true,
                None,
                "no due folds no wake even while suspended",
            );
        }

        {
            let (mut pending, _o) = with_store(now);
            pending
                .schedules_mut()
                .overwrite_due_at(0, Family::A, 1000)
                .expect("due the A slot now");
            pending
                .schedules_mut()
                .select_due(1000)
                .expect("select")
                .expect("a due token");
            check(
                &pending,
                now,
                false,
                None,
                "a consumed pending slot contributes no wake",
            );
        }

        {
            let (mut eq, _o) = with_store(now);
            eq.schedules_mut()
                .overwrite_due_at(0, Family::A, 1000)
                .expect("due the A slot now");
            check(
                &eq,
                now,
                false,
                Some(now),
                "a due selectable this second folds an immediate now wake when idle",
            );
        }

        {
            let (mut past, _o) = with_store(now);
            past.schedules_mut()
                .overwrite_due_at(0, Family::A, 999)
                .expect("due the A slot already past");
            check(
                &past,
                now,
                false,
                Some(now),
                "an already-past due still folds an immediate now wake when idle",
            );
        }
    });
}

#[test]
fn owner_path_refresh_wake_projects_pure_wake_floor_and_future_cases() {
    with_boot_stack(|| {
        fn with_store(now: Instant) -> (ServeStorage, Instant) {
            let origin = now - Duration::from_millis(980);
            let mut storage = booted(1, 0);
            storage.mount_clock(origin, 1000);
            (storage, origin)
        }
        fn check(
            storage: &ServeStorage,
            now: Instant,
            overdue_suspended: bool,
            want: Option<Instant>,
            what: &str,
        ) {
            let before = *storage.schedules();
            assert_eq!(storage.refresh_wake(now, overdue_suspended), want, "{what}");
            assert_eq!(
                *storage.schedules(),
                before,
                "{what}: the pure wake query must not mutate any schedule slot"
            );
        }

        let now = Instant::now();
        let want = Some(now + Duration::from_millis(20));
        {
            let (mut sweep, _o) = with_store(now);
            sweep.dns_mut().seed_probe_sweep_for_test();
            sweep
                .schedules_mut()
                .overwrite_due_at(0, Family::A, 1000)
                .expect("due the A slot now");
            check(
                &sweep,
                now,
                false,
                Some(now + Duration::from_millis(100)),
                "an overdue due under the probe sweep folds the bounded 100ms floor",
            );
        }

        {
            let (mut suspended, _o) = with_store(now);
            suspended
                .schedules_mut()
                .overwrite_due_at(0, Family::A, 1000)
                .expect("due the A slot now");
            check(
                &suspended,
                now,
                true,
                Some(now + Duration::from_millis(100)),
                "an overdue due while suspended folds the bounded 100ms floor, not now",
            );
        }

        {
            let (mut future, _o) = with_store(now);
            future
                .schedules_mut()
                .overwrite_due_at(0, Family::A, 1001)
                .expect("due the A slot next second");
            check(
                &future,
                now,
                false,
                want,
                "a future due maps exactly to its mapped wake when idle",
            );
            check(
                &future,
                now,
                true,
                want,
                "a future due still maps exactly while suspended",
            );
        }

        {
            let (mut future_sweep, _o2) = with_store(now);
            future_sweep.dns_mut().seed_probe_sweep_for_test();
            future_sweep
                .schedules_mut()
                .overwrite_due_at(0, Family::A, 1001)
                .expect("due the A slot next second");
            check(
                &future_sweep,
                now,
                false,
                want,
                "a future due still maps exactly under the probe sweep",
            );
        }
    });
}

#[test]
fn owner_path_refresh_wake_returns_none_while_a_local_active_exchange_runs() {
    let mut storage = booted(1, 0);
    let listener =
        std::net::TcpListener::bind(SocketAddr::new(IpAddr::V4([127, 0, 0, 1].into()), 0))
            .expect("local listener");
    storage
        .dns_mut()
        .set_peer_for_test(listener.local_addr().expect("local addr"));
    storage
        .start_dns_exchange(
            0,
            Family::A,
            Instant::now() + Duration::from_secs(5),
            ExchangeClass::Serving,
        )
        .expect("seat a real local exchange");
    let before = *storage.schedules();
    let now = Instant::now();
    assert_eq!(
        storage.refresh_wake(now, false),
        None,
        "an in-flight exchange folds no refresh wake of its own (its deadline bounds the wait)"
    );
    assert_eq!(
        storage.refresh_wake(now, true),
        None,
        "an in-flight exchange folds no wake while suspended either"
    );
    assert_eq!(
        *storage.schedules(),
        before,
        "the in-flight wake query must not mutate any schedule slot"
    );
}

#[test]
fn owner_path_refresh_wake_keeps_store_and_dns_epochs_distinct() {
    let origin = Instant::now();
    let mut storage = booted(1, 0);
    storage.mount_clock(origin, 1000);
    let nameserver = crate::dns::resolver::select("1.1.1.1").expect("one resolver");
    let resolvers =
        crate::dns::resolver::ResolverSet::from_slice(std::slice::from_ref(&nameserver))
            .expect("one-resolver set");
    storage
        .dns_mut()
        .begin_window(
            SocketAddr::new(IpAddr::V4([127, 0, 0, 1].into()), 53),
            resolvers,
            2000,
            Duration::from_secs(30),
        )
        .expect("begin a distinct DNS window epoch");
    storage
        .schedules_mut()
        .overwrite_due_at(0, Family::A, 1500)
        .expect("due between the two epochs");
    let before = *storage.schedules();
    assert_eq!(
        storage.refresh_wake(origin, false),
        Some(origin + Duration::from_secs(500)),
        "the pure wake must project on the STORE epoch (now0 1000): due 1500 maps +500s at the \
         store origin, never the DNS window epoch (now0 2000)"
    );
    assert_eq!(
        *storage.schedules(),
        before,
        "the wake query must not mutate any schedule slot"
    );
    storage.dns_mut().exhaust_tokens_for_test();
    let err = storage
        .start_due_serving_refresh()
        .expect_err("token exhaustion must refuse");
    assert!(
        matches!(err, StartupDnsError::TokenExhausted),
        "selection runs on the DNS epoch: due 1500 selects at DNS now0 2000 and the exhausted \
         token refuses; if the clocks were wrongly unified to the store 1000, select_due(1000) \
         would see no selectable due and return Ok: {err:?}"
    );
    assert_eq!(
        storage.active_exchange_family,
        Some(Family::A),
        "the family marker seated before the fallible start remains (P1 reflection)"
    );
    assert!(
        !storage.dns().has_active_exchange(),
        "the refused start never begins transport I/O"
    );
    assert_eq!(
        storage.schedules().due_time(0, Family::A).unwrap(),
        Some(1500),
        "the due time stays intact"
    );
    assert_eq!(
        storage.schedules_mut().select_due(2000).unwrap(),
        None,
        "the refused selection leaves the slot pending, not re-selectable"
    );
}

/// The consolidated storage-owned DNS turn must surface the exact typed error
/// and mutation discipline of the owner-threaded sequence it replaces: on an
/// idle storage whose due selection overflows the DNS clock, the single
/// `prepare_serving_dns_turn` reaches the refresh step and propagates the
/// typed `StartupDnsError::Schedule(ScheduleError::DeadlineOverflow)` without
/// mutating any schedule slot, seating any active-family residue, or beginning
/// transport I/O — the same contract the per-step owner path exercised.
#[test]
fn prepare_serving_dns_turn_surfaces_typed_overflow_without_mutation() {
    let mut storage = booted(1, 0);
    storage
        .schedules_mut()
        .overwrite_due_at(0, Family::A, u64::MAX)
        .expect("due the A slot at the clock maximum");
    storage.dns_mut().force_now_overflow_for_test();
    let before = *storage.schedules();
    assert_eq!(
        storage.prepare_serving_dns_turn(),
        Err(StartupDnsError::Schedule(ScheduleError::DeadlineOverflow)),
        "the consolidated turn must surface the typed selection overflow untouched"
    );
    assert_eq!(
        *storage.schedules(),
        before,
        "an overflowing selection must not mutate any schedule slot"
    );
    assert_eq!(
        storage.schedules().due_time(0, Family::A).unwrap(),
        Some(u64::MAX),
        "the due time must remain exactly as scheduled"
    );
    assert!(
        storage.active_exchange_family.is_none(),
        "an overflow before selection leaves no active-family residue"
    );
    assert!(
        !storage.dns().has_active_exchange(),
        "an overflowing selection must never begin transport I/O"
    );
}

#[test]
fn boot_real_parsed_strong_and_legacy_refuse_weak_on_strong() {
    let cfg = crate::config::parse_config_document(
        "listen = \"0.0.0.0:8080\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1#cloudflare-dns.com#pin-sha256=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"]\nrecursive_dnssec_policy = \"root_validating_no_stale\"\n[any_illegal]\nconnect_parse = { action = \"notify\", scope = \"connection\" }\nhost_not_allowlisted = { action = \"block\", scope = \"all\" }\ntls_profile = { action = \"block\", scope = \"all\" }\nech = { action = \"block\", scope = \"connection\" }\n[allowed_fqdn.\"a.example.org:443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"resolver_authenticated\"\n[allowed_fqdn.\"b.example.org:443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"resolver_trusted\"\n",
    )
    .expect("real parsed strong+legacy allowlist");
    let storage = ServeStorage::boot(&cfg).expect("boot via actual production constructor");
    let weak = Evidence::new(
        false,
        false,
        false,
        ResolverSource::index(0).unwrap(),
        Some(60),
        FRESH,
    )
    .expect("trusted-class weak evidence");
    let (strong_idx, legacy_idx) = (
        storage.cache.name_index(0).expect("strong ordinal"),
        storage.cache.name_index(1).expect("legacy ordinal"),
    );
    assert_eq!(
        storage
            .cache
            .check_publication_requirement(strong_idx, Some(weak), FRESH + 1),
        Err(CacheError::InsufficientAssurance),
        "strong ordinal must refuse weak publication through the real boot cache"
    );
    assert_eq!(
        storage
            .cache
            .check_publication_requirement(legacy_idx, Some(weak), FRESH + 1),
        Ok(()),
        "absent-selector ordinal must still admit (positive control)"
    );
}

fn storage_with_probe_sweep(resolver_count: usize) -> (ServeStorage, u64) {
    let mut storage = booted(1, 0);
    let mut entries =
        [crate::dns::resolver::select("127.0.0.1").expect("loopback resolver"); MAX_RESOLVERS];
    for entry in entries.iter_mut().take(resolver_count) {
        *entry = crate::dns::resolver::select("127.0.0.1").expect("loopback resolver");
    }
    let set = crate::dns::resolver::ResolverSet::from_slice(&entries[..resolver_count])
        .expect("test resolver set");
    let now0 = 1000;
    let peer = SocketAddr::from(([127, 0, 0, 1], 1));
    storage
        .dns_mut()
        .begin_window(peer, set, now0, Duration::from_secs(30))
        .expect("begin test window");
    let origin = storage.dns().window_start();
    storage.mount_clock(origin, now0);
    (storage, now0)
}

#[test]
fn refresh_selection_excludes_a_same_whole_second_sweep_start() {
    with_boot_stack(|| {
        let (mut storage, now0) = storage_with_probe_sweep(2);
        let secs = storage.dns().now_u64();
        assert_eq!(secs, now0);
        storage
            .schedules_mut()
            .overwrite_due_at(0, Family::A, secs)
            .expect("due the A slot now");
        let token = storage
            .schedules_mut()
            .select_due(secs)
            .expect("selection succeeds")
            .expect("a due refresh token");
        assert_eq!((token.name(), token.family()), (0, Family::A));
        storage
            .schedules_mut()
            .release_selection(0, Family::A)
            .expect("same-second refresh completion");
        let before = *storage.schedules();
        storage
            .prepare_serving_dns_turn()
            .expect("serving turn succeeds");
        assert!(
            !storage.dns().has_active_exchange(),
            "a sweep probe must not start in the same whole second a refresh for (0,A) was selected"
        );
        assert_eq!(
            *storage.schedules(),
            before,
            "the deferred sweep admission must leave the schedule untouched"
        );
    });
}

#[test]
fn sweep_start_excludes_a_same_whole_second_refresh_selection() {
    with_boot_stack(|| {
        let (mut storage, now0) = storage_with_probe_sweep(2);
        let secs = storage.dns().now_u64();
        assert_eq!(secs, now0);
        storage
            .schedules_mut()
            .overwrite_due_at(0, Family::A, secs)
            .expect("due the A slot now");
        storage
            .prepare_serving_dns_turn()
            .expect("serving turn succeeds");
        assert!(
            storage.dns().has_active_exchange(),
            "the first sweep probe starts when no refresh owns the guard"
        );
        assert_eq!(
            storage.schedules_mut().select_due(secs),
            Ok(None),
            "refresh selection for (0,A) must be excluded in the same whole second as a sweep start"
        );
        assert!(
            storage
                .schedules_mut()
                .select_due(secs + 1)
                .unwrap()
                .is_some(),
            "refresh selection resumes at the next whole second"
        );
    });
}

#[test]
fn backup_probe_waits_for_the_next_whole_second_and_only_one_exchange_runs() {
    with_boot_stack(|| {
        let (mut storage, now0) = storage_with_probe_sweep(3);
        storage.dns_mut().maybe_begin_sweep();
        assert!(storage.dns().sweep_active());
        let secs = storage.dns().now_u64();
        assert_eq!(secs, now0);
        assert_eq!(
            storage.step_sweep(),
            Ok(crate::dns::transport::SweepOutcome::Started)
        );
        assert!(storage.dns().has_active_exchange());
        assert_eq!(storage.dns_mut().take_probe_relocations(), 1);
        storage
            .dns_mut()
            .conclude_active_for_test()
            .expect("first probe completes");
        assert!(!storage.dns().has_active_exchange());
        let target_after_first = storage.dns().sweep_next_target();
        assert!(
            matches!(
                target_after_first,
                crate::dns::transport::SweepNext::Ready(_)
            ),
            "a second backup probe remains"
        );
        let schedules_before = *storage.schedules();
        assert_eq!(
            storage.step_sweep(),
            Ok(crate::dns::transport::SweepOutcome::Deferred { until: now0 + 1 }),
            "the second backup probe cannot start in the same whole second"
        );
        assert!(
            !storage.dns().has_active_exchange(),
            "deferred admission starts no exchange"
        );
        assert_eq!(
            storage.dns().sweep_next_target(),
            target_after_first,
            "remaining and current probe state are untouched"
        );
        assert_eq!(
            *storage.schedules(),
            schedules_before,
            "deferred admission touches no schedule state"
        );
        assert_eq!(
            storage.dns_mut().take_probe_relocations(),
            0,
            "deferred admission relocates nothing"
        );
        assert!(
            storage
                .dns_mut()
                .rewind_clock_for_test(Duration::from_secs(1)),
            "test clock advance is representable"
        );
        let origin = storage.dns().window_start();
        storage.mount_clock(origin, now0);
        assert_eq!(storage.dns().now_u64(), now0 + 1);
        assert_eq!(
            storage.step_sweep(),
            Ok(crate::dns::transport::SweepOutcome::Started),
            "the second backup probe starts at the next whole second"
        );
        assert!(storage.dns().has_active_exchange());
        assert_eq!(storage.dns_mut().take_probe_relocations(), 1);
    });
}

#[test]
fn deferred_sweep_admission_mutates_no_schedule_or_probe_state() {
    with_boot_stack(|| {
        let (mut storage, now0) = storage_with_probe_sweep(2);
        storage.dns_mut().maybe_begin_sweep();
        let secs = storage.dns().now_u64();
        assert_eq!(secs, now0);
        storage
            .schedules_mut()
            .overwrite_due_at(0, Family::A, secs)
            .expect("due the A slot now");
        storage
            .schedules_mut()
            .overwrite_due_at(0, Family::Aaaa, secs)
            .expect("due the AAAA slot now");
        let token = storage
            .schedules_mut()
            .select_due(secs)
            .expect("selection succeeds")
            .expect("a due token");
        assert_eq!((token.name(), token.family()), (0, Family::A));
        storage
            .schedules_mut()
            .release_selection(0, Family::A)
            .expect("same-second completion keeps the guard");
        storage
            .schedules_mut()
            .note_exchange_failure(0, Family::Aaaa, secs, FailureReason::Timeout)
            .expect("seed backoff, due, and an incident on the sibling family");
        let target_before = storage.dns().sweep_next_target();
        assert!(
            matches!(target_before, crate::dns::transport::SweepNext::Ready(_)),
            "a probe target remains ready"
        );
        let schedules_before = *storage.schedules();
        let _ = storage.dns_mut().take_probe_relocations();
        assert_eq!(
            storage.step_sweep(),
            Ok(crate::dns::transport::SweepOutcome::Deferred { until: secs + 1 })
        );
        assert_eq!(
            *storage.schedules(),
            schedules_before,
            "due, pending, backoff, rotation, streaks, incidents, and next_due stay untouched"
        );
        assert_eq!(
            storage.dns().sweep_next_target(),
            target_before,
            "remaining and current probe state stay untouched"
        );
        assert_eq!(storage.dns_mut().take_probe_relocations(), 0);
        assert!(!storage.dns().has_active_exchange());
    });
}

#[test]
fn completed_sweep_ignores_blocked_guard_and_emits_one_verdict() {
    with_boot_stack(|| {
        use std::io::Read as _;
        use std::os::unix::net::UnixStream;

        let (mut storage, now0) = storage_with_probe_sweep(2);
        let (mut reader, writer) = UnixStream::pair().expect("log socketpair");
        writer.set_nonblocking(true).expect("nonblocking writer");
        reader.set_nonblocking(true).expect("nonblocking reader");
        *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).expect("log sink");
        storage.dns_mut().maybe_begin_sweep();
        let secs = storage.dns().now_u64();
        assert_eq!(secs, now0);
        assert_eq!(
            storage.step_sweep(),
            Ok(crate::dns::transport::SweepOutcome::Started)
        );
        storage
            .dns_mut()
            .conclude_active_for_test()
            .expect("sole probe completes");
        assert!(storage.dns().sweep_active());
        assert_eq!(
            storage.dns().sweep_next_target(),
            crate::dns::transport::SweepNext::Completed
        );
        let schedules_before = *storage.schedules();
        assert_eq!(
            storage.schedules().earliest_start_at(0, Family::A, secs),
            Ok(secs + 1),
            "the start guard is blocked in this whole second"
        );
        assert_eq!(
            storage.step_sweep(),
            Ok(crate::dns::transport::SweepOutcome::Completed)
        );
        assert!(!storage.dns().sweep_active(), "completion clears the sweep");
        assert_eq!(
            *storage.schedules(),
            schedules_before,
            "completion consumes no start allowance and mutates no schedule state"
        );
        assert_eq!(
            storage.schedules().earliest_start_at(0, Family::A, secs),
            Ok(secs + 1),
            "the blocked guard boundary is unchanged by completion"
        );
        let mut buf = [0u8; 4096];
        let n = reader.read(&mut buf).expect("verdict record was emitted");
        let text = std::str::from_utf8(&buf[..n]).expect("utf8 record");
        let lines: Vec<_> = text
            .lines()
            .filter(|line| line.contains("kind=resolver_probe "))
            .collect();
        assert_eq!(lines.len(), 1, "exactly one verdict record: {text}");
        assert!(
            lines[0].contains("verdict1=ok"),
            "the completed probe verdict is recorded: {text}"
        );
        assert_eq!(
            storage.step_sweep(),
            Ok(crate::dns::transport::SweepOutcome::Inactive)
        );
        assert!(
            matches!(reader.read(&mut buf), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "completion emits no second verdict record"
        );
    });
}

#[test]
fn sweep_wake_folds_exact_start_guard_boundary_and_admits_at_boundary() {
    with_boot_stack(|| {
        let (mut storage, now0) = storage_with_probe_sweep(3);
        storage.dns_mut().maybe_begin_sweep();
        let secs = storage.dns().now_u64();
        assert_eq!(secs, now0);
        assert_eq!(
            storage.step_sweep(),
            Ok(crate::dns::transport::SweepOutcome::Started)
        );
        storage
            .dns_mut()
            .conclude_active_for_test()
            .expect("first probe completes in second t");
        assert_eq!(storage.dns().now_u64(), now0);
        assert!(
            matches!(
                storage.dns().sweep_next_target(),
                crate::dns::transport::SweepNext::Ready(_)
            ),
            "a second probe remains while the sweep is active and idle"
        );
        let origin = storage.dns().window_start();
        let before = *storage.schedules();
        let mid = origin + Duration::from_millis(400);
        assert_eq!(
            storage.refresh_wake(mid, false),
            Some(origin + Duration::from_secs(1)),
            "the pure wake folds the exact mapped next allowed whole second, not a 100 ms floor"
        );
        assert_ne!(
            storage.refresh_wake(mid, false),
            Some(mid + Duration::from_millis(100)),
            "no anti-spin floor replaces the deterministic guard boundary"
        );
        let boundary = origin + Duration::from_secs(1);
        assert_eq!(
            storage.refresh_wake(boundary, false),
            Some(boundary),
            "at the boundary the owner wakes exactly once, at that instant"
        );
        assert_eq!(
            *storage.schedules(),
            before,
            "the wake projection mutates no schedule state"
        );
        assert!(
            storage
                .dns_mut()
                .rewind_clock_for_test(Duration::from_secs(1)),
            "test clock advance is representable"
        );
        let rewound_origin = storage.dns().window_start();
        storage.mount_clock(rewound_origin, now0);
        let now = Instant::now();
        assert_eq!(storage.cache_secs(now), now0 + 1);
        assert_eq!(storage.dns().now_u64(), now0 + 1);
        assert_eq!(
            storage.refresh_wake(now, false),
            Some(now),
            "the boundary folds an immediate wake that admits the pending probe"
        );
        assert_eq!(
            storage.step_sweep(),
            Ok(crate::dns::transport::SweepOutcome::Started),
            "the boundary turn admits the deferred probe"
        );
        assert!(storage.dns().has_active_exchange());
        assert_eq!(
            storage.refresh_wake(now, false),
            None,
            "an active exchange still returns no refresh wake"
        );
    });
}

#[test]
fn mounted_clock_dns_and_cache_whole_second_projections_agree() {
    with_boot_stack(|| {
        let (mut storage, now0) = storage_with_probe_sweep(2);
        let origin = storage.dns().window_start();
        assert_eq!(storage.cache_secs(origin), now0);
        assert_eq!(
            storage.cache_secs(origin + Duration::from_millis(999)),
            now0
        );
        assert_eq!(
            storage.cache_secs(origin + Duration::from_secs(1)),
            now0 + 1
        );
        assert_eq!(storage.dns().now_u64(), now0);
        assert_eq!(
            storage.dns().now_u64(),
            storage.cache_secs(Instant::now()),
            "the mounted DNS and cache projections agree in the same whole second"
        );
        assert!(
            storage
                .dns_mut()
                .rewind_clock_for_test(Duration::from_secs(1)),
            "test clock advance is representable"
        );
        let origin = storage.dns().window_start();
        storage.mount_clock(origin, now0);
        assert_eq!(
            storage.cache_secs(origin + Duration::from_secs(1)),
            now0 + 1
        );
        assert_eq!(storage.dns().now_u64(), now0 + 1);
        assert_eq!(
            storage.dns().now_u64(),
            storage.cache_secs(Instant::now()),
            "both projections agree at the next whole-second boundary"
        );
    });
}

fn seed_sustained_negative_incident(storage: &mut ServeStorage, opened_at: u64) {
    use crate::dns::schedule::{INCIDENT_N, INCIDENT_WINDOW, IncidentTransition};

    let prior = opened_at.saturating_sub(INCIDENT_WINDOW);
    for _ in 0..(INCIDENT_N - 1) {
        assert_eq!(
            storage.schedules_mut().note_negative_streak(0, prior),
            IncidentTransition::None,
            "below the threshold the sustained streak stays clear"
        );
    }
    assert_eq!(
        storage.schedules_mut().note_negative_streak(0, opened_at),
        IncidentTransition::Opened,
        "the threshold transition opens the sustained incident at its causal second"
    );
}

#[test]
fn sustained_only_incident_opens_window_with_exchange_only_snapshot() {
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 0);
    seed_sustained_negative_incident(&mut storage, 3607);
    assert!(matches!(
        storage.schedules().incident(0, Family::A),
        Some(crate::dns::schedule::TypeIncident::Closed)
    ));
    assert!(matches!(
        storage.schedules().incident(0, Family::Aaaa),
        Some(crate::dns::schedule::TypeIncident::Closed)
    ));
    storage.report_incident_if_due(origin + Duration::from_secs(3610));
    assert_eq!(
        storage.incident_snapshot(0),
        [None, None],
        "a sustained-only incident never fabricates a per-family exchange snapshot"
    );
    let closed = storage
        .incident_report
        .close_window(0, 3610)
        .expect("sustained-only incident must open its reporting window");
    assert_eq!(
        closed.window_start, 3607,
        "the window must be anchored at the causal sustained opening second"
    );
}

#[test]
fn sustained_threshold_off_bucket_anchors_at_transition_second_not_observation() {
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 0);
    seed_sustained_negative_incident(&mut storage, 3607);
    storage.report_incident_if_due(origin + Duration::from_secs(3608));
    let closed = storage
        .incident_report
        .close_window(0, 3608)
        .expect("the observation at 3608 must open the already-in-incident window");
    assert_eq!(
        closed.window_start, 3607,
        "the off-bucket threshold second 3607, not the observation second 3608, is the epoch"
    );
}

#[test]
fn overlapping_exchange_incident_does_not_close_or_restart_sustained_window() {
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 0);
    seed_sustained_negative_incident(&mut storage, 3607);
    storage.report_incident_if_due(origin + Duration::from_secs(3608));
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 3700, FailureReason::Timeout)
        .expect("open overlapping A exchange incident");
    storage.report_incident_if_due(origin + Duration::from_secs(3701));
    assert!(matches!(
        storage.schedules().incident(0, Family::A),
        Some(crate::dns::schedule::TypeIncident::Open { .. })
    ));
    storage
        .schedules_mut()
        .clear_exchange_incident(0, Family::A, 3800)
        .expect("recover overlapping A exchange incident");
    storage.report_incident_if_due(origin + Duration::from_secs(3801));
    assert_eq!(
        storage.logs().len(),
        0,
        "recovering the exchange family while the sustained incident remains must emit no closure"
    );
    let closed = storage
        .incident_report
        .close_window(0, 3802)
        .expect("the sustained window must remain open");
    assert_eq!(
        closed.window_start, 3607,
        "the sustained window must not be closed or restarted by the overlapping exchange incident"
    );
}

#[test]
fn positive_recovery_closes_sustained_only_window_with_one_info_summary() {
    use crate::dns::schedule::IncidentTransition;

    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 0);
    seed_sustained_negative_incident(&mut storage, 3607);
    storage.report_incident_if_due(origin + Duration::from_secs(3608));
    assert_eq!(storage.logs().len(), 0, "opening emits no summary");
    assert_eq!(
        storage.schedules_mut().reset_negative_streak(0),
        IncidentTransition::Closed
    );
    storage.report_incident_if_due(origin + Duration::from_secs(3610));
    assert_eq!(
        storage.logs().len(),
        1,
        "recovery must emit exactly one info summary"
    );
    let record = storage
        .logs()
        .last_record_bytes()
        .expect("recovered sustained window summary");
    let text = std::str::from_utf8(record).expect("utf8 summary");
    assert!(
        text.starts_with("level=info kind=incident_summary ")
            && text.contains("window_start=3607")
            && text.contains("window_end=3610")
            && text.contains("duration=3"),
        "the recovered sustained window must close at its causal epoch: {text}"
    );
    assert!(
        storage.incident_report.close_window(0, 3611).is_none(),
        "the recovered window is closed once"
    );

    let mut zero = booted(1, 0);
    zero.mount_clock(origin, 0);
    seed_sustained_negative_incident(&mut zero, 3607);
    zero.report_incident_if_due(origin + Duration::from_secs(3607));
    assert_eq!(zero.logs().len(), 0);
    assert_eq!(
        zero.schedules_mut().reset_negative_streak(0),
        IncidentTransition::Closed
    );
    zero.report_incident_if_due(origin + Duration::from_secs(3607));
    assert_eq!(
        zero.logs().len(),
        0,
        "L1 zero-duration recovery summary must be suppressed"
    );
    assert!(
        zero.incident_report.close_window(0, 3607).is_none(),
        "the zero-duration window is still closed despite summary suppression"
    );
}

#[test]
fn startup_handoff_anchor_wins_over_sustained_opened_epoch() {
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 0);
    seed_sustained_negative_incident(&mut storage, 3607);
    assert_eq!(
        storage.schedules().ordinal_opened_at(0),
        Some(3607),
        "the schedule knows the sustained opening epoch"
    );
    storage.note_open_incidents(90, Some(90));
    let closed = storage
        .incident_report
        .close_window(0, 91)
        .expect("the startup handoff opens the window");
    assert_eq!(
        closed.window_start, 90,
        "startup handoff Some(secs) must win over the schedule's sustained epoch"
    );
}

fn open_sustained_window_at_3607() -> (ServeStorage, Instant) {
    let mut storage = booted(1, 0);
    let origin = Instant::now();
    storage.mount_clock(origin, 0);
    seed_sustained_negative_incident(&mut storage, 3607);
    storage.report_incident_if_due(origin + Duration::from_secs(3608));
    assert_eq!(storage.logs().len(), 0, "opening emits no summary");
    (storage, origin)
}

fn install_log_sink(
    storage: &mut ServeStorage,
) -> (
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
) {
    use std::os::unix::net::UnixStream;

    let (reader, writer) = UnixStream::pair().expect("log sink pair");
    reader.set_nonblocking(true).expect("nonblocking reader");
    writer.set_nonblocking(true).expect("nonblocking writer");
    *storage.logs_mut() = crate::log::LogStore::with_fd(&writer).expect("log sink");
    (reader, writer)
}

fn drain_log_text(
    storage: &mut ServeStorage,
    reader: &mut std::os::unix::net::UnixStream,
) -> String {
    use std::io::Read as _;

    storage.logs_mut().drain_sink();
    let mut text = String::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => text.push_str(std::str::from_utf8(&buf[..n]).expect("utf8 log text")),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("read log sink: {error}"),
        }
    }
    text
}

fn summary_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains("kind=incident_summary "))
        .collect()
}

fn drive_active_exchange(
    storage: &mut ServeStorage,
    deadline: Instant,
) -> (
    Option<crate::dns::transport::TurnResult>,
    Option<IncidentClear>,
) {
    use crate::dns::transport::TurnResult;

    loop {
        match storage.advance_dns_serving().expect("serving advance") {
            (Some(TurnResult::Pending), _) => {
                storage.dns.wait_dns_readiness(deadline).expect("dns wait");
            }
            other => return other,
        }
    }
}

#[test]
fn causal_clear_closes_window_at_c_7206_not_observation_7208() {
    use crate::dns::schedule::IncidentTransition;

    let (mut storage, origin) = open_sustained_window_at_3607();
    assert_eq!(
        storage.schedules_mut().reset_negative_streak(0),
        IncidentTransition::Closed
    );
    storage.report_incident_if_due_inner(
        origin + Duration::from_secs(7208),
        Some(IncidentClear {
            ordinal: 0,
            secs: 7206,
        }),
    );
    assert_eq!(
        storage.logs().len(),
        1,
        "a causal close at 7206 observed at 7208 emits exactly one Info summary"
    );
    let record = storage
        .logs()
        .last_record_bytes()
        .expect("causal final summary");
    let text = std::str::from_utf8(record).expect("utf8 summary");
    assert!(
        text.starts_with("level=info kind=incident_summary ")
            && text.contains("window_start=3607")
            && text.contains("window_end=7206")
            && text.contains("duration=3599"),
        "the final Info summary must use the causal closing second: {text}"
    );
}

#[test]
fn causal_clear_at_boundary_emits_only_hourly_error() {
    use crate::dns::schedule::IncidentTransition;

    let (mut storage, origin) = open_sustained_window_at_3607();
    let (mut reader, _writer) = install_log_sink(&mut storage);
    assert_eq!(
        storage.schedules_mut().reset_negative_streak(0),
        IncidentTransition::Closed
    );
    storage.report_incident_if_due_inner(
        origin + Duration::from_secs(7209),
        Some(IncidentClear {
            ordinal: 0,
            secs: 7207,
        }),
    );
    let text = drain_log_text(&mut storage, &mut reader);
    let summaries = summary_lines(&text);
    assert_eq!(summaries.len(), 1, "{text}");
    assert!(
        summaries[0].starts_with("level=error ")
            && summaries[0].contains("window_start=3607")
            && summaries[0].contains("window_end=7207")
            && summaries[0].contains("duration=3600"),
        "{text}"
    );
    assert!(
        storage.incident_report.take_pending_summary(0).is_none(),
        "the hourly summary is emitted once"
    );
}

#[test]
fn causal_clear_after_boundary_emits_hourly_error_then_final_info() {
    use crate::dns::schedule::IncidentTransition;

    let (mut storage, origin) = open_sustained_window_at_3607();
    let (mut reader, _writer) = install_log_sink(&mut storage);
    assert_eq!(
        storage.schedules_mut().reset_negative_streak(0),
        IncidentTransition::Closed
    );
    storage.report_incident_if_due_inner(
        origin + Duration::from_secs(7220),
        Some(IncidentClear {
            ordinal: 0,
            secs: 7212,
        }),
    );
    let text = drain_log_text(&mut storage, &mut reader);
    let summaries = summary_lines(&text);
    assert_eq!(summaries.len(), 2, "{text}");
    assert!(
        summaries[0].starts_with("level=error ")
            && summaries[0].contains("window_start=3607")
            && summaries[0].contains("window_end=7207")
            && summaries[0].contains("duration=3600"),
        "{text}"
    );
    assert!(
        summaries[1].starts_with("level=info ")
            && summaries[1].contains("window_start=7207")
            && summaries[1].contains("window_end=7212")
            && summaries[1].contains("duration=5"),
        "{text}"
    );
    assert!(storage.incident_report.take_pending_summary(0).is_none());
}

#[test]
fn serving_recovery_uses_causal_publication_second_for_note_positive() {
    use crate::dns::transport::tests::{Step, spawn_bounded_responder};
    use crate::dns::transport::{ExchangeClass, TurnResult};
    use std::net::SocketAddr;

    let responder = spawn_bounded_responder(vec![vec![Step::PositiveA {
        ttl: 60,
        octets: [8, 8, 8, 8],
    }]]);
    let mut storage = booted(1, 0);
    publish_a(&mut storage.cache, 0, 7206, 120);
    let peer = SocketAddr::from(([127, 0, 0, 1], responder.port()));
    let resolvers = *storage.config.resolver_set();
    storage
        .dns_mut()
        .begin_window(peer, resolvers, 7206, Duration::from_secs(30))
        .expect("begin window");
    let dns_start = storage.dns().window_start();
    let skewed_origin = dns_start
        .checked_sub(Duration::from_secs(2))
        .expect("skewed origin");
    storage.mount_clock(skewed_origin, 7206);
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 3607, FailureReason::Timeout)
        .expect("open exchange incident");
    let deadline = Instant::now() + Duration::from_secs(5);
    storage
        .start_dns_exchange(0, Family::A, deadline, ExchangeClass::Serving)
        .expect("start serving exchange");
    storage
        .incident_report
        .note_incident_open(0, 3607, [Some((3607, "timeout", Some(0))), None]);
    let (result, clear) = drive_active_exchange(&mut storage, deadline);
    assert!(matches!(result, Some(TurnResult::Published(_))));
    let clear = clear.expect("causal recovery clear");
    assert_eq!(
        (clear.ordinal, clear.secs),
        (0, 7206),
        "the clear carries the causal publication second"
    );
    assert_eq!(
        storage.cache_secs(Instant::now()),
        7208,
        "the observation second is two seconds later"
    );
    assert!(!storage.schedules().ordinal_in_incident(0));
    assert!(
        storage.incident_report.take_pending_summary(0).is_none(),
        "the recovery note must not rotate at observation second 7207"
    );
    let closed = storage
        .incident_report
        .close_window(0, 7206)
        .expect("window closes at C");
    assert_eq!((closed.window_start, closed.window_end), (3607, 7206));
    assert_eq!(closed.duration(), 3599);
    responder.finish().expect("join responder");
}

#[test]
fn recovering_one_family_while_another_remains_harvests_no_clear_and_window_stays_open() {
    use crate::dns::schedule::TypeIncident;
    use crate::dns::transport::tests::{Step, spawn_bounded_responder};
    use crate::dns::transport::{ExchangeClass, TurnResult};
    use std::net::SocketAddr;

    let responder = spawn_bounded_responder(vec![vec![Step::PositiveA {
        ttl: 60,
        octets: [8, 8, 8, 8],
    }]]);
    let mut storage = booted(1, 0);
    publish_a(&mut storage.cache, 0, 1000, 120);
    let peer = SocketAddr::from(([127, 0, 0, 1], responder.port()));
    let resolvers = *storage.config.resolver_set();
    storage
        .dns_mut()
        .begin_window(peer, resolvers, 1000, Duration::from_secs(30))
        .expect("begin window");
    let origin = storage.dns().window_start();
    storage.mount_clock(origin, 1000);
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 900, FailureReason::Timeout)
        .expect("open A");
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::Aaaa, 950, FailureReason::Timeout)
        .expect("open AAAA");
    storage.report_incident_if_due(Instant::now());
    let (mut reader, _writer) = install_log_sink(&mut storage);
    let deadline = Instant::now() + Duration::from_secs(5);
    storage
        .start_dns_exchange(0, Family::A, deadline, ExchangeClass::Serving)
        .expect("start serving exchange");
    let (result, clear) = drive_active_exchange(&mut storage, deadline);
    assert!(matches!(result, Some(TurnResult::Published(_))));
    assert!(
        clear.is_none(),
        "an ordinary family recovery while AAAA stays in incident is not an ordinal clear"
    );
    assert!(matches!(
        storage.schedules().incident(0, Family::A),
        Some(TypeIncident::Closed)
    ));
    assert!(matches!(
        storage.schedules().incident(0, Family::Aaaa),
        Some(TypeIncident::Open { .. })
    ));
    assert!(storage.schedules().ordinal_in_incident(0));
    storage.report_incident_if_due(Instant::now());
    let text = drain_log_text(&mut storage, &mut reader);
    assert_eq!(summary_lines(&text).len(), 0, "{text}");
    let closed = storage
        .incident_report
        .close_window(0, 1000)
        .expect("window remains open");
    assert_eq!(closed.window_start, 900);
    responder.finish().expect("join responder");
}

#[test]
fn nxdomain_recovery_clears_both_families_and_emits_exactly_one_info() {
    use crate::dns::transport::tests::{Step, spawn_bounded_responder};
    use crate::dns::transport::{ExchangeClass, PublishedKind, TurnResult};
    use std::net::SocketAddr;

    let responder = spawn_bounded_responder(vec![vec![Step::NxdomainWithSoa { ttl: 60, min: 60 }]]);
    let mut storage = booted(1, 0);
    publish_a(&mut storage.cache, 0, 1000, 120);
    let peer = SocketAddr::from(([127, 0, 0, 1], responder.port()));
    let resolvers = *storage.config.resolver_set();
    storage
        .dns_mut()
        .begin_window(peer, resolvers, 1000, Duration::from_secs(30))
        .expect("begin window");
    let origin = storage.dns().window_start();
    storage.mount_clock(origin, 1000);
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 900, FailureReason::Timeout)
        .expect("open A");
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::Aaaa, 950, FailureReason::Timeout)
        .expect("open AAAA");
    storage.report_incident_if_due(Instant::now());
    let (mut reader, _writer) = install_log_sink(&mut storage);
    let deadline = Instant::now() + Duration::from_secs(5);
    storage
        .start_dns_exchange(0, Family::A, deadline, ExchangeClass::Serving)
        .expect("start serving exchange");
    let (result, clear) = drive_active_exchange(&mut storage, deadline);
    assert!(matches!(
        result,
        Some(TurnResult::Published(PublishedKind::Negative))
    ));
    let clear = clear.expect("NXDOMAIN clears both families");
    assert_eq!((clear.ordinal, clear.secs), (0, 1000));
    assert!(!storage.schedules().ordinal_in_incident(0));
    storage.report_incident_if_due_inner(Instant::now(), Some(clear));
    let text = drain_log_text(&mut storage, &mut reader);
    let summaries = summary_lines(&text);
    assert_eq!(summaries.len(), 1, "{text}");
    assert!(
        summaries[0].starts_with("level=info ")
            && summaries[0].contains("window_start=900")
            && summaries[0].contains("window_end=1000")
            && summaries[0].contains("duration=100"),
        "{text}"
    );
    responder.finish().expect("join responder");
}

#[test]
fn mixed_recovery_and_refailure_closes_once_and_reopens_at_new_epoch() {
    use crate::dns::schedule::IncidentTransition;

    let (mut storage, origin) = open_sustained_window_at_3607();
    let (mut reader, _writer) = install_log_sink(&mut storage);
    assert_eq!(
        storage.schedules_mut().reset_negative_streak(0),
        IncidentTransition::Closed
    );
    storage.report_incident_if_due_inner(
        origin + Duration::from_secs(7220),
        Some(IncidentClear {
            ordinal: 0,
            secs: 7212,
        }),
    );
    let first = drain_log_text(&mut storage, &mut reader);
    assert_eq!(summary_lines(&first).len(), 2, "{first}");
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 7300, FailureReason::Timeout)
        .expect("re-failure opens a new incident");
    storage.report_incident_if_due(origin + Duration::from_secs(7301));
    let second = drain_log_text(&mut storage, &mut reader);
    assert_eq!(
        summary_lines(&second).len(),
        0,
        "the re-failure turn must not emit a second final summary: {second}"
    );
    assert!(storage.incident_report.take_pending_summary(0).is_none());
    let reopened = storage
        .incident_report
        .close_window(0, 7302)
        .expect("the new incident re-opens its window");
    assert_eq!(
        (reopened.window_start, reopened.window_end),
        (7300, 7302),
        "the reopened window starts at the new causal opening epoch"
    );
}

#[test]
fn startup_class_publication_harvests_no_causal_clear() {
    use crate::dns::transport::tests::{Step, spawn_bounded_responder};
    use crate::dns::transport::{ExchangeClass, TurnResult};
    use std::net::SocketAddr;

    let responder = spawn_bounded_responder(vec![vec![Step::PositiveA {
        ttl: 60,
        octets: [8, 8, 8, 8],
    }]]);
    let mut storage = booted(1, 0);
    publish_a(&mut storage.cache, 0, 1000, 120);
    let peer = SocketAddr::from(([127, 0, 0, 1], responder.port()));
    let resolvers = *storage.config.resolver_set();
    storage
        .dns_mut()
        .begin_window(peer, resolvers, 1000, Duration::from_secs(30))
        .expect("begin window");
    let origin = storage.dns().window_start();
    storage.mount_clock(origin, 1000);
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 900, FailureReason::Timeout)
        .expect("open exchange incident");
    let deadline = Instant::now() + Duration::from_secs(5);
    storage
        .start_dns_exchange(0, Family::A, deadline, ExchangeClass::Startup)
        .expect("start startup-class exchange");
    let (result, clear) = drive_active_exchange(&mut storage, deadline);
    assert!(matches!(result, Some(TurnResult::Published(_))));
    assert!(
        clear.is_none(),
        "a startup-class exchange never fires the AfterCommit observer, so no clear is harvested"
    );
    assert!(
        !storage.schedules().ordinal_in_incident(0),
        "the startup-class publication still clears the schedule incident"
    );
    responder.finish().expect("join responder");
}

#[test]
fn startup_inherited_incident_recovers_on_first_serving_publication_with_one_info() {
    use crate::dns::transport::tests::{Step, spawn_bounded_responder};
    use crate::dns::transport::{ExchangeClass, StartupReport, TurnResult};
    use std::net::SocketAddr;

    let config = config_with_allowance(1, 0).with_kernel_assigned_test_listener();
    let mut storage = ServeStorage::boot(&config).expect("boot storage");
    let (mut reader, _writer) = install_log_sink(&mut storage);
    let responder = spawn_bounded_responder(vec![vec![Step::PositiveA {
        ttl: 60,
        octets: [8, 8, 8, 8],
    }]]);
    let peer = SocketAddr::from(([127, 0, 0, 1], responder.port()));
    publish_a(&mut storage.cache, 0, 90, 120);
    storage
        .schedules_mut()
        .note_exchange_failure(0, Family::A, 12, FailureReason::Timeout)
        .expect("open inherited startup incident");
    storage
        .dns_mut()
        .begin_window(peer, *config.resolver_set(), 90, Duration::from_secs(30))
        .expect("begin window");
    let outcome = storage
        .settle_startup(90, StartupReport::default(), 0, false)
        .expect("settle startup");
    assert!(
        outcome.into_listener().is_some(),
        "serving handoff binds the listener"
    );
    let startup_text = drain_log_text(&mut storage, &mut reader);
    assert_eq!(
        summary_lines(&startup_text).len(),
        0,
        "startup handoff emits no incident summary before serving recovery: {startup_text}"
    );
    assert!(storage.incident_report.take_pending_summary(0).is_none());
    assert!(
        storage
            .dns_mut()
            .rewind_clock_for_test(Duration::from_secs(10))
    );
    let origin = storage.dns().window_start();
    storage.mount_clock(origin, 90);
    assert_eq!(storage.cache_secs(Instant::now()), 100);
    assert_eq!(storage.dns().now_u64(), 100);
    let deadline = Instant::now() + Duration::from_secs(5);
    storage
        .start_dns_exchange(0, Family::A, deadline, ExchangeClass::Serving)
        .expect("start first serving publication");
    let (result, clear) = drive_active_exchange(&mut storage, deadline);
    assert!(matches!(result, Some(TurnResult::Published(_))));
    let clear = clear.expect("serving publication harvests the inherited clear");
    assert_eq!((clear.ordinal, clear.secs), (0, 100));
    storage.report_incident_if_due_inner(Instant::now(), Some(clear));
    let text = drain_log_text(&mut storage, &mut reader);
    let summaries = summary_lines(&text);
    assert_eq!(summaries.len(), 1, "{text}");
    assert!(
        summaries[0].starts_with("level=info ")
            && summaries[0].contains("window_start=90")
            && summaries[0].contains("window_end=100")
            && summaries[0].contains("duration=10"),
        "{text}"
    );
    responder.finish().expect("join responder");
}

#[test]
fn polling_backstop_without_clear_closes_with_rotate_first_partition() {
    use crate::dns::schedule::IncidentTransition;

    for obs in [7208u64, 7209, 7220] {
        let (mut storage, origin) = open_sustained_window_at_3607();
        let (mut reader, _writer) = install_log_sink(&mut storage);
        assert_eq!(
            storage.schedules_mut().reset_negative_streak(0),
            IncidentTransition::Closed
        );
        storage.report_incident_if_due(origin + Duration::from_secs(obs));
        let text = drain_log_text(&mut storage, &mut reader);
        let summaries = summary_lines(&text);
        assert_eq!(summaries.len(), 2, "obs={obs}: {text}");
        assert!(
            summaries[0].starts_with("level=error ")
                && summaries[0].contains("window_start=3607")
                && summaries[0].contains("window_end=7207")
                && summaries[0].contains("duration=3600"),
            "obs={obs}: {text}"
        );
        let remainder = obs - 7207;
        assert!(
            summaries[1].starts_with("level=info ")
                && summaries[1].contains("window_start=7207")
                && summaries[1].contains(&format!("window_end={obs}"))
                && summaries[1].contains(&format!("duration={remainder}")),
            "obs={obs}: {text}"
        );
    }
}

#[test]
fn real_publication_harvests_one_clear_with_after_commit_secs_and_sustained_recovery_emits_one_info()
 {
    use crate::dns::transport::tests::{Step, spawn_bounded_responder};
    use crate::dns::transport::{ExchangeClass, TurnResult};
    use std::net::SocketAddr;

    let responder = spawn_bounded_responder(vec![vec![Step::PositiveA {
        ttl: 60,
        octets: [8, 8, 8, 8],
    }]]);
    let mut storage = booted(1, 0);
    publish_a(&mut storage.cache, 0, 3608, 120);
    let peer = SocketAddr::from(([127, 0, 0, 1], responder.port()));
    let resolvers = *storage.config.resolver_set();
    storage
        .dns_mut()
        .begin_window(peer, resolvers, 3608, Duration::from_secs(30))
        .expect("begin window");
    let origin = storage.dns().window_start();
    storage.mount_clock(origin, 3608);
    seed_sustained_negative_incident(&mut storage, 3607);
    storage.report_incident_if_due(Instant::now());
    let (mut reader, _writer) = install_log_sink(&mut storage);
    let deadline = Instant::now() + Duration::from_secs(5);
    storage
        .start_dns_exchange(0, Family::A, deadline, ExchangeClass::Serving)
        .expect("start serving exchange");
    let (result, clear) = drive_active_exchange(&mut storage, deadline);
    assert!(matches!(result, Some(TurnResult::Published(_))));
    let clear = clear.expect("positive clears the sustained-only incident");
    assert_eq!(
        (clear.ordinal, clear.secs),
        (0, 3608),
        "clear.secs equals the AfterCommit context.now publication second"
    );
    assert_eq!(storage.dns().now_u64(), 3608);
    assert!(!storage.schedules().ordinal_in_incident(0));
    storage.report_incident_if_due_inner(Instant::now(), Some(clear));
    let text = drain_log_text(&mut storage, &mut reader);
    let summaries = summary_lines(&text);
    assert_eq!(summaries.len(), 1, "{text}");
    assert!(
        summaries[0].starts_with("level=info ")
            && summaries[0].contains("window_start=3607")
            && summaries[0].contains("window_end=3608")
            && summaries[0].contains("duration=1"),
        "{text}"
    );
    let (next_result, next_clear) = storage.advance_dns_serving().expect("idle advance");
    assert!(next_result.is_none());
    assert!(
        next_clear.is_none(),
        "at most one clear surfaces per turn; the next advance surfaces none"
    );
    responder.finish().expect("join responder");
}
