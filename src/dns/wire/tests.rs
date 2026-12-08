use super::*;

use crate::config::{Config, parse_config_document};

use crate::dns::apply_outcome;

use crate::dns::cache::Cache;

use crate::dns::resolver::RecursionPolicy;

use crate::dns::schedule::{PerTypeTransition, Schedules};

use std::fmt::Write as _;

fn config() -> Config {
    parse_config_document(
            "listen = \"0.0.0.0:8080\"\nstartup_unresolved_allowance = 1\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = { action = \"notify\", scope = \"connection\" }\nhost_not_allowlisted = { action = \"block\", scope = \"all\" }\ntls_profile = { action = \"block\", scope = \"all\" }\nech = { action = \"block\", scope = \"connection\" }\n[allowed_fqdn.\"sub.example.org:443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"resolver_trusted\"\n[allowed_fqdn.\"other.test:443\"]\nearly_data = { action = \"notify\", scope = \"connection\" }\nja4 = { action = \"notify\", scope = \"connection\" }\ndns_assurance = \"resolver_trusted\"\n",
        )
        .expect("valid config")
}

fn fqdn(name: &str) -> Fqdn {
    config()
        .allowlist()
        .iter()
        .find(|f| f.as_str() == name)
        .expect("allowlisted")
        .clone()
}

fn header(tid: u16, qr_flag: bool, rcode: u8, qd: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
    let mut m = vec![0u8; 12];
    m[0] = (tid >> 8) as u8;
    m[1] = u8::try_from(tid & 0xff).expect("dns header field low byte");
    let mut flags = u16::from(rcode);
    if qr_flag {
        flags |= 0x8000;
    }
    m[2] = (flags >> 8) as u8;
    m[3] = u8::try_from(flags & 0xff).expect("dns header field low byte");
    m[4] = (qd >> 8) as u8;
    m[5] = u8::try_from(qd & 0xff).expect("dns header field low byte");
    m[6] = (an >> 8) as u8;
    m[7] = u8::try_from(an & 0xff).expect("dns header field low byte");
    m[8] = (ns >> 8) as u8;
    m[9] = u8::try_from(ns & 0xff).expect("dns header field low byte");
    m[10] = (ar >> 8) as u8;
    m[11] = u8::try_from(ar & 0xff).expect("dns header field low byte");
    m
}

fn qname_bytes(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).expect("dns label at most 63 bytes"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn single_label_qname(label: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(u8::try_from(label.len()).expect("dns label at most 63 bytes"));
    out.extend_from_slice(label.as_bytes());
    out.push(0);
    out
}

fn a_record(owner: &str, octets: [u8; 4], ttl: u32) -> Vec<u8> {
    let mut m = qname_bytes(owner);
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&ttl.to_be_bytes());
    m.extend_from_slice(&4u16.to_be_bytes());
    m.extend_from_slice(&octets);
    m
}

fn aaaa_record(owner: &str, octets: [u8; 16], ttl: u32) -> Vec<u8> {
    let mut m = qname_bytes(owner);
    m.extend_from_slice(&28u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&ttl.to_be_bytes());
    m.extend_from_slice(&16u16.to_be_bytes());
    m.extend_from_slice(&octets);
    m
}

fn cname_record(owner: &str, target: &str, ttl: u32) -> Vec<u8> {
    let mut m = qname_bytes(owner);
    m.extend_from_slice(&5u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&ttl.to_be_bytes());
    let target_bytes = qname_bytes(target);
    m.extend_from_slice(
        &u16::try_from(target_bytes.len())
            .expect("qname wire length fits u16")
            .to_be_bytes(),
    );
    m.extend_from_slice(&target_bytes);
    m
}

fn soa_with_owner(owner: &[u8], ttl: u32, minimum: u32) -> Vec<u8> {
    let mname = qname_bytes("ns1.example.org");
    let rname = qname_bytes("hostmaster.example.org");
    let rdata_len = mname.len() + rname.len() + 20;
    let mut m = owner.to_vec();
    m.extend_from_slice(&6u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&ttl.to_be_bytes());
    m.extend_from_slice(
        &u16::try_from(rdata_len)
            .expect("soa rdata fits u16")
            .to_be_bytes(),
    );
    m.extend_from_slice(&mname);
    m.extend_from_slice(&rname);
    let mut fields = Vec::new();
    for v in [1u32, 3600, 600, 86400, minimum] {
        fields.extend_from_slice(&v.to_be_bytes());
    }
    m.extend_from_slice(&fields);
    m
}

fn soa_record(owner: &str, ttl: u32, minimum: u32) -> Vec<u8> {
    soa_with_owner(&qname_bytes(owner), ttl, minimum)
}

fn root_soa_record(ttl: u32, minimum: u32) -> Vec<u8> {
    soa_with_owner(&[0u8], ttl, minimum)
}

fn direct_a(name: &str, tid: u16, octets: [u8; 4], ttl: u32) -> Vec<u8> {
    let mut m = header(tid, true, 0, 1, 1, 0, 0);
    m.extend_from_slice(&qname_bytes(name));
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&a_record(name, octets, ttl));
    m
}

fn raw_record(owner: &str, ty: u16, class: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut m = qname_bytes(owner);
    m.extend_from_slice(&ty.to_be_bytes());
    m.extend_from_slice(&class.to_be_bytes());
    m.extend_from_slice(&ttl.to_be_bytes());
    m.extend_from_slice(
        &u16::try_from(rdata.len())
            .expect("rdata length fits u16")
            .to_be_bytes(),
    );
    m.extend_from_slice(rdata);
    m
}

fn parse_response_ws(
    name: &str,
    family: Family,
    tid: u16,
    msg: &[u8],
) -> Result<ExchangeOutcome, DnsError> {
    let mut ws = ResponseWorkspace::default();
    let zones = BailiwickZones::from_allowlist(config().allowlist(), config().cname_bailiwick())
        .expect("validated config keeps suffix count within ALLOWLIST_MAX");
    parse_response(&mut ws, &zones, &fqdn(name), family, tid, msg)
}

/// A config with exactly one allowlist entry plus optional declared
/// `cname_bailiwick` suffixes, for F-07 bailiwick-derivation tests that
/// must not share the default `config()` allowlist.
fn bailiwick_config(entry: &str, suffixes: &[&str]) -> Config {
    let mut doc = format!(
        "listen = \"0.0.0.0:8080\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = {{ action = \"notify\", scope = \"connection\" }}\nhost_not_allowlisted = {{ action = \"block\", scope = \"all\" }}\ntls_profile = {{ action = \"block\", scope = \"all\" }}\nech = {{ action = \"block\", scope = \"connection\" }}\n[allowed_fqdn.\"{entry}:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\"\n"
    );
    if !suffixes.is_empty() {
        let list = suffixes
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(doc, "cname_bailiwick = [{list}]").expect("write into String");
    }
    parse_config_document(&doc).expect("valid config")
}

/// A config with multiple allowlist entries, each with an explicit port and
/// optional declared `cname_bailiwick` suffixes, for F-07 per-entry
/// bailiwick tests.
fn bailiwick_config_multi(entries: &[(&str, &str, &[&str])]) -> Config {
    let mut doc = "listen = \"0.0.0.0:8080\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = { action = \"notify\", scope = \"connection\" }\nhost_not_allowlisted = { action = \"block\", scope = \"all\" }\ntls_profile = { action = \"block\", scope = \"all\" }\nech = { action = \"block\", scope = \"connection\" }\n"
            .to_string();
    for (entry, port, suffixes) in entries {
        writeln!(
                doc,
                "[allowed_fqdn.\"{entry}:{port}\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\""
            )
            .expect("write into String");
        if !suffixes.is_empty() {
            let list = suffixes
                .iter()
                .map(|s| format!("\"{s}\""))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(doc, "cname_bailiwick = [{list}]").expect("write into String");
        }
    }
    parse_config_document(&doc).expect("valid config")
}

fn fqdn_in(cfg: &Config, name: &str) -> Fqdn {
    cfg.allowlist()
        .iter()
        .find(|f| f.as_str() == name)
        .expect("allowlisted")
        .clone()
}

fn parse_with_zones(
    cfg: &Config,
    name: &str,
    family: Family,
    tid: u16,
    msg: &[u8],
) -> Result<ExchangeOutcome, DnsError> {
    let mut ws = ResponseWorkspace::default();
    let zones = BailiwickZones::from_allowlist(cfg.allowlist(), cfg.cname_bailiwick())
        .expect("validated config keeps suffix count within ALLOWLIST_MAX");
    parse_response(&mut ws, &zones, &fqdn_in(cfg, name), family, tid, msg)
}

fn parse_with_flag(
    name: &str,
    family: Family,
    tid: u16,
    msg: &[u8],
) -> (Result<ExchangeOutcome, DnsError>, bool) {
    let mut ws = ResponseWorkspace::default();
    let zones = BailiwickZones::from_allowlist(config().allowlist(), config().cname_bailiwick())
        .expect("validated config keeps suffix count within ALLOWLIST_MAX");
    let outcome = parse_response(&mut ws, &zones, &fqdn(name), family, tid, msg);
    (outcome, ws.extreme_ttl())
}

fn parse_response_flagged(
    ws: &mut ResponseWorkspace,
    name: &str,
    family: Family,
    tid: u16,
    msg: &[u8],
) -> Result<ExchangeOutcome, DnsError> {
    let zones = BailiwickZones::from_allowlist(config().allowlist(), config().cname_bailiwick())
        .expect("validated config keeps suffix count within ALLOWLIST_MAX");
    parse_response(ws, &zones, &fqdn(name), family, tid, msg)
}

fn parse_reply_into(
    ws: &mut ResponseWorkspace,
    name: &str,
    family: Family,
    tid: u16,
    msg: &[u8],
) -> Result<ParsedReply, DnsError> {
    let zones = BailiwickZones::from_allowlist(config().allowlist(), config().cname_bailiwick())
        .expect("validated config keeps suffix count within ALLOWLIST_MAX");
    ParsedReply::parse_reply(ws, &zones, &fqdn(name), family, tid, msg)
}

fn positive_freshness_deadline(outcome: &ExchangeOutcome, receipt: u64) -> (u64, u64) {
    let mut cache = Cache::new(2).expect("cache");
    let mut schedules = Schedules::new(2).expect("schedules");
    let index = cache.name_index(0).expect("index");
    let generation = cache.entry(index, Family::A).expect("entry").generation();
    apply_outcome(
        &mut cache,
        &mut schedules,
        0,
        generation,
        receipt,
        receipt,
        outcome,
    )
    .expect("apply");
    let entry = cache.entry(index, Family::A).expect("entry");
    let (freshness, retirement) = entry.deadlines();
    (
        freshness.expect("freshness deadline"),
        retirement.expect("retirement deadline"),
    )
}

mod positive {
    use super::*;

    #[test]
    fn parses_direct_a_positive() {
        let msg = direct_a("sub.example.org", 0x1234, [93, 184, 216, 34], 120);
        let out = parse_response_ws("sub.example.org", Family::A, 0x1234, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::Positive {
                family: Family::A,
                bindings: BindingList::from_slice(&[NumericAddr::V4(Ipv4Addr::new(
                    93, 184, 216, 34
                ))])
                .expect("bindings"),
                ttl: 120,
            }
        );
    }

    #[test]
    fn parses_direct_a_with_compressed_owner() {
        let mut msg = header(0x1234, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&[0xc0, 0x0c]);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&60u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[140, 82, 121, 5]);
        let out = parse_response_ws("sub.example.org", Family::A, 0x1234, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(140, 82, 121, 5))]
                );
                assert_eq!(ttl, 60);
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn cname_chain_positive() {
        let mut msg = header(9, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&a_record("a.sub.example.org", [203, 0, 113, 7], 40));
        let out = parse_response_ws("sub.example.org", Family::A, 9, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
                );
                assert_eq!(ttl, 40, "earliest supporting TTL across chain");
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }
}

mod validation {
    use super::*;

    #[test]
    fn rejects_tid_mismatch() {
        let msg = direct_a("sub.example.org", 0x1234, [1, 1, 1, 1], 60);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0xbeef, &msg),
            Err(DnsError::BadTid {
                expected: 0xbeef,
                got: 0x1234
            })
        );
    }

    #[test]
    fn rejects_question_mismatch() {
        let mut msg = header(7, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("other.test"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("other.test", [1, 2, 3, 4], 60));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 7, &msg),
            Err(DnsError::QuestionMismatch)
        );
    }

    #[test]
    fn rejects_truncated_flag() {
        let mut msg = header(32, true, 0, 1, 0, 0, 0);
        msg[2] |= 0x02; // flags bit 9 (0x0200): TC
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 32, &msg),
            Err(DnsError::Truncated)
        );
    }

    #[test]
    fn rejects_bad_opcode() {
        let mut msg = header(33, true, 0, 1, 0, 0, 0);
        msg[2] |= 0x08; // opcode 1 (0x0800)
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 33, &msg),
            Err(DnsError::BadOpcode { got: 1 })
        );
    }

    #[test]
    fn rejects_question_count_zero() {
        let msg = header(34, true, 0, 0, 0, 0, 0);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 34, &msg),
            Err(DnsError::QuestionCount { got: 0 })
        );
    }

    #[test]
    fn rejects_question_count_two() {
        let msg = header(35, true, 0, 2, 0, 0, 0);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 35, &msg),
            Err(DnsError::QuestionCount { got: 2 })
        );
    }

    #[test]
    fn rejects_bad_class_in_answer() {
        let mut msg = header(36, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&raw_record("sub.example.org", 1, 2, 60, &[1, 2, 3, 4]));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 36, &msg),
            Err(DnsError::BadClass { got: 2 })
        );
    }
}

mod bailiwick_cname {
    use super::*;

    #[test]
    fn rejects_cname_loop() {
        let mut msg = header(10, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 100));
        msg.extend_from_slice(&cname_record("a.sub.example.org", "sub.example.org", 100));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 10, &msg),
            Err(DnsError::CnameLoop)
        );
    }

    #[test]
    fn rejects_cross_zone_cname_target() {
        let mut msg = header(0x1260, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "edge.test", 200));
        msg.extend_from_slice(&a_record("edge.test", [203, 0, 113, 7], 40));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x1260, &msg),
            Err(DnsError::BailiwickViolation)
        );
    }

    #[test]
    fn rejects_chain_with_foreign_zone_link() {
        let mut msg = header(0x1261, true, 0, 1, 3, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&cname_record("a.sub.example.org", "evil.test", 200));
        msg.extend_from_slice(&a_record("evil.test", [203, 0, 113, 7], 40));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x1261, &msg),
            Err(DnsError::BailiwickViolation)
        );
    }

    #[test]
    fn accepts_same_zone_cname() {
        let mut msg = header(0x1262, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&a_record("a.sub.example.org", [203, 0, 113, 7], 40));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1262, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
                );
                assert_eq!(ttl, 40);
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn rejects_apex_allowlist_subdomain_target_without_declared_suffix() {
        let mut msg = header(0x1263, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "deep.other.test", 200));
        msg.extend_from_slice(&a_record("deep.other.test", [203, 0, 113, 7], 40));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x1263, &msg),
            Err(DnsError::BailiwickViolation)
        );
    }

    #[test]
    fn rejects_public_suffix_cname_target() {
        let cfg = bailiwick_config("example.co.uk", &[]);
        let mut msg = header(0x1302, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("example.co.uk"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("example.co.uk", "cdn.co.uk", 200));
        msg.extend_from_slice(&a_record("cdn.co.uk", [203, 0, 113, 7], 40));
        assert_eq!(
            parse_with_zones(&cfg, "example.co.uk", Family::A, 0x1302, &msg),
            Err(DnsError::BailiwickViolation)
        );
    }

    #[test]
    fn rejects_shared_tenant_cname_target() {
        let cfg = bailiwick_config("foo.github.io", &[]);
        let mut msg = header(0x1303, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("foo.github.io"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("foo.github.io", "bar.github.io", 200));
        msg.extend_from_slice(&a_record("bar.github.io", [203, 0, 113, 7], 40));
        assert_eq!(
            parse_with_zones(&cfg, "foo.github.io", Family::A, 0x1303, &msg),
            Err(DnsError::BailiwickViolation)
        );
    }

    #[test]
    fn accepts_self_zone_subdomain_cname_target() {
        let cfg = bailiwick_config("sub.example.org", &[]);
        let mut msg = header(0x1304, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&a_record("a.sub.example.org", [203, 0, 113, 7], 40));
        let out =
            parse_with_zones(&cfg, "sub.example.org", Family::A, 0x1304, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
                );
                assert_eq!(ttl, 40);
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn rejects_sibling_zone_cname_target() {
        let cfg = bailiwick_config("sub.example.org", &[]);
        let mut msg = header(0x1305, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "edge.example.org", 200));
        msg.extend_from_slice(&a_record("edge.example.org", [203, 0, 113, 7], 40));
        assert_eq!(
            parse_with_zones(&cfg, "sub.example.org", Family::A, 0x1305, &msg),
            Err(DnsError::BailiwickViolation)
        );
    }

    #[test]
    fn accepts_declared_suffix_cname_target() {
        let cfg = bailiwick_config("sub.example.org", &["example.org"]);
        let mut msg = header(0x1306, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "edge.example.org", 200));
        msg.extend_from_slice(&a_record("edge.example.org", [203, 0, 113, 7], 40));
        let out =
            parse_with_zones(&cfg, "sub.example.org", Family::A, 0x1306, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
                );
                assert_eq!(ttl, 40);
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn covers_label_boundary_union() {
        let cfg = bailiwick_config("sub.example.org", &["example.org"]);
        let zones = BailiwickZones::from_allowlist(cfg.allowlist(), cfg.cname_bailiwick())
            .expect("validated config keeps suffix count within ALLOWLIST_MAX");
        let root = DnsName::from_exact(b"sub.example.org");
        for covered in ["edge.example.org", "a.example.org", "example.org"] {
            assert!(
                zones.covers_for(root.as_slice(), covered.as_bytes()),
                "{covered} must be covered by the self-zone or declared suffix"
            );
        }
        for uncovered in ["badexample.org", "notexample.org"] {
            assert!(
                !zones.covers_for(root.as_slice(), uncovered.as_bytes()),
                "{uncovered} must not be covered across a label boundary"
            );
        }
    }

    /// Drives the fixed suffix-slot write past `ALLOWLIST_MAX` with input that
    /// bypasses config validation (a hand-built parallel suffix list), proving
    /// the write is fail-stop and typed rather than an out-of-bounds panic.
    #[test]
    fn from_allowlist_fails_stop_on_suffix_slot_overflow() {
        let mut doc = "listen = \"0.0.0.0:8080\"\nstartup_unresolved_allowance = 0\nresolver = [\"1.1.1.1\"]\n[any_illegal]\nconnect_parse = { action = \"notify\", scope = \"connection\" }\nhost_not_allowlisted = { action = \"block\", scope = \"all\" }\ntls_profile = { action = \"block\", scope = \"all\" }\nech = { action = \"block\", scope = \"connection\" }\n"
            .to_string();
        for i in 0..ALLOWLIST_MAX {
            writeln!(
                doc,
                "[allowed_fqdn.\"host{i}.example.com:443\"]\nearly_data = {{ action = \"notify\", scope = \"connection\" }}\nja4 = {{ action = \"notify\", scope = \"connection\" }}\ndns_assurance = \"resolver_trusted\""
            )
            .expect("write into String");
        }
        let cfg = parse_config_document(&doc).expect("valid config");
        let suffixes: Vec<Vec<String>> = (0..ALLOWLIST_MAX)
            .map(|i| vec![format!("s{i}a.example.net"), format!("s{i}b.example.net")])
            .collect();
        let err = BailiwickZones::from_allowlist(cfg.allowlist(), &suffixes)
            .expect_err("suffix slot overflow must be a typed error");
        assert!(
            matches!(
                err,
                DnsError::BailiwickSuffixOverflow { got, max }
                    if got == ALLOWLIST_MAX + 1 && max == ALLOWLIST_MAX
            ),
            "expected BailiwickSuffixOverflow {{ got: {}, max: {} }}, got {err:?}",
            ALLOWLIST_MAX + 1,
            ALLOWLIST_MAX
        );
    }

    #[test]
    fn rejects_cross_allowlist_cname_without_declared_suffix() {
        let cfg =
            bailiwick_config_multi(&[("foo.github.io", "443", &[]), ("bar.github.io", "443", &[])]);
        let mut msg = header(0x1401, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("foo.github.io"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("foo.github.io", "bar.github.io", 200));
        msg.extend_from_slice(&a_record("bar.github.io", [203, 0, 113, 7], 40));
        assert_eq!(
            parse_with_zones(&cfg, "foo.github.io", Family::A, 0x1401, &msg),
            Err(DnsError::BailiwickViolation)
        );
    }

    #[test]
    fn accepts_cross_allowlist_cname_with_declared_suffix() {
        let cfg = bailiwick_config_multi(&[
            ("foo.github.io", "443", &["bar.github.io"]),
            ("bar.github.io", "443", &[]),
        ]);
        let mut msg = header(0x1402, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("foo.github.io"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("foo.github.io", "bar.github.io", 200));
        msg.extend_from_slice(&a_record("bar.github.io", [203, 0, 113, 7], 40));
        let out = parse_with_zones(&cfg, "foo.github.io", Family::A, 0x1402, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
                );
                assert_eq!(ttl, 40);
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn rejects_cross_allowlist_sibling_without_declared_suffix() {
        let cfg = bailiwick_config_multi(&[
            ("sub.example.org", "443", &[]),
            ("edge.example.org", "443", &[]),
        ]);
        let mut msg = header(0x1403, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "edge.example.org", 200));
        msg.extend_from_slice(&a_record("edge.example.org", [203, 0, 113, 7], 40));
        assert_eq!(
            parse_with_zones(&cfg, "sub.example.org", Family::A, 0x1403, &msg),
            Err(DnsError::BailiwickViolation)
        );
    }

    #[test]
    fn accepts_cross_allowlist_sibling_with_declared_suffix() {
        let cfg = bailiwick_config_multi(&[
            ("sub.example.org", "443", &["example.org"]),
            ("edge.example.org", "443", &[]),
        ]);
        let mut msg = header(0x1404, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "edge.example.org", 200));
        msg.extend_from_slice(&a_record("edge.example.org", [203, 0, 113, 7], 40));
        let out =
            parse_with_zones(&cfg, "sub.example.org", Family::A, 0x1404, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
                );
                assert_eq!(ttl, 40);
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn declared_suffix_does_not_widen_non_declaring_root() {
        let cfg = bailiwick_config_multi(&[
            ("foo.github.io", "443", &["edge.github.io"]),
            ("bar.github.io", "443", &[]),
        ]);
        let mut msg = header(0x1405, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("bar.github.io"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("bar.github.io", "edge.github.io", 200));
        msg.extend_from_slice(&a_record("edge.github.io", [203, 0, 113, 7], 40));
        assert_eq!(
            parse_with_zones(&cfg, "bar.github.io", Family::A, 0x1405, &msg),
            Err(DnsError::BailiwickViolation)
        );
    }

    #[test]
    fn cname_loop_within_self_zone_still_rejected() {
        let cfg = bailiwick_config("sub.example.org", &[]);
        let mut msg = header(0x1307, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 100));
        msg.extend_from_slice(&cname_record("a.sub.example.org", "sub.example.org", 100));
        assert_eq!(
            parse_with_zones(&cfg, "sub.example.org", Family::A, 0x1307, &msg),
            Err(DnsError::CnameLoop)
        );
    }
}

mod ttl_flags {
    use super::*;

    #[test]
    fn extreme_ttl_accepted_positive_flags() {
        let msg = direct_a("sub.example.org", 0x1300, [1, 2, 3, 4], 400_000);
        let (outcome, flag) = parse_with_flag("sub.example.org", Family::A, 0x1300, &msg);
        assert!(
            outcome.is_ok(),
            "a high-TTL positive still validates: {outcome:?}"
        );
        assert!(flag, "a TTL above the extreme threshold flags the exchange");
    }

    #[test]
    fn wrong_family_high_ttl_flags() {
        let mut msg = header(0x1301, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&28u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [1, 2, 3, 4], 400_000));
        let (_, flag) = parse_with_flag("sub.example.org", Family::Aaaa, 0x1301, &msg);
        assert!(
            flag,
            "a wrong-family high-TTL record is still inspected and flags the exchange"
        );
    }

    #[test]
    fn normal_ttl_does_not_flag() {
        let msg = direct_a("sub.example.org", 0x1302, [1, 2, 3, 4], 120);
        let (outcome, flag) = parse_with_flag("sub.example.org", Family::A, 0x1302, &msg);
        assert!(outcome.is_ok());
        assert!(!flag, "a bounded TTL never flags the exchange");
    }

    #[test]
    fn extreme_ttl_at_threshold_does_not_flag() {
        let msg = direct_a(
            "sub.example.org",
            0x1303,
            [1, 2, 3, 4],
            EXTREME_TTL_THRESHOLD,
        );
        let (_, flag) = parse_with_flag("sub.example.org", Family::A, 0x1303, &msg);
        assert!(!flag, "exactly the threshold is not extreme");
    }
}

mod workspace {
    use super::*;

    #[test]
    fn wire_parser_reused_workspace_extreme_flag_survives_late_error_then_clears() {
        let mut ws = ResponseWorkspace::default();
        let high = direct_a("sub.example.org", 0x1320, [1, 2, 3, 4], 400_000);
        assert!(
            parse_response_flagged(&mut ws, "sub.example.org", Family::A, 0x1320, &high).is_ok()
        );
        assert!(ws.extreme_ttl(), "a high-TTL success flags on first use");
        let mut malformed = header(0x1321, true, 0, 1, 2, 0, 0);
        malformed.extend_from_slice(&qname_bytes("sub.example.org"));
        malformed.extend_from_slice(&1u16.to_be_bytes());
        malformed.extend_from_slice(&1u16.to_be_bytes());
        malformed.extend_from_slice(&a_record("sub.example.org", [1, 2, 3, 4], 400_000));
        let mut truncated = qname_bytes("sub.example.org");
        truncated.extend_from_slice(&1u16.to_be_bytes());
        truncated.extend_from_slice(&1u16.to_be_bytes());
        truncated.extend_from_slice(&60u32.to_be_bytes());
        truncated.extend_from_slice(&4u16.to_be_bytes());
        truncated.extend_from_slice(&[9, 9]);
        malformed.extend_from_slice(&truncated);
        assert!(
            parse_response_flagged(&mut ws, "sub.example.org", Family::A, 0x1321, &malformed)
                .is_err()
        );
        assert!(
            ws.extreme_ttl(),
            "an error after a high-TTL record leaves that parse's flag set"
        );
        let normal = direct_a("sub.example.org", 0x1322, [9, 9, 9, 9], 120);
        assert!(
            parse_response_flagged(&mut ws, "sub.example.org", Family::A, 0x1322, &normal).is_ok()
        );
        assert!(
            !ws.extreme_ttl(),
            "the flag describes the most recent parse only"
        );
    }

    #[test]
    fn wire_parser_oversized_reply_error_retains_prior_extreme_flag() {
        let mut ws = ResponseWorkspace::default();
        let high = direct_a("sub.example.org", 0x1323, [1, 2, 3, 4], 400_000);
        assert!(
            parse_response_flagged(&mut ws, "sub.example.org", Family::A, 0x1323, &high).is_ok()
        );
        assert!(ws.extreme_ttl());
        let oversized = vec![0u8; DNS_MSG_LIMIT + 1];
        assert!(matches!(
            parse_response_flagged(&mut ws, "sub.example.org", Family::A, 0x1324, &oversized),
            Err(DnsError::MessageTooLong)
        ));
        assert!(
            ws.extreme_ttl(),
            "an overlong parse errors before the per-parse flag reset and keeps the prior flag"
        );
    }

    #[test]
    fn parse_reply_binds_its_own_flag_and_payload_across_workspace_reuse() {
        let mut ws = ResponseWorkspace::default();
        let high = direct_a("sub.example.org", 0x1330, [1, 2, 3, 4], 400_000);
        let high_reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x1330, &high)
            .expect("high reply");
        assert!(high_reply.extreme_ttl());
        let normal = direct_a("sub.example.org", 0x1331, [9, 9, 9, 9], 120);
        let normal_reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x1331, &normal)
            .expect("normal reply");
        assert!(!normal_reply.extreme_ttl());
        assert!(
            high_reply.extreme_ttl(),
            "an owned reply keeps its own parse's flag after the workspace is reused"
        );
        match (&high_reply.outcome, &normal_reply.outcome) {
            (
                ExchangeOutcome::Positive {
                    family: hf,
                    bindings: hb,
                    ttl: ht,
                },
                ExchangeOutcome::Positive {
                    family: nf,
                    bindings: nb,
                    ttl: nt,
                },
            ) => {
                assert_eq!(*hf, Family::A);
                assert_eq!(*ht, 400_000);
                assert_eq!(hb.as_slice(), &[NumericAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
                assert_eq!(*nf, Family::A);
                assert_eq!(*nt, 120);
                assert_eq!(nb.as_slice(), &[NumericAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);
            }
            other => panic!("expected positives, got {other:?}"),
        }
        let mut nxdomain = header(0x1332, true, 3, 1, 0, 1, 0);
        nxdomain.extend_from_slice(&qname_bytes("sub.example.org"));
        nxdomain.extend_from_slice(&1u16.to_be_bytes());
        nxdomain.extend_from_slice(&1u16.to_be_bytes());
        nxdomain.extend_from_slice(&root_soa_record(300, 60));
        let negative = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x1332, &nxdomain)
            .expect("SOA-bearing NXDOMAIN");
        assert!(matches!(
            negative.outcome,
            ExchangeOutcome::NxDomain { soa: Some(_) }
        ));
        let mut empty = header(0x1333, true, 0, 1, 0, 0, 0);
        empty.extend_from_slice(&qname_bytes("sub.example.org"));
        empty.extend_from_slice(&1u16.to_be_bytes());
        empty.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x1333, &empty)
                .map(|reply| reply.outcome),
            Err(DnsError::EmptyNoerrorWithoutSoa),
            "a stale SOA must not make a following SOA-less empty NOERROR look like NODATA"
        );
    }

    #[test]
    fn parse_reply_err_carries_no_success_value_and_retains_the_flag() {
        let mut ws = ResponseWorkspace::default();
        let high = direct_a("sub.example.org", 0x1340, [1, 2, 3, 4], 400_000);
        let high_reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x1340, &high)
            .expect("high reply");
        assert!(high_reply.extreme_ttl());
        let oversized = vec![0u8; DNS_MSG_LIMIT + 1];
        assert!(matches!(
            parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x1341, &oversized),
            Err(DnsError::MessageTooLong)
        ));
        assert!(
            ws.extreme_ttl(),
            "an overlong parse error is pre-reset and can construct no reply value"
        );
        assert!(high_reply.extreme_ttl());
    }

    #[test]
    fn observe_carries_kind_and_extreme_from_the_same_wire_reply() {
        let mut ws = ResponseWorkspace::default();
        let high = direct_a("sub.example.org", 0x1350, [1, 2, 3, 4], 400_000);
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x1350, &high)
            .expect("high reply");
        let observed = reply.observe();
        let (kind, extreme, _raw_ad_fact) = observed.probe_facts();
        assert_eq!(kind, PublishedKind::ResolvedPositive);
        assert!(
            extreme,
            "the observed view carries the extreme flag from its reply: the fixture's \
             answer TTL is 400_000, above EXTREME_TTL_THRESHOLD"
        );

        // A validated NXDOMAIN with a 300-second SOA leaves the TTL well under
        // the extreme threshold, so the same view reports the Negative window
        // kind with the flag clear.
        let mut nxdomain = header(0x1351, true, 3, 1, 0, 1, 0);
        nxdomain.extend_from_slice(&qname_bytes("sub.example.org"));
        nxdomain.extend_from_slice(&1u16.to_be_bytes());
        nxdomain.extend_from_slice(&1u16.to_be_bytes());
        nxdomain.extend_from_slice(&root_soa_record(300, 60));
        let negative = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x1351, &nxdomain)
            .expect("NXDOMAIN reply");
        let (negative_kind, negative_extreme, _raw_ad_fact) = negative.observe().probe_facts();
        assert_eq!(
            negative_kind,
            PublishedKind::Negative,
            "a validated negative publishes as the Negative window kind"
        );
        assert!(
            !negative_extreme,
            "a 300-second negative carries no extreme-TTL flag"
        );
    }

    #[test]
    fn parsed_reply_layout_is_bounded_by_the_outcome_plus_alignment() {
        println!(
            "parsed_reply_layout size_reply={} align_reply={} size_outcome={} align_outcome={} size_observed={} align_observed={}",
            std::mem::size_of::<ParsedReply>(),
            std::mem::align_of::<ParsedReply>(),
            std::mem::size_of::<ExchangeOutcome>(),
            std::mem::align_of::<ExchangeOutcome>(),
            std::mem::size_of::<ObservedReply<'_>>(),
            std::mem::align_of::<ObservedReply<'_>>(),
        );
        assert!(
            std::mem::size_of::<ParsedReply>()
                <= std::mem::size_of::<ExchangeOutcome>() + std::mem::align_of::<ExchangeOutcome>(),
            "the owned reply must stay within one outcome plus one alignment unit"
        );
        assert!(
            std::mem::size_of::<ObservedReply<'_>>() <= 16,
            "the borrowed observed view stays within the two-pointer budget: {} bytes",
            std::mem::size_of::<ObservedReply<'_>>()
        );
    }
}

mod query_wire {
    use super::*;

    #[test]
    fn query_sets_recursion_auth_flag_and_clear_checking_with_single_question() {
        let mut buf = [0u8; 64];
        let name = fqdn("sub.example.org");
        let len = build_query(&name, Family::A, 0x2001, &mut buf).expect("query fits");
        assert_eq!(len, HEADER_LEN + qname_bytes("sub.example.org").len() + 4);
        assert_eq!(buf[2], 0x01, "RD=1 requested");
        assert_eq!(buf[3], 0x20, "AD=1 requested with CD=0 and no error bits");
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 1, "single question");
        assert_eq!(
            u16::from_be_bytes([buf[6], buf[7]]),
            0,
            "no answers requested"
        );
        assert_eq!(
            u16::from_be_bytes([buf[8], buf[9]]),
            0,
            "no authority records"
        );
        assert_eq!(
            u16::from_be_bytes([buf[10], buf[11]]),
            0,
            "no additional section carries no OPT record, so DO/EDNS is never requested"
        );
    }
}

mod raw_ad_fact {
    use super::*;

    fn ad_toggled(tid: u16, ad: bool) -> Vec<u8> {
        let mut m = direct_a("sub.example.org", tid, [1, 2, 3, 4], 120);
        if ad {
            m[3] |= 0x20;
        }
        m
    }

    #[test]
    fn validated_ad1_reply_retains_raw_ad_fact() {
        let mut ws = ResponseWorkspace::default();
        let reply = parse_reply_into(
            &mut ws,
            "sub.example.org",
            Family::A,
            0x3001,
            &ad_toggled(0x3001, true),
        )
        .expect("validated AD1 reply");
        assert!(
            reply.raw_ad_fact(),
            "a validated reply asserting AD=1 keeps the raw fact"
        );
        assert!(
            reply.observe().probe_facts().2,
            "the observed view carries the same raw fact"
        );
    }

    #[test]
    fn validated_ad0_reply_retains_raw_zero_ad_fact() {
        let mut ws = ResponseWorkspace::default();
        let reply = parse_reply_into(
            &mut ws,
            "sub.example.org",
            Family::A,
            0x3002,
            &ad_toggled(0x3002, false),
        )
        .expect("validated AD0 reply");
        assert!(
            !reply.raw_ad_fact(),
            "a validated reply without AD keeps the raw zero fact"
        );
        assert!(!reply.observe().probe_facts().2);
    }

    #[test]
    fn ad_facts_stay_independent_across_workspace_reuse() {
        let mut ws = ResponseWorkspace::default();
        let ad1 = parse_reply_into(
            &mut ws,
            "sub.example.org",
            Family::A,
            0x3003,
            &ad_toggled(0x3003, true),
        )
        .expect("AD1 reply");
        let ad0 = parse_reply_into(
            &mut ws,
            "sub.example.org",
            Family::A,
            0x3004,
            &ad_toggled(0x3004, false),
        )
        .expect("AD0 reply");
        assert!(ad1.raw_ad_fact());
        assert!(
            !ad0.raw_ad_fact(),
            "an owned reply keeps its own parse's AD fact after the workspace is reused"
        );
        let (kind1, extreme1, ad1_fact) = ad1.observe().probe_facts();
        let (kind0, extreme0, ad0_fact) = ad0.observe().probe_facts();
        assert_eq!(
            kind1, kind0,
            "the raw AD bit never changes the published-kind classification"
        );
        assert_eq!(extreme1, extreme0);
        assert!(ad1_fact);
        assert!(!ad0_fact);
    }

    #[test]
    fn malformed_mismatched_and_incomplete_replies_never_yield_an_ad_fact() {
        let mut ws = ResponseWorkspace::default();
        let mut bad_tid = ad_toggled(0x3010, true);
        bad_tid[0] = 0x55;
        assert!(
            matches!(
                parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x3010, &bad_tid),
                Err(DnsError::BadTid { .. })
            ),
            "a transaction-id mismatch never constructs a validated-reply wrapper"
        );
        let wrong_question = direct_a("other.example.org", 0x3011, [1, 2, 3, 4], 120);
        assert!(
            matches!(
                parse_reply_into(
                    &mut ws,
                    "sub.example.org",
                    Family::A,
                    0x3011,
                    &wrong_question
                ),
                Err(DnsError::QuestionMismatch)
            ),
            "a question mismatch never constructs a validated-reply wrapper"
        );
        let mut truncated = direct_a("sub.example.org", 0x3012, [1, 2, 3, 4], 120);
        truncated[2] |= 0x02;
        assert!(
            matches!(
                parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x3012, &truncated),
                Err(DnsError::Truncated)
            ),
            "a truncated reply never constructs a validated-reply wrapper"
        );
        let mut trailing = ad_toggled(0x3013, true);
        trailing.push(0);
        assert!(
            matches!(
                parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x3013, &trailing),
                Err(DnsError::TrailingBytes)
            ),
            "a malformed frame with trailing bytes never constructs a validated-reply wrapper"
        );
    }

    #[test]
    fn plain_ad1_is_a_raw_observation_that_never_changes_apply_authority() {
        for ad in [true, false] {
            let mut ws = ResponseWorkspace::default();
            let reply = parse_reply_into(
                &mut ws,
                "sub.example.org",
                Family::A,
                0x3020,
                &ad_toggled(0x3020, ad),
            )
            .expect("validated reply");
            let observed = reply.observe();
            let (kind, _extreme, fact) = observed.probe_facts();
            assert_eq!(fact, ad);
            assert_eq!(kind, PublishedKind::ResolvedPositive);
            let mut cache = Cache::new(2).expect("cache");
            let mut schedules = Schedules::new(2).expect("schedules");
            let name = cache.name_index(0).expect("index");
            let generation = cache.entry(name, Family::A).expect("entry").generation();
            let (applied_kind, applied_extreme, _incidents) = observed
                .apply(
                    &mut cache,
                    &mut schedules,
                    crate::dns::publication::ApplyContext {
                        index: 0,
                        generation,
                        receipt: 1000,
                        now: 1000,
                        query_family: None,
                        other_generation: None,
                    },
                    ApplyOrigin {
                        source: ResolverSource::UNKNOWN,
                        query_floor: 1000,
                        origin_authenticated: false,
                        origin_policy: RecursionPolicy::Undeclared,
                    },
                )
                .expect("apply");
            assert_eq!(applied_kind, PublishedKind::ResolvedPositive);
            assert!(!applied_extreme);
            let entry = cache.entry(name, Family::A).expect("entry");
            assert_eq!(entry.deadlines(), (Some(1120), Some(1120 + 259_200)));
            let evidence = entry
                .evidence()
                .expect("plain positive binds raw reply evidence");
            assert!(
                !evidence.origin_authenticated(),
                "a plain (non-TLS) positive stays Trusted, never silently authenticated"
            );
            assert_eq!(
                evidence.raw_ad(),
                ad,
                "the raw AD fact from the same reply is retained independently of authority"
            );
        }
    }
}

mod supporting_ttl {
    use super::*;

    #[test]
    fn positive_cap_is_min_across_cname_and_address_ttls() {
        for (cname_ttl, addr_ttl, expected) in [(200u32, 120u32, 120u32), (30u32, 200u32, 30u32)] {
            let mut ws = ResponseWorkspace::default();
            let mut msg = header(0x4001, true, 0, 1, 2, 0, 0);
            msg.extend_from_slice(&qname_bytes("sub.example.org"));
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&cname_record(
                "sub.example.org",
                "a.sub.example.org",
                cname_ttl,
            ));
            msg.extend_from_slice(&a_record("a.sub.example.org", [203, 0, 113, 7], addr_ttl));
            let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4001, &msg)
                .expect("validated positive");
            assert_eq!(
                reply.supporting_ttl_cap(),
                Some(expected),
                "positive cap keeps the conservative TTL minimum, whichever link is smallest"
            );
        }
    }

    #[test]
    fn positive_cap_preserves_zero_ttl() {
        let mut ws = ResponseWorkspace::default();
        let msg = direct_a("sub.example.org", 0x4002, [1, 2, 3, 4], 0);
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4002, &msg)
            .expect("validated positive");
        assert_eq!(
            reply.supporting_ttl_cap(),
            Some(0),
            "a zero TTL is preserved, never clamped or renewed"
        );
    }

    #[test]
    fn nodata_cap_minutes_negative_cname_and_soa_ttl_minimum() {
        let mut ws = ResponseWorkspace::default();
        let mut msg = header(0x4003, true, 0, 1, 1, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 40));
        msg.extend_from_slice(&root_soa_record(300, 60));
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4003, &msg)
            .expect("validated NODATA");
        assert_eq!(
            reply.supporting_ttl_cap(),
            Some(40),
            "negative cap keeps the CNAME TTL when it is the conservative minimum"
        );
    }

    #[test]
    fn nxdomain_cap_minutes_cname_soa_ttl_and_minimum() {
        for (cname_ttl, soa_ttl, minimum, expected) in [
            (None, 300, 60, 60),
            (Some(25), 300, 60, 25),
            (None, 30, 60, 30),
        ] {
            let mut ws = ResponseWorkspace::default();
            let mut msg = header(0x4004, true, 3, 1, u16::from(cname_ttl.is_some()), 1, 0);
            msg.extend_from_slice(&qname_bytes("sub.example.org"));
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            if let Some(ttl) = cname_ttl {
                msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", ttl));
            }
            msg.extend_from_slice(&root_soa_record(soa_ttl, minimum));
            let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4004, &msg)
                .expect("validated NXDOMAIN");
            assert_eq!(
                reply.supporting_ttl_cap(),
                Some(expected),
                "negative cap keeps whichever of the CNAME TTL, SOA TTL, and MINIMUM is smallest"
            );
        }
    }

    #[test]
    fn no_soa_negative_resets_prior_positive_cap_on_reused_workspace() {
        let mut ws = ResponseWorkspace::default();
        let positive = direct_a("sub.example.org", 0x4006, [1, 2, 3, 4], 120);
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4006, &positive)
            .expect("validated positive");
        assert_eq!(reply.supporting_ttl_cap(), Some(120));
        let mut msg = header(0x4007, true, 3, 1, 0, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4007, &msg)
            .expect("validated NXDOMAIN without SOA");
        assert_eq!(
            reply.supporting_ttl_cap(),
            None,
            "a reused workspace never leaks the prior positive cap into a no-SOA negative"
        );
    }

    #[test]
    fn positive_cap_preserves_max_u32_ttl_with_ad_and_extreme() {
        let mut ws = ResponseWorkspace::default();
        let mut msg = direct_a("sub.example.org", 0x4008, [203, 0, 113, 9], u32::MAX);
        msg[3] |= 0x20;
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4008, &msg)
            .expect("validated positive with the maximum wire TTL");
        assert_eq!(
            reply.supporting_ttl_cap(),
            Some(u32::MAX),
            "the maximum wire TTL is preserved exactly, never saturated nor confused with a sentinel"
        );
        assert!(
            reply.extreme_ttl(),
            "a u32::MAX TTL is extreme while still a distinct raw cap fact"
        );
        assert!(
            reply.raw_ad_fact(),
            "the raw AD bit coexists in the same owned reply with the extreme flag and the max cap"
        );
    }

    #[test]
    fn nxdomain_cap_preserves_some_zero_distinct_from_none() {
        let mut ws = ResponseWorkspace::default();
        let mut msg = header(0x4009, true, 3, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&root_soa_record(0, 60));
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4009, &msg)
            .expect("validated NXDOMAIN with a zero-TTL SOA");
        assert_eq!(
            reply.supporting_ttl_cap(),
            Some(0),
            "a negative with a covering zero-TTL SOA keeps Some(0), distinct from the unknown None"
        );
    }
}

mod negative_soa {
    use super::*;

    #[test]
    fn parses_nxdomain_with_soa() {
        let mut msg = header(11, true, 3, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        let out = parse_response_ws("sub.example.org", Family::A, 11, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::NxDomain {
                soa: Some(Soa::new(300, 60)),
            }
        );
    }

    #[test]
    fn parses_nodata_with_soa() {
        let mut msg = header(12, true, 0, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        let out = parse_response_ws("sub.example.org", Family::A, 12, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::NoData {
                family: Family::A,
                soa: Some(Soa::new(300, 60)),
            }
        );
    }

    #[test]
    fn soa_covers_root_owner_covers_every_terminal() {
        assert!(soa_covers(b"sub.example.org", b""));
        assert!(soa_covers(b"example.org", b""));
        assert!(soa_covers(b"", b""));
    }

    #[test]
    fn soa_covers_keeps_equal_owner_and_boundary_suffix() {
        assert!(soa_covers(b"example.org", b"example.org"));
        assert!(soa_covers(b"sub.example.org", b"example.org"));
        assert!(!soa_covers(b"sub.example.org", b"other.example.net"));
        assert!(!soa_covers(b"sub.example.org", b"ample.org"));
    }

    #[test]
    fn nodata_with_root_soa_covers_terminal() {
        let mut msg = header(0x1401, true, 0, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&root_soa_record(300, 60));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1401, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::NoData {
                family: Family::A,
                soa: Some(Soa::new(300, 60)),
            }
        );
    }

    #[test]
    fn nodata_through_cname_with_root_soa_covers_terminal() {
        let mut msg = header(0x1402, true, 0, 1, 1, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&root_soa_record(300, 60));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1402, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::NoData {
                family: Family::A,
                soa: Some(Soa::new(300, 60)),
            }
        );
    }

    #[test]
    fn nxdomain_with_root_soa_schedules_negative() {
        let mut msg = header(0x1403, true, 3, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&root_soa_record(300, 60));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1403, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::NxDomain {
                soa: Some(Soa::new(300, 60)),
            }
        );
    }

    #[test]
    fn empty_noerror_without_soa_is_not_nodata() {
        let mut msg = header(13, true, 0, 1, 0, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 13, &msg),
            Err(DnsError::EmptyNoerrorWithoutSoa)
        );
    }
}

mod authority_soa {
    use super::*;

    #[test]
    fn rejects_non_covering_soa() {
        let mut msg = header(15, true, 0, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("other.example.net", 300, 60));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 15, &msg),
            Err(DnsError::NonCoveringSoa)
        );
    }

    #[test]
    fn positive_accepts_non_covering_authority_soa() {
        let mut msg = header(0x1248, true, 0, 1, 1, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        msg.extend_from_slice(&soa_record("other.example.net", 300, 60));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1248, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
                assert_eq!(ttl, 120);
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn nodata_requires_authority_not_answer_soa() {
        let mut msg = header(26, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 26, &msg),
            Err(DnsError::EmptyNoerrorWithoutSoa)
        );
    }

    #[test]
    fn nxdomain_ignores_answer_soa_for_scheduling() {
        let mut msg = header(27, true, 3, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        let out = parse_response_ws("sub.example.org", Family::A, 27, &msg).expect("parse");
        assert_eq!(out, ExchangeOutcome::NxDomain { soa: None });
    }

    #[test]
    fn positive_ignores_unrelated_answer_soa() {
        let mut msg = header(28, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        let out = parse_response_ws("sub.example.org", Family::A, 28, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
                assert_eq!(ttl, 120);
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }
}

mod policy_rejects {
    use super::*;

    #[test]
    fn rejects_servfail_rcode() {
        let mut msg = header(14, true, 2, 1, 0, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 14, &msg),
            Err(DnsError::BadRcode { code: 2 })
        );
    }

    #[test]
    fn rejects_second_soa() {
        let mut msg = header(42, true, 0, 1, 0, 2, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 42, &msg),
            Err(DnsError::SoaCount { got: 2 })
        );
    }

    #[test]
    fn rejects_dname_in_answer() {
        let mut msg = header(43, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&raw_record("sub.example.org", 39, 1, 60, &[]));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 43, &msg),
            Err(DnsError::DnameUnsupported)
        );
    }

    #[test]
    fn rejects_formerr_notimp_refused_rcodes() {
        for code in [1u8, 4, 5] {
            let mut msg = header(u16::from(code), true, code, 1, 0, 0, 0);
            msg.extend_from_slice(&qname_bytes("sub.example.org"));
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            assert_eq!(
                parse_response_ws("sub.example.org", Family::A, u16::from(code), &msg),
                Err(DnsError::BadRcode { code })
            );
        }
    }
}

mod malformed_rdata {
    use super::*;

    #[test]
    fn rejects_trailing_bytes() {
        let mut msg = direct_a("sub.example.org", 16, [1, 1, 1, 1], 60);
        msg.push(0);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 16, &msg),
            Err(DnsError::TrailingBytes)
        );
    }

    #[test]
    fn rejects_bad_rdata_length() {
        let mut msg = header(17, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut rec = qname_bytes("sub.example.org");
        rec.extend_from_slice(&1u16.to_be_bytes());
        rec.extend_from_slice(&1u16.to_be_bytes());
        rec.extend_from_slice(&60u32.to_be_bytes());
        rec.extend_from_slice(&3u16.to_be_bytes());
        rec.extend_from_slice(&[1, 2, 3]);
        msg.extend_from_slice(&rec);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 17, &msg),
            Err(DnsError::BadRdataLength {
                ty: 1,
                got: 3,
                expected: 4
            })
        );
    }

    #[test]
    fn rejects_malformed_a_rdlen_in_authority() {
        let mut msg = header(0x1249, true, 0, 1, 1, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        msg.extend_from_slice(&raw_record("example.org", 1, 1, 60, &[1, 2, 3]));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x1249, &msg),
            Err(DnsError::BadRdataLength {
                ty: 1,
                got: 3,
                expected: 4
            })
        );
    }

    #[test]
    fn rejects_malformed_aaaa_rdlen_in_additional() {
        let mut msg = header(0x124a, true, 0, 1, 1, 0, 1);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        msg.extend_from_slice(&raw_record("example.org", 28, 1, 0, &[1u8; 4]));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x124a, &msg),
            Err(DnsError::BadRdataLength {
                ty: 28,
                got: 4,
                expected: 16
            })
        );
    }

    #[test]
    fn accepts_opt_record_in_additional() {
        let mut msg = header(0x124b, true, 0, 1, 1, 0, 1);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        msg.extend_from_slice(&raw_record("example.org", 41, 1, 0, &[0u8; 11]));
        let out = parse_response_ws("sub.example.org", Family::A, 0x124b, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn accepts_unknown_type_in_authority() {
        let mut msg = header(0x124c, true, 0, 1, 1, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        msg.extend_from_slice(&raw_record("example.org", 99, 1, 60, &[10, 11, 12, 13]));
        let out = parse_response_ws("sub.example.org", Family::A, 0x124c, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn rejects_soa_with_truncated_tail() {
        // the fixed 20-byte SOA tail (serial, refresh, retry,
        // expire, minimum) must follow the two names exactly; a truncated
        // tail is rejected as MalformedSoa rather than misread.
        let mut rdata = qname_bytes("ns1.example.org");
        rdata.extend_from_slice(&qname_bytes("hostmaster.example.org"));
        rdata.extend_from_slice(&[0u8; 19]);
        let mut msg = header(0x1254, true, 0, 1, 1, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        msg.extend_from_slice(&raw_record("example.org", 6, 1, 300, &rdata));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x1254, &msg),
            Err(DnsError::MalformedSoa)
        );
    }

    #[test]
    fn rejects_soa_with_name_overrunning_rdata() {
        // a name whose encoded form overruns the declared rdata
        // boundary is rejected as MalformedSoa (cumulative sub-component
        // bounds), even though the name bytes remain inside the message.
        let mut rdata = qname_bytes("ns1.example.org");
        rdata.extend_from_slice(&qname_bytes("hostmaster.example.org"));
        rdata.extend_from_slice(&[0u8; 20]);
        let declared = qname_bytes("ns1.example.org").len() + 20;
        let mut msg = header(0x1255, true, 0, 1, 1, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        msg.extend_from_slice(&qname_bytes("example.org"));
        msg.extend_from_slice(&6u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        msg.extend_from_slice(
            &u16::try_from(declared)
                .expect("declared rdlen fits u16")
                .to_be_bytes(),
        );
        msg.extend_from_slice(&rdata);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x1255, &msg),
            Err(DnsError::MalformedSoa)
        );
    }
}

mod cache_schedule {
    use super::*;

    #[test]
    fn apply_publishes_positive_to_cache_and_schedule() {
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let generation = cache.entry(name, Family::A).expect("entry").generation();
        let outcome = ExchangeOutcome::Positive {
            family: Family::A,
            bindings: BindingList::from_slice(&[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
                .expect("bindings"),
            ttl: 120,
        };
        apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            generation,
            1000,
            1000,
            &outcome,
        )
        .expect("apply");
        let entry = cache.entry(name, Family::A).expect("entry");
        assert_eq!(entry.deadlines(), (Some(1120), Some(1120 + 259_200)));
        assert_eq!(entry.state(1100), crate::dns::cache::EntryState::Fresh);
        let due = schedules
            .due_time(0, Family::A)
            .expect("due")
            .expect("some");
        assert_eq!(due, 1000 + 120, "normal refresh from receipt");
    }

    #[test]
    fn ineligible_only_positive_schedules_backoff_not_refresh() {
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let generation = cache.entry(name, Family::A).expect("entry").generation();
        let outcome = ExchangeOutcome::Positive {
            family: Family::A,
            bindings: BindingList::from_slice(&[NumericAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])
                .expect("bindings"),
            ttl: 120,
        };
        apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            generation,
            1000,
            1000,
            &outcome,
        )
        .expect("apply");
        let due = schedules
            .due_time(0, Family::A)
            .expect("due")
            .expect("scheduled");
        assert_eq!(
            due,
            1000 + 1,
            "ineligible-only positive advances the 1s retry backoff, not a normal refresh"
        );
    }

    #[test]
    fn apply_nxdomain_evicts_both_families() {
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let gen_a = cache.entry(name, Family::A).expect("entry").generation();
        let gen_aaaa = cache.entry(name, Family::Aaaa).expect("entry").generation();
        let outcome = ExchangeOutcome::NxDomain { soa: None };
        apply_outcome(&mut cache, &mut schedules, 0, gen_a, 1000, 1000, &outcome).expect("apply");
        assert!(cache.entry(name, Family::A).expect("entry").is_empty());
        assert!(cache.entry(name, Family::Aaaa).expect("entry").is_empty());
        assert_ne!(
            cache.entry(name, Family::Aaaa).expect("entry").generation(),
            gen_aaaa
        );
    }

    #[test]
    fn positive_schedule_overflow_after_stage_leaves_cache_untouched() {
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let generation = cache.entry(name, Family::A).expect("entry").generation();
        let before_due = schedules.due_time(0, Family::A).expect("due");
        let outcome = ExchangeOutcome::Positive {
            family: Family::A,
            bindings: BindingList::from_slice(&[NumericAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])
                .expect("bindings"),
            ttl: 120,
        };
        let err = apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            generation,
            1000,
            u64::MAX,
            &outcome,
        )
        .expect_err("schedule deadline overflow must refuse the whole outcome");
        assert!(
            matches!(err, DnsError::Cache(CacheError::DeadlineOverflow)),
            "expected DeadlineOverflow, got {err:?}"
        );
        assert_eq!(
            cache.entry(name, Family::A).expect("entry").generation(),
            generation,
            "cache must be untouched when the schedule refuses"
        );
        assert_eq!(
            schedules.due_time(0, Family::A).expect("due"),
            before_due,
            "schedule must be unchanged after its own refusal"
        );
    }

    #[test]
    fn nxdomain_schedule_overflow_after_evict_leaves_cache_untouched() {
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let a_generation = cache.entry(name, Family::A).expect("entry").generation();
        let aaaa_generation = cache.entry(name, Family::Aaaa).expect("entry").generation();
        apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            a_generation,
            1000,
            1000,
            &ExchangeOutcome::Positive {
                family: Family::A,
                bindings: BindingList::from_slice(&[NumericAddr::V4(Ipv4Addr::new(
                    93, 184, 216, 34,
                ))])
                .expect("bindings"),
                ttl: 120,
            },
        )
        .expect("seed an eligible positive for the A family");
        let seeded_generation = cache.entry(name, Family::A).expect("entry").generation();
        assert_ne!(
            seeded_generation, a_generation,
            "seed advanced the A generation"
        );
        let err = apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            seeded_generation,
            1000,
            u64::MAX,
            &ExchangeOutcome::NxDomain { soa: None },
        )
        .expect_err("nxdomain schedule deadline overflow must refuse the whole outcome");
        assert!(
            matches!(err, DnsError::Cache(CacheError::DeadlineOverflow)),
            "expected DeadlineOverflow, got {err:?}"
        );
        assert_eq!(
            cache.entry(name, Family::A).expect("entry").generation(),
            seeded_generation,
            "the A entry must survive when the schedule refuses"
        );
        assert!(
            !cache.entry(name, Family::A).expect("entry").is_empty(),
            "the seeded A binding must survive"
        );
        assert_eq!(
            cache.entry(name, Family::Aaaa).expect("entry").generation(),
            aaaa_generation,
            "the AAAA entry must survive when the schedule refuses"
        );
    }

    #[test]
    fn apply_nxdomain_recovers_both_exchange_incidents() {
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let generation = cache.entry(name, Family::A).expect("entry").generation();
        schedules
            .note_exchange_failure(
                0,
                Family::A,
                1000,
                crate::dns::transport::FailureReason::Connect,
            )
            .expect("open the A incident");
        schedules
            .note_exchange_failure(
                0,
                Family::Aaaa,
                1000,
                crate::dns::transport::FailureReason::Connect,
            )
            .expect("open the AAAA incident");
        let incidents = apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            generation,
            1000,
            1012,
            &ExchangeOutcome::NxDomain { soa: None },
        )
        .expect("apply");
        assert_eq!(
            incidents.per_type,
            [
                PerTypeTransition::Recovered { duration: 12 },
                PerTypeTransition::Recovered { duration: 12 },
            ],
            "an NXDOMAIN clears both per-type exchange incidents"
        );
    }

    #[test]
    fn apply_positive_recovers_only_its_own_family_incident() {
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let gen_a = cache.entry(name, Family::A).expect("entry").generation();
        let gen_aaaa = cache.entry(name, Family::Aaaa).expect("entry").generation();
        schedules
            .note_exchange_failure(
                0,
                Family::A,
                1000,
                crate::dns::transport::FailureReason::Connect,
            )
            .expect("open the A incident");
        schedules
            .note_exchange_failure(
                0,
                Family::Aaaa,
                1000,
                crate::dns::transport::FailureReason::Connect,
            )
            .expect("open the AAAA incident");
        let a_incidents = apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            gen_a,
            1000,
            1012,
            &ExchangeOutcome::Positive {
                family: Family::A,
                bindings: BindingList::from_slice(&[NumericAddr::V4(Ipv4Addr::new(
                    93, 184, 216, 34,
                ))])
                .expect("bindings"),
                ttl: 120,
            },
        )
        .expect("apply the A positive");
        assert_eq!(
            a_incidents.per_type,
            [
                PerTypeTransition::Recovered { duration: 12 },
                PerTypeTransition::None,
            ],
            "a positive A clears only the A incident, leaving AAAA open"
        );
        let aaaa_incidents = apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            gen_aaaa,
            1000,
            1020,
            &ExchangeOutcome::Positive {
                family: Family::Aaaa,
                bindings: BindingList::from_slice(&[NumericAddr::V6(Ipv6Addr::new(
                    0x2606, 0x2800, 0x0220, 0x0001, 0, 0, 0, 0x0248,
                ))])
                .expect("bindings"),
                ttl: 120,
            },
        )
        .expect("apply the AAAA positive");
        assert_eq!(
            aaaa_incidents.per_type,
            [
                PerTypeTransition::None,
                PerTypeTransition::Recovered { duration: 20 },
            ],
            "a later positive AAAA clears only the still-open AAAA incident"
        );
    }

    #[test]
    fn apply_nodata_recovers_only_its_own_family_incident() {
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let generation = cache.entry(name, Family::A).expect("entry").generation();
        schedules
            .note_exchange_failure(
                0,
                Family::A,
                1000,
                crate::dns::transport::FailureReason::Connect,
            )
            .expect("open the A incident");
        schedules
            .note_exchange_failure(
                0,
                Family::Aaaa,
                1000,
                crate::dns::transport::FailureReason::Connect,
            )
            .expect("open the AAAA incident");
        let incidents = apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            generation,
            1000,
            1012,
            &ExchangeOutcome::NoData {
                family: Family::A,
                soa: None,
            },
        )
        .expect("apply");
        assert_eq!(
            incidents.per_type,
            [
                PerTypeTransition::Recovered { duration: 12 },
                PerTypeTransition::None,
            ],
            "a NODATA recovers only the queried A incident, leaving AAAA open"
        );
        let nxdomain = apply_outcome(
            &mut cache,
            &mut schedules,
            0,
            generation,
            1000,
            1020,
            &ExchangeOutcome::NxDomain { soa: None },
        )
        .expect("apply");
        assert_eq!(
            nxdomain.per_type,
            [
                PerTypeTransition::None,
                PerTypeTransition::Recovered { duration: 20 },
            ],
            "NODATA closed A first; the later NXDOMAIN clears the still-open AAAA"
        );
    }

    #[test]
    fn nodata_through_cname_target_without_owner_is_negative() {
        let mut msg = header(20, true, 0, 1, 1, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        let out = parse_response_ws("sub.example.org", Family::A, 20, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::NoData {
                family: Family::A,
                soa: Some(Soa::new(300, 60)),
            }
        );
    }

    #[test]
    fn rejects_over_record_count_bound() {
        let mut msg = header(
            21,
            true,
            0,
            1,
            u16::try_from(MAX_TOTAL_RR + 1).expect("record count boundary fits u16"),
            0,
            0,
        );
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 21, &msg),
            Err(DnsError::ExcessiveRecords {
                total: MAX_TOTAL_RR + 1,
                limit: MAX_TOTAL_RR,
            })
        );
    }
}

mod family {
    use super::*;

    #[test]
    fn rejects_coexist_cname_then_address() {
        let mut msg = header(24, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "edge.test", 200));
        msg.extend_from_slice(&a_record("sub.example.org", [1, 2, 3, 4], 60));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 24, &msg),
            Err(DnsError::CnameCoexist)
        );
    }

    #[test]
    fn rejects_coexist_address_then_cname() {
        let mut msg = header(25, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [1, 2, 3, 4], 60));
        msg.extend_from_slice(&cname_record("sub.example.org", "edge.test", 200));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 25, &msg),
            Err(DnsError::CnameCoexist)
        );
    }

    #[test]
    fn ignored_opposite_family_address_after_cname_yields_empty_noerror_without_soa() {
        let mut msg = header(0x124d, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&aaaa_record(
            "sub.example.org",
            [
                0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
            60,
        ));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x124d, &msg),
            Err(DnsError::EmptyNoerrorWithoutSoa)
        );
    }

    #[test]
    fn ignored_opposite_family_aaaa_then_cname_yields_empty_noerror_without_soa() {
        let mut msg = header(0x124e, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&aaaa_record(
            "sub.example.org",
            [
                0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
            60,
        ));
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x124e, &msg),
            Err(DnsError::EmptyNoerrorWithoutSoa)
        );
    }

    #[test]
    fn ignored_opposite_family_aaaa_after_cname_yields_empty_noerror_without_soa() {
        let mut msg = header(0x124f, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&28u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&a_record("sub.example.org", [1, 2, 3, 4], 60));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::Aaaa, 0x124f, &msg),
            Err(DnsError::EmptyNoerrorWithoutSoa)
        );
    }

    #[test]
    fn ignored_opposite_family_a_then_cname_when_querying_aaaa_yields_empty_noerror_without_soa() {
        let mut msg = header(0x1250, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&28u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [1, 2, 3, 4], 60));
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::Aaaa, 0x1250, &msg),
            Err(DnsError::EmptyNoerrorWithoutSoa)
        );
    }

    #[test]
    fn accepts_lone_opposite_family_address_without_cname() {
        let mut msg = header(0x1251, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&aaaa_record(
            "sub.example.org",
            [
                0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
            60,
        ));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1251, &msg);
        assert_ne!(out, Err(DnsError::CnameCoexist));
        assert_eq!(out, Err(DnsError::EmptyNoerrorWithoutSoa));
    }

    #[test]
    fn nxdomain_with_opposite_family_aaaa_at_terminal_is_clean_nxdomain() {
        let mut msg = header(0x1252, true, 3, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&aaaa_record(
            "sub.example.org",
            [
                0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
            60,
        ));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1252, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::NxDomain { soa: None },
            "an NXDOMAIN carrying a wrong-family AAAA at the terminal owner is a clean NxDomain, never TerminalWithoutData"
        );
    }

    #[test]
    fn nxdomain_with_opposite_family_a_at_terminal_is_clean_nxdomain() {
        let mut msg = header(0x1253, true, 3, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&28u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [10, 0, 0, 1], 60));
        let out = parse_response_ws("sub.example.org", Family::Aaaa, 0x1253, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::NxDomain { soa: None },
            "an NXDOMAIN carrying a wrong-family A at the terminal owner is a clean NxDomain, never TerminalWithoutData"
        );
    }

    #[test]
    fn nxdomain_with_same_family_a_at_terminal_is_terminal_without_data() {
        let mut msg = header(0x1271, true, 3, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [10, 0, 0, 1], 60));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x1271, &msg),
            Err(DnsError::TerminalWithoutData),
            "an NXDOMAIN carrying a same-family A at the terminal owner is TerminalWithoutData (W1-H1b-F3)"
        );
    }
}

mod wire_names {
    use super::*;

    #[test]
    fn rejects_cname_chain_deeper_than_max_links() {
        let mut msg = header(0x1272, true, 0, 1, 9, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "c1.sub.example.org", 100));
        for i in 1..9 {
            let owner = format!("c{i}.sub.example.org");
            let target = format!("c{}.sub.example.org", i + 1);
            msg.extend_from_slice(&cname_record(&owner, &target, 100));
        }
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x1272, &msg),
            Err(DnsError::CnameTooDeep { links: 9 }),
            "a rooted CNAME chain longer than MAX_CNAME_LINKS is rejected (W2-H2b-F6)"
        );
    }

    #[test]
    fn rejects_message_too_long() {
        let msg = vec![0u8; DNS_MSG_LIMIT + 1];
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 0x1273, &msg),
            Err(DnsError::MessageTooLong),
            "a response larger than DNS_MSG_LIMIT is refused before parsing (W4-H4b-F2)"
        );
    }

    #[test]
    fn rejects_query_too_long_mid_label() {
        let mut buf = [0u8; 512];
        let name = format!("{}.example.org", "a".repeat(64));
        assert_eq!(
            write_qname(&mut buf, 0, &name),
            Err(DnsError::QueryTooLong),
            "a mid-name label longer than 63 bytes is refused (W4-H4b-F2)"
        );
    }

    #[test]
    fn rejects_query_too_long_tail_label() {
        let mut buf = [0u8; 512];
        let name = format!("example.{}", "a".repeat(64));
        assert_eq!(
            write_qname(&mut buf, 0, &name),
            Err(DnsError::QueryTooLong),
            "a trailing label longer than 63 bytes is refused (W4-H4b-F2)"
        );
    }

    #[test]
    fn excessive_candidates_rejected() {
        let mut msg = header(29, true, 0, 1, 17, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        for octet in 1..=17u8 {
            msg.extend_from_slice(&a_record("sub.example.org", [10, 0, 0, octet], 60));
        }
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 29, &msg),
            Err(DnsError::CandidatesExceeded {
                limit: MAX_ADDRESSES
            })
        );
    }

    #[test]
    fn rejects_overlong_label_fail_closed() {
        let mut msg = header(37, true, 0, 1, 0, 0, 0);
        msg.push(64);
        msg.extend_from_slice(&[b'a'; 64]);
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 37, &msg),
            Err(DnsError::ReservedLabelType { offset: 12 })
        );
    }

    #[test]
    fn rejects_name_too_long() {
        let mut msg = header(38, true, 0, 1, 0, 0, 0);
        for _ in 0..4 {
            msg.push(63);
            msg.extend_from_slice(&[b'a'; 63]);
        }
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 38, &msg),
            Err(DnsError::NameTooLong)
        );
    }

    #[test]
    fn rejects_256_octet_wire_name_including_root() {
        let mut msg = Vec::new();
        for _ in 0..3 {
            msg.push(63);
            msg.extend_from_slice(&[b'a'; 63]);
        }
        msg.push(62);
        msg.extend_from_slice(&[b'a'; 62]);
        msg.push(0);
        assert_eq!(read_name(&msg, 0, false), Err(DnsError::NameTooLong));
    }

    #[test]
    fn accepts_255_octet_wire_name_including_root() {
        let mut msg = Vec::new();
        for _ in 0..3 {
            msg.push(63);
            msg.extend_from_slice(&[b'a'; 63]);
        }
        msg.push(61);
        msg.extend_from_slice(&[b'a'; 61]);
        msg.push(0);
        let (_, used) = read_name(&msg, 0, false).expect("255-octet wire name must decode");
        assert_eq!(used, 255);
    }

    #[test]
    fn rejects_pointer_not_backward() {
        let mut msg = header(39, true, 0, 1, 0, 0, 0);
        msg.push(0xc0);
        msg.push(0x0c); // self-pointer: target 12 >= decode 12
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 39, &msg),
            Err(DnsError::PointerNotBackward)
        );
    }

    #[test]
    fn rejects_reserved_label_type() {
        let mut msg = header(40, true, 0, 1, 0, 0, 0);
        msg.push(0x41); // 0x41 & 0xc0 == 0x40: reserved label type
        msg.push(b'a');
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 40, &msg),
            Err(DnsError::ReservedLabelType { offset: 12 })
        );
    }

    #[test]
    fn rejects_pointer_cycle() {
        let mut msg = vec![0u8; 4];
        for i in 0..9u8 {
            msg.push(0xc0);
            msg.push(2 + 2 * i);
        }
        assert_eq!(read_name(&msg, 20, false), Err(DnsError::PointerCycle));
    }
}

mod duplicate_cname {
    use super::*;

    #[test]
    fn rejects_conflicting_cname() {
        let mut msg = header(41, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.example.org", 60));
        msg.extend_from_slice(&cname_record("sub.example.org", "b.example.org", 60));
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 41, &msg),
            Err(DnsError::ConflictingCname)
        );
    }

    #[test]
    fn duplicate_identical_cname_long_then_short_takes_earliest_ttl() {
        let mut msg = header(0x1264, true, 0, 1, 3, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 30));
        msg.extend_from_slice(&a_record("a.sub.example.org", [93, 184, 216, 34], 40));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1264, &msg).expect("parse");
        let parsed_ttl = match &out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
                *ttl
            }
            other => panic!("expected positive, got {other:?}"),
        };
        assert_eq!(
            parsed_ttl, 30,
            "duplicate short TTL wins over the earlier long TTL"
        );
        assert_eq!(
            positive_freshness_deadline(&out, 1000),
            (1000 + parsed_ttl, 1000 + parsed_ttl + 259_200),
            "cache freshness deadline reflects the earliest supporting CNAME TTL"
        );
    }

    #[test]
    fn duplicate_identical_cname_short_then_long_keeps_earliest_ttl() {
        let mut msg = header(0x1266, true, 0, 1, 3, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 30));
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&a_record("a.sub.example.org", [93, 184, 216, 34], 40));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1266, &msg).expect("parse");
        let parsed_ttl = match &out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
                *ttl
            }
            other => panic!("expected positive, got {other:?}"),
        };
        assert_eq!(
            parsed_ttl, 30,
            "duplicate short TTL stays the earliest regardless of order"
        );
        assert_eq!(
            positive_freshness_deadline(&out, 1000),
            (1000 + parsed_ttl, 1000 + parsed_ttl + 259_200),
            "cache freshness deadline reflects the earliest supporting CNAME TTL"
        );
    }

    #[test]
    fn duplicate_identical_cname_multi_link_long_then_short_takes_earliest_ttl() {
        let mut msg = header(0x1267, true, 0, 1, 4, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&cname_record(
            "a.sub.example.org",
            "deep.a.sub.example.org",
            200,
        ));
        msg.extend_from_slice(&cname_record(
            "a.sub.example.org",
            "deep.a.sub.example.org",
            30,
        ));
        msg.extend_from_slice(&a_record("deep.a.sub.example.org", [93, 184, 216, 34], 40));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1267, &msg).expect("parse");
        let parsed_ttl = match &out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
                *ttl
            }
            other => panic!("expected positive, got {other:?}"),
        };
        assert_eq!(
            parsed_ttl, 30,
            "duplicate short TTL at a middle link wins over the earlier long TTL"
        );
        assert_eq!(
            positive_freshness_deadline(&out, 1000),
            (1000 + parsed_ttl, 1000 + parsed_ttl + 259_200),
            "cache freshness deadline reflects the earliest supporting CNAME TTL"
        );
    }

    #[test]
    fn duplicate_identical_cname_multi_link_short_then_long_keeps_earliest_ttl() {
        let mut msg = header(0x1268, true, 0, 1, 4, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("sub.example.org", "a.sub.example.org", 200));
        msg.extend_from_slice(&cname_record(
            "a.sub.example.org",
            "deep.a.sub.example.org",
            30,
        ));
        msg.extend_from_slice(&cname_record(
            "a.sub.example.org",
            "deep.a.sub.example.org",
            200,
        ));
        msg.extend_from_slice(&a_record("deep.a.sub.example.org", [93, 184, 216, 34], 40));
        let out = parse_response_ws("sub.example.org", Family::A, 0x1268, &msg).expect("parse");
        let parsed_ttl = match &out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
                *ttl
            }
            other => panic!("expected positive, got {other:?}"),
        };
        assert_eq!(
            parsed_ttl, 30,
            "duplicate short TTL at a middle link stays earliest regardless of order"
        );
        assert_eq!(
            positive_freshness_deadline(&out, 1000),
            (1000 + parsed_ttl, 1000 + parsed_ttl + 259_200),
            "cache freshness deadline reflects the earliest supporting CNAME TTL"
        );
    }
}

mod robustness {
    use super::*;

    #[test]
    fn owners_match_case_insensitively() {
        let mut msg = header(22, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&cname_record("Sub.Example.Org", "A.Sub.Example.Org", 200));
        msg.extend_from_slice(&a_record("a.sub.example.org", [203, 0, 113, 7], 40));
        let out = parse_response_ws("sub.example.org", Family::A, 22, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, ttl, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
                );
                assert_eq!(ttl, 40);
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }

    #[test]
    fn unknown_answer_type_is_skipped_and_does_not_break_parse() {
        let mut msg = header(23, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut unknown = qname_bytes("sub.example.org");
        unknown.extend_from_slice(&99u16.to_be_bytes());
        unknown.extend_from_slice(&1u16.to_be_bytes());
        unknown.extend_from_slice(&60u32.to_be_bytes());
        unknown.extend_from_slice(&4u16.to_be_bytes());
        unknown.extend_from_slice(&[10, 11, 12, 13]);
        msg.extend_from_slice(&unknown);
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        let out = parse_response_ws("sub.example.org", Family::A, 23, &msg).expect("parse");
        match out {
            ExchangeOutcome::Positive { bindings, .. } => {
                assert_eq!(
                    bindings.as_slice(),
                    &[NumericAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
                );
            }
            other => panic!("expected positive, got {other:?}"),
        }
    }
}

#[cfg(feature = "alloc-witness")]
mod alloc_witness {
    use super::*;

    #[cfg(feature = "alloc-witness")]
    #[test]
    fn dns_parse_zero_heap_after_positive_control() {
        use crate::alloc::{self, Phase};
        let msg = direct_a("sub.example.org", 30, [93, 184, 216, 34], 120);
        let fq = fqdn("sub.example.org");
        let ((), control) = alloc::run_phase(Phase::BackgroundRefresh, || {
            let bytes = Box::new([0u8; 64]);
            std::hint::black_box(bytes);
        });
        assert!(
            control.allocs > 0 && control.deallocs > 0,
            "counter must attribute a local alloc/dealloc: {control:?}"
        );

        eprintln!(
            "size_of Owner={} ResponseWorkspace={}",
            size_of::<Owner>(),
            size_of::<ResponseWorkspace>()
        );
        let (out, counts) = alloc::run_phase(Phase::BackgroundRefresh, || {
            let mut ws = ResponseWorkspace::default();
            let zones = BailiwickZones::single(&fq);
            parse_response(&mut ws, &zones, &fq, Family::A, 30, &msg).expect("parse")
        });
        assert!(
            counts.all_zero(),
            "positive parse must be allocation-free: {counts:?}"
        );
        assert!(matches!(out, ExchangeOutcome::Positive { .. }));
    }

    #[cfg(feature = "alloc-witness")]
    #[test]
    fn dns_parse_zero_heap_after_negative_control() {
        use crate::alloc::{self, Phase};
        let mut msg = header(31, true, 3, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        let fq = fqdn("sub.example.org");
        let ((), control) = alloc::run_phase(Phase::BackgroundRefresh, || {
            let bytes = Box::new([0u8; 64]);
            std::hint::black_box(bytes);
        });
        assert!(
            control.allocs > 0 && control.deallocs > 0,
            "counter must attribute a local alloc/dealloc: {control:?}"
        );

        let (out, counts) = alloc::run_phase(Phase::BackgroundRefresh, || {
            let mut ws = ResponseWorkspace::default();
            let zones = BailiwickZones::single(&fq);
            parse_response(&mut ws, &zones, &fq, Family::A, 31, &msg).expect("parse")
        });
        assert!(
            counts.all_zero(),
            "negative parse must be allocation-free: {counts:?}"
        );
        assert!(matches!(out, ExchangeOutcome::NxDomain { .. }));
    }
}

mod embedded_dot {
    use super::*;

    #[test]
    fn rejects_embedded_dot_in_question_qname() {
        let mut msg = header(60, true, 0, 1, 0, 0, 0);
        msg.extend_from_slice(&single_label_qname("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 60, &msg),
            Err(DnsError::EmbeddedDotInLabel)
        );
    }

    #[test]
    fn rejects_embedded_dot_in_answer_owner() {
        let mut msg = header(61, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut owner = single_label_qname("sub.example.org");
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&120u32.to_be_bytes());
        owner.extend_from_slice(&4u16.to_be_bytes());
        owner.extend_from_slice(&[93, 184, 216, 34]);
        msg.extend_from_slice(&owner);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 61, &msg),
            Err(DnsError::EmbeddedDotInLabel)
        );
    }

    #[test]
    fn rejects_embedded_dot_in_cname_target() {
        let mut msg = header(62, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut owner = qname_bytes("sub.example.org");
        owner.extend_from_slice(&5u16.to_be_bytes());
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&60u32.to_be_bytes());
        let target = single_label_qname("a.example.org");
        owner.extend_from_slice(
            &u16::try_from(target.len())
                .expect("cname target fits u16")
                .to_be_bytes(),
        );
        owner.extend_from_slice(&target);
        msg.extend_from_slice(&owner);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 62, &msg),
            Err(DnsError::EmbeddedDotInLabel)
        );
    }

    #[test]
    fn rejects_embedded_dot_in_terminal_address_owner() {
        let mut msg = header(63, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut owner = single_label_qname("sub.example.org");
        owner.extend_from_slice(&28u16.to_be_bytes());
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&120u32.to_be_bytes());
        owner.extend_from_slice(&16u16.to_be_bytes());
        owner.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        msg.extend_from_slice(&owner);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 63, &msg),
            Err(DnsError::EmbeddedDotInLabel)
        );
    }

    #[test]
    fn rejects_embedded_dot_duplicate_owner_key() {
        let mut msg = header(64, true, 0, 1, 2, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&a_record("sub.example.org", [93, 184, 216, 34], 120));
        let mut owner = single_label_qname("sub.example.org");
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&120u32.to_be_bytes());
        owner.extend_from_slice(&4u16.to_be_bytes());
        owner.extend_from_slice(&[140, 82, 121, 5]);
        msg.extend_from_slice(&owner);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 64, &msg),
            Err(DnsError::EmbeddedDotInLabel)
        );
    }

    #[test]
    fn rejects_embedded_dot_bailiwick_suffix() {
        let mut msg = header(65, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut owner = qname_bytes("sub.example.org");
        owner.extend_from_slice(&5u16.to_be_bytes());
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&60u32.to_be_bytes());
        let target = single_label_qname("example.org");
        owner.extend_from_slice(
            &u16::try_from(target.len())
                .expect("cname target fits u16")
                .to_be_bytes(),
        );
        owner.extend_from_slice(&target);
        msg.extend_from_slice(&owner);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 65, &msg),
            Err(DnsError::EmbeddedDotInLabel)
        );
    }

    #[test]
    fn rejects_embedded_dot_soa_owner() {
        let mut msg = header(66, true, 3, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut owner = single_label_qname("example.org");
        owner.extend_from_slice(&6u16.to_be_bytes());
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&300u32.to_be_bytes());
        let mname = qname_bytes("ns1.example.org");
        let rname = qname_bytes("hostmaster.example.org");
        let rdata_len = mname.len() + rname.len() + 20;
        owner.extend_from_slice(
            &u16::try_from(rdata_len)
                .expect("soa rdata fits u16")
                .to_be_bytes(),
        );
        owner.extend_from_slice(&mname);
        owner.extend_from_slice(&rname);
        for v in [1u32, 3600, 600, 86400, 60] {
            owner.extend_from_slice(&v.to_be_bytes());
        }
        msg.extend_from_slice(&owner);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 66, &msg),
            Err(DnsError::EmbeddedDotInLabel)
        );
    }

    #[test]
    fn rejects_adversarial_embedded_dot_witness() {
        let mut msg = header(67, true, 0, 1, 1, 0, 0);
        msg.extend_from_slice(&single_label_qname("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut owner = single_label_qname("sub.example.org");
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&120u32.to_be_bytes());
        owner.extend_from_slice(&4u16.to_be_bytes());
        owner.extend_from_slice(&[93, 184, 216, 34]);
        msg.extend_from_slice(&owner);
        assert_eq!(
            parse_response_ws("sub.example.org", Family::A, 67, &msg),
            Err(DnsError::EmbeddedDotInLabel)
        );
    }

    #[test]
    fn accepts_embedded_dot_in_soa_mname_rname() {
        let mut msg = header(68, true, 3, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        let mut owner = qname_bytes("example.org");
        owner.extend_from_slice(&6u16.to_be_bytes());
        owner.extend_from_slice(&1u16.to_be_bytes());
        owner.extend_from_slice(&300u32.to_be_bytes());
        let mname = single_label_qname("ns1.example.org");
        let rname = single_label_qname("hostmaster.example.org");
        let rdata_len = mname.len() + rname.len() + 20;
        owner.extend_from_slice(
            &u16::try_from(rdata_len)
                .expect("soa rdata fits u16")
                .to_be_bytes(),
        );
        owner.extend_from_slice(&mname);
        owner.extend_from_slice(&rname);
        for v in [1u32, 3600, 600, 86400, 60] {
            owner.extend_from_slice(&v.to_be_bytes());
        }
        msg.extend_from_slice(&owner);
        let out = parse_response_ws("sub.example.org", Family::A, 68, &msg).expect("parse");
        assert_eq!(
            out,
            ExchangeOutcome::NxDomain {
                soa: Some(Soa::new(300, 60)),
            }
        );
    }
}

mod production_apply_route {
    use super::*;
    use crate::dns::cache::Generation;
    use crate::dns::cache::Generations;
    use crate::dns::cache::NameIndex;
    use crate::dns::cache::evidence::ProofClass;
    use crate::dns::cache::grade_key::FamilySnapshot;
    use crate::dns::publication::ObservationPhase;

    type CapturedObservation = (
        ObservationPhase,
        u64,
        FamilySnapshot,
        FamilySnapshot,
        Generation,
        Generation,
    );

    fn seed_observed_negative_cache() -> (Cache, Schedules, crate::dns::cache::NameIndex) {
        use crate::dns::cache::NameIndex;
        use crate::dns::cache::StagedPositive;
        use crate::dns::transport::FailureReason;

        let mut cache =
            Cache::new(1).expect("a single-name test cache admits the minimum capacity");
        let mut schedules =
            Schedules::new(1).expect("a single-name schedule table admits the minimum capacity");
        let name: NameIndex = cache
            .name_index(0)
            .expect("the single-name test cache admits allowlist ordinal zero");
        for (family, addr) in [
            (Family::A, NumericAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
            (
                Family::Aaaa,
                NumericAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            ),
        ] {
            let staged =
                StagedPositive::stage(name, family, Generation::INITIAL, &[addr], 4900, 600)
                    .expect("a fresh positive stages against the INITIAL generation");
            cache
                .publish_positive(&staged)
                .expect("a staged positive publishes while its generation is current");
            schedules
                .note_exchange_failure(0, family, 4980, FailureReason::Connect)
                .expect("a recorded failure targets a name and family the table holds");
        }
        (cache, schedules, name)
    }

    fn observed_negative_message(nxdomain: bool) -> Vec<u8> {
        let mut msg = header(0x4300, true, if nxdomain { 3 } else { 0 }, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        msg
    }

    fn capture_observation(
        events: &mut [Option<CapturedObservation>; 2],
        count: &mut usize,
        phase: ObservationPhase,
        cache: &Cache,
        name: NameIndex,
        now: u64,
    ) {
        events[*count] = Some((
            phase,
            now,
            cache
                .family_snapshot(name, Family::A, now)
                .expect("the observer sees the queried family at the report time"),
            cache
                .family_snapshot(name, Family::Aaaa, now)
                .expect("the observer sees the non-queried family at the report time"),
            cache
                .entry(name, Family::A)
                .expect("the observed name keeps its queried-family entry")
                .generation(),
            cache
                .entry(name, Family::Aaaa)
                .expect("the observed name keeps its non-queried-family entry")
                .generation(),
        ));
        *count += 1;
    }

    fn observed_negative_matrix(nxdomain: bool) {
        use crate::dns::cache::NameIndex;
        use crate::dns::cache::grade_key::Outcome as FamilyOutcome;

        let mut ws = ResponseWorkspace::default();
        let msg = observed_negative_message(nxdomain);
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4300, &msg)
            .expect("the authored negative reply parses against its own query");
        let (mut cache, mut schedules, name) = seed_observed_negative_cache();
        let generation = cache
            .entry(name, Family::A)
            .expect("the seeded cache holds the queried family")
            .generation();
        let other_generation = cache
            .entry(name, Family::Aaaa)
            .expect("the seeded cache holds the non-queried family")
            .generation();
        let mut events: [Option<CapturedObservation>; 2] = [None; 2];
        let mut count = 0;
        let result = {
            let mut observer = |phase, cache: &Cache, name: NameIndex, now| {
                capture_observation(&mut events, &mut count, phase, cache, name, now);
            };
            reply
                .observe()
                .apply_observed(
                    &mut cache,
                    &mut schedules,
                    crate::dns::publication::ApplyContext {
                        index: 0,
                        generation,
                        receipt: 5000,
                        now: 5001,
                        query_family: Some(Family::A),
                        other_generation: Some(other_generation),
                    },
                    ApplyOrigin {
                        source: ResolverSource::index(0)
                            .expect("the single configured resolver admits ordinal zero"),
                        query_floor: 5000,
                        origin_authenticated: false,
                        origin_policy: RecursionPolicy::Undeclared,
                    },
                    &mut observer,
                )
                .expect("a seeded negative observation applies without a typed rejection")
        };
        assert_eq!(count, 2);
        let (pre, pre_time, pre_a, pre_aaaa, pre_a_generation, pre_aaaa_generation) =
            events[0].expect("the before-commit observation fired");
        let (post, post_time, post_a, post_aaaa, post_a_generation, post_aaaa_generation) =
            events[1].expect("the after-commit observation fired");
        assert_eq!(
            (pre, post, pre_time, post_time),
            (
                ObservationPhase::BeforeCommit,
                ObservationPhase::AfterCommit,
                5001,
                5001
            )
        );
        assert_eq!(
            (pre_a.outcome(), pre_aaaa.outcome()),
            (FamilyOutcome::Positive, FamilyOutcome::Positive)
        );
        assert_ne!(post_a_generation, pre_a_generation);
        assert_eq!(
            post_a.outcome(),
            if nxdomain {
                FamilyOutcome::Nx
            } else {
                FamilyOutcome::NoData
            }
        );
        if nxdomain {
            assert_ne!(post_aaaa_generation, pre_aaaa_generation);
            assert_eq!(post_aaaa.outcome(), FamilyOutcome::Nx);
            assert_eq!(
                result.2.per_type,
                [PerTypeTransition::Recovered { duration: 21 }; 2]
            );
        } else {
            assert_eq!(post_aaaa_generation, pre_aaaa_generation);
            assert_eq!(post_aaaa, pre_aaaa);
            assert_eq!(
                result.2.per_type,
                [
                    PerTypeTransition::Recovered { duration: 21 },
                    PerTypeTransition::None
                ]
            );
        }
        assert_eq!(
            cache.family_snapshot(name, Family::A, 5001).unwrap(),
            post_a
        );
        assert_eq!(
            cache.family_snapshot(name, Family::Aaaa, 5001).unwrap(),
            post_aaaa
        );
    }

    #[test]
    fn actual_observer_sees_atomic_nxdomain_and_incident_recovery() {
        observed_negative_matrix(true);
    }

    fn seeded_two_port_cache(strong_minimum: &str) -> (Config, Cache, Schedules) {
        use crate::dns::cache::{StagedPositive, evidence::Evidence};
        use crate::dns::transport::FailureReason;

        let cfg = parse_config_document(&format!(
            r#"listen = "0.0.0.0:8080"
startup_unresolved_allowance = 0
resolver = ["1.1.1.1#resolver.example#pin-sha256=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="]
recursive_dnssec_policy = "root_validating_no_stale"
[any_illegal]
connect_parse = {{ action = "notify", scope = "connection" }}
host_not_allowlisted = {{ action = "block", scope = "all" }}
tls_profile = {{ action = "block", scope = "all" }}
ech = {{ action = "block", scope = "connection" }}
[allowed_fqdn."sub.example.org:443"]
early_data = "ignore"
ja4 = "ignore"
dns_assurance = "resolver_trusted"
[allowed_fqdn."sub.example.org:8443"]
early_data = "ignore"
ja4 = "ignore"
dns_assurance = "{strong_minimum}"
"#,
        ))
        .unwrap();
        let mut cache = Cache::for_config(&cfg).unwrap();
        let mut schedules = Schedules::new(cache.name_count()).unwrap();
        let source = ResolverSource::index(0).unwrap();
        let proof = Evidence::new(true, true, true, source, Some(60), 100).unwrap();
        for index in 0..cache.name_count() {
            let name = cache.name_index(index).unwrap();
            for (family, addr) in [
                (Family::A, NumericAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                (
                    Family::Aaaa,
                    NumericAddr::V6("2606:4700:4700::1111".parse().unwrap()),
                ),
            ] {
                let staged = StagedPositive::stage_with_evidence(
                    name,
                    family,
                    Generation::INITIAL,
                    &[addr],
                    100,
                    60,
                    Some(proof),
                )
                .unwrap();
                cache.publish_positive(&staged).unwrap();
                schedules
                    .note_exchange_failure(index, family, 100, FailureReason::Connect)
                    .unwrap();
            }
        }

        (cfg, cache, schedules)
    }

    fn check_two_port_nxdomain(strong_minimum: &str, ad: bool) {
        use crate::dns::cache::CacheError;
        use crate::dns::publication::ApplyContext;

        let (cfg, before, schedules_before) = seeded_two_port_cache(strong_minimum);
        let trusted = cfg.allowlist_position("sub.example.org", 443).unwrap();
        let strong = cfg.allowlist_position("sub.example.org", 8443).unwrap();
        let source = ResolverSource::index(0).unwrap();
        let zones = BailiwickZones::from_allowlist(cfg.allowlist(), cfg.cname_bailiwick()).unwrap();
        let mut ws = ResponseWorkspace::default();
        for (index, sibling_index, covered) in [
            (trusted, strong, false),
            (strong, trusted, false),
            (strong, trusted, true),
        ] {
            let (mut cache, mut schedules) = (before, schedules_before);
            let mut msg = header(1, true, 3, 1, 0, u16::from(covered), 0);
            msg[3] |= u8::from(ad) << 5;
            msg.extend_from_slice(&qname_bytes("sub.example.org"));
            msg.extend_from_slice(&[0, 1, 0, 1]);
            if covered {
                msg.extend_from_slice(&soa_record("example.org", 60, 60));
            }
            let name = cache.name_index(index).unwrap();
            let tags = cache.generations_before_query(name, Family::A).unwrap();
            let reply = ParsedReply::parse_reply(
                &mut ws,
                &zones,
                cfg.allowlist().get(index).unwrap(),
                Family::A,
                1,
                &msg,
            )
            .unwrap();
            let result = reply.observe().apply(
                &mut cache,
                &mut schedules,
                ApplyContext {
                    index,
                    generation: tags.queried,
                    other_generation: Some(tags.other),
                    query_family: Some(Family::A),
                    receipt: 102,
                    now: 102,
                },
                ApplyOrigin {
                    source,
                    query_floor: 101,
                    origin_authenticated: true,
                    origin_policy: cfg.resolver_set().policy_of(source.get()),
                },
            );
            if index == strong && !covered {
                assert!(matches!(
                    result,
                    Err(DnsError::Cache(CacheError::InsufficientAssurance))
                ));
                assert_eq!(cache, before);
                assert_eq!(
                    schedules, schedules_before,
                    "no success bookkeeping on refusal"
                );
                assert!(cache.is_name_admissible(name, 102).unwrap());
            } else {
                let (kind, _, incidents) = result.unwrap();
                assert_eq!(kind, PublishedKind::Negative);
                assert_eq!(
                    incidents.per_type,
                    [PerTypeTransition::Recovered { duration: 2 }; 2]
                );
                let sibling = cache.name_index(sibling_index).unwrap();
                for family in [Family::A, Family::Aaaa] {
                    assert!(cache.entry(name, family).unwrap().is_empty());
                    assert_eq!(
                        schedules.due_time(index, family).unwrap(),
                        Some(if covered { 162 } else { 104 })
                    );
                    assert_eq!(cache.entry(sibling, family), before.entry(sibling, family));
                    assert_eq!(
                        schedules.due_time(sibling_index, family),
                        schedules_before.due_time(sibling_index, family)
                    );
                    assert_eq!(
                        schedules.incident(sibling_index, family),
                        schedules_before.incident(sibling_index, family)
                    );
                }
            }
        }
    }

    #[test]
    fn nxdomain_is_scoped_to_the_queried_host_port() {
        check_two_port_nxdomain("resolver_authenticated", false);
        check_two_port_nxdomain("delegated_dnssec", true);
    }

    #[test]
    fn actual_observer_sees_only_nodata_family_and_incident_recovery() {
        observed_negative_matrix(false);
    }

    #[test]
    fn actual_observer_rejections_never_report_post_or_replace_old_proof() {
        use crate::dns::cache::evidence::{AssuranceRequirement, Evidence};
        use crate::dns::cache::{Generation, StagedPositive};
        use crate::dns::publication::ObservationPhase;
        let mut ws = ResponseWorkspace::default();
        let msg = direct_a("sub.example.org", 0x4401, [9, 9, 9, 9], 120);
        let mut cache = Cache::with_requirement(1, AssuranceRequirement::DelegatedDnssec).unwrap();
        let mut schedules = Schedules::new(1).unwrap();
        let name = cache.name_index(0).unwrap();
        let proof = Evidence::new(
            true,
            true,
            true,
            ResolverSource::index(0).unwrap(),
            Some(120),
            1000,
        )
        .unwrap();
        let staged = StagedPositive::stage_with_evidence(
            name,
            Family::A,
            Generation::INITIAL,
            &[NumericAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
            1000,
            120,
            Some(proof),
        )
        .unwrap();
        cache.publish_positive(&staged).unwrap();
        let before_cache = cache;
        let before_schedules = schedules;
        let origin = ApplyOrigin {
            source: ResolverSource::index(0).unwrap(),
            query_floor: 1000,
            origin_authenticated: false,
            origin_policy: RecursionPolicy::Undeclared,
        };
        let generation = cache.entry(name, Family::A).unwrap().generation();
        let mut phases: [Option<ObservationPhase>; 2] = [None; 2];
        let mut count = 0;
        for requested_generation in [Generation::INITIAL, generation] {
            let reply =
                parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4401, &msg).unwrap();
            let result = {
                let mut observer = |phase, _: &Cache, _, _| {
                    phases[count] = Some(phase);
                    count += 1;
                };
                reply.observe().apply_observed(
                    &mut cache,
                    &mut schedules,
                    crate::dns::publication::ApplyContext {
                        index: 0,
                        generation: requested_generation,
                        receipt: 1000,
                        now: 1010,
                        query_family: Some(Family::A),
                        other_generation: Some(Generation::INITIAL),
                    },
                    origin,
                    &mut observer,
                )
            };
            assert!(matches!(
                result,
                Err(DnsError::Cache(
                    CacheError::StaleGeneration | CacheError::InsufficientAssurance
                ))
            ));
            assert_eq!(
                count, 0,
                "obsolete and below-minimum refusals precede observation"
            );
            assert_eq!(cache, before_cache, "prior valid proof remains unchanged");
            assert_eq!(schedules, before_schedules);
        }
    }

    #[test]
    fn actual_observer_zero_ttl_and_precommit_overflow_are_truthful() {
        use crate::dns::cache::Generation;
        use crate::dns::publication::ObservationPhase;
        let mut ws = ResponseWorkspace::default();
        let mut cache = Cache::new(1).unwrap();
        let mut schedules = Schedules::new(1).unwrap();
        let name = cache.name_index(0).unwrap();
        let origin = ApplyOrigin {
            source: ResolverSource::UNKNOWN,
            query_floor: 1000,
            origin_authenticated: false,
            origin_policy: RecursionPolicy::Undeclared,
        };
        let msg = direct_a("sub.example.org", 0x4402, [9, 9, 9, 9], 0);
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4402, &msg).unwrap();
        let mut phases: [Option<ObservationPhase>; 2] = [None; 2];
        let mut retained_valid = None;
        let mut count = 0;
        {
            let mut observer = |phase, cache: &Cache, name, now| {
                phases[count] = Some(phase);
                if phase == ObservationPhase::AfterCommit {
                    retained_valid = cache
                        .family_snapshot(name, Family::A, now)
                        .unwrap()
                        .retained()
                        .map(crate::dns::cache::grade_key::Retained::time_valid);
                }
                count += 1;
            };
            reply
                .observe()
                .apply_observed(
                    &mut cache,
                    &mut schedules,
                    crate::dns::publication::ApplyContext {
                        index: 0,
                        generation: Generation::INITIAL,
                        receipt: 1000,
                        now: 1000,
                        query_family: Some(Family::A),
                        other_generation: Some(Generation::INITIAL),
                    },
                    origin,
                    &mut observer,
                )
                .unwrap();
        }
        assert_eq!(
            phases,
            [
                Some(ObservationPhase::BeforeCommit),
                Some(ObservationPhase::AfterCommit)
            ]
        );
        assert_eq!(
            retained_valid,
            Some(false),
            "zero TTL is retained but never time-valid"
        );
        let generation = cache.entry(name, Family::A).unwrap().generation();
        let before_cache = cache;
        let before_schedules = schedules;
        let msg = direct_a("sub.example.org", 0x4403, [10, 0, 0, 1], 120);
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4403, &msg).unwrap();
        let mut count = 0;
        let mut after = false;
        let result = {
            let mut observer = |phase, _: &Cache, _, _| {
                count += 1;
                after |= phase == ObservationPhase::AfterCommit;
            };
            reply.observe().apply_observed(
                &mut cache,
                &mut schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation,
                    receipt: 1000,
                    now: u64::MAX,
                    query_family: Some(Family::A),
                    other_generation: Some(Generation::INITIAL),
                },
                origin,
                &mut observer,
            )
        };
        assert!(matches!(
            result,
            Err(DnsError::Cache(CacheError::DeadlineOverflow))
        ));
        assert_eq!(
            count, 1,
            "validated candidate permits PRE before schedule refusal"
        );
        assert!(
            !after,
            "failed preparation cannot have a post-commit observation"
        );
        assert_eq!(cache, before_cache);
        assert_eq!(schedules, before_schedules);
    }

    #[test]
    fn observer_fault_is_auxiliary_and_does_not_change_publication_result() {
        use crate::dns::cache::Generation;
        let mut ws = ResponseWorkspace::default();
        let msg = direct_a("sub.example.org", 0x4404, [9, 9, 9, 9], 120);
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4404, &msg).unwrap();
        let mut cache = Cache::new(1).unwrap();
        let mut schedules = Schedules::new(1).unwrap();
        let mut fault = None;
        let result = {
            let mut observer = |_, cache: &Cache, _, _| {
                fault = Some(cache.name_index(99).ok_or(CacheError::NameOutOfRange));
            };
            reply.observe().apply_observed(
                &mut cache,
                &mut schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation: Generation::INITIAL,
                    receipt: 1000,
                    now: 1001,
                    query_family: Some(Family::A),
                    other_generation: Some(Generation::INITIAL),
                },
                ApplyOrigin {
                    source: ResolverSource::UNKNOWN,
                    query_floor: 1000,
                    origin_authenticated: false,
                    origin_policy: RecursionPolicy::Undeclared,
                },
                &mut observer,
            )
        };
        assert!(
            result.is_ok(),
            "observer-side typed fault cannot replace publication outcome"
        );
        assert_eq!(fault, Some(Err(CacheError::NameOutOfRange)));
        assert!(
            !cache
                .entry(cache.name_index(0).unwrap(), Family::A)
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(feature = "alloc-witness")]
    #[test]
    fn observed_publication_and_bounded_snapshots_spend_zero_allocations() {
        use crate::alloc::{Phase, run_phase};
        use crate::dns::cache::grade_key::FamilySnapshot;
        use crate::dns::cache::{Generation, NameIndex};
        use crate::dns::publication::ObservationPhase;
        let mut ws = ResponseWorkspace::default();
        let msg = direct_a("sub.example.org", 0x4405, [9, 9, 9, 9], 120);
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4405, &msg).unwrap();
        let mut cache = Cache::new(1).unwrap();
        let mut schedules = Schedules::new(1).unwrap();
        let mut events: [Option<(ObservationPhase, u64, FamilySnapshot, FamilySnapshot)>; 2] =
            [None; 2];
        let mut count = 0;
        let (result, counts) = run_phase(Phase::BackgroundRefresh, || {
            let mut observer = |phase, cache: &Cache, name: NameIndex, now| {
                events[count] = Some((
                    phase,
                    now,
                    cache.family_snapshot(name, Family::A, now).unwrap(),
                    cache.family_snapshot(name, Family::Aaaa, now).unwrap(),
                ));
                count += 1;
            };
            reply.observe().apply_observed(
                &mut cache,
                &mut schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation: Generation::INITIAL,
                    receipt: 1000,
                    now: 1001,
                    query_family: Some(Family::A),
                    other_generation: Some(Generation::INITIAL),
                },
                ApplyOrigin {
                    source: ResolverSource::UNKNOWN,
                    query_floor: 1000,
                    origin_authenticated: false,
                    origin_policy: RecursionPolicy::Undeclared,
                },
                &mut observer,
            )
        });
        assert!(result.is_ok());
        assert_eq!(count, 2);
        assert!(
            counts.all_zero(),
            "observed publication and two fixed snapshots: {counts:?}"
        );
        println!(
            "two_snapshot_event_bytes={}",
            std::mem::size_of_val(&events)
        );
    }

    #[test]
    fn actual_observer_emits_pre_and_atomic_post_for_positive() {
        use crate::dns::cache::grade_key::FamilySnapshot;
        use crate::dns::cache::{Generation, NameIndex};
        use crate::dns::publication::ObservationPhase;
        let mut ws = ResponseWorkspace::default();
        let reply = parse_reply_into(
            &mut ws,
            "sub.example.org",
            Family::A,
            0x41a1,
            &direct_a("sub.example.org", 0x41a1, [9, 9, 9, 9], 120),
        )
        .unwrap();
        let mut cache = Cache::new(1).unwrap();
        let mut schedules = Schedules::new(1).unwrap();
        let name = cache.name_index(0).unwrap();
        let generation = cache.entry(name, Family::A).unwrap().generation();
        let mut events: [Option<(ObservationPhase, u64, FamilySnapshot, FamilySnapshot)>; 2] =
            [None; 2];
        let mut count = 0;
        {
            let mut observer = |phase, cache: &Cache, name: NameIndex, now| {
                events[count] = Some((
                    phase,
                    now,
                    cache.family_snapshot(name, Family::A, now).unwrap(),
                    cache.family_snapshot(name, Family::Aaaa, now).unwrap(),
                ));
                count += 1;
            };
            reply
                .observe()
                .apply_observed(
                    &mut cache,
                    &mut schedules,
                    crate::dns::publication::ApplyContext {
                        index: 0,
                        generation,
                        receipt: 1000,
                        now: 1001,
                        query_family: Some(Family::A),
                        other_generation: Some(Generation::INITIAL),
                    },
                    ApplyOrigin {
                        source: ResolverSource::index(0).unwrap(),
                        query_floor: 1000,
                        origin_authenticated: false,
                        origin_policy: RecursionPolicy::Undeclared,
                    },
                    &mut observer,
                )
                .unwrap();
        }
        assert_eq!(count, 2, "one before and one after callback are required");
        let (before_phase, before_secs, before_a, before_aaaa) = events[0].unwrap();
        let (after_phase, after_secs, after_a, after_aaaa) = events[1].unwrap();
        assert_eq!(
            (before_phase, after_phase),
            (
                ObservationPhase::BeforeCommit,
                ObservationPhase::AfterCommit
            )
        );
        assert_eq!((before_secs, after_secs), (1001, 1001));
        assert_eq!(before_a.current(), None);
        assert_eq!(after_a.current(), Some(ProofClass::Trusted));
        assert_eq!(after_a.usable(), 1);
        assert_eq!(before_aaaa, after_aaaa);
    }

    /// Applies one real parsed A reply through [`ObservedReply::apply`] and
    /// returns the published kind and the reply-derived evidence the apply
    /// bound atomically at publication, so each witness drives the actual
    /// reply path instead of a hand-built `ExchangeOutcome` DTO.
    fn apply_positive_reply(
        octets: [u8; 4],
        origin: ApplyOrigin,
        expected_kind: PublishedKind,
        ad: bool,
    ) -> (PublishedKind, crate::dns::cache::evidence::Evidence, usize) {
        let mut ws = ResponseWorkspace::default();
        let mut message = direct_a("sub.example.org", 0x41a1, octets, 120);
        if ad {
            message[3] |= 0x20;
        }
        let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x41a1, &message)
            .expect("validated positive");
        let observed = reply.observe();
        assert_eq!(observed.probe_facts().0, expected_kind);
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let generation = cache.entry(name, Family::A).expect("entry").generation();
        let (kind, _extreme, _incidents) = observed
            .apply(
                &mut cache,
                &mut schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation,
                    receipt: 5_010,
                    now: 5_010,
                    query_family: None,
                    other_generation: None,
                },
                origin,
            )
            .expect("apply");
        assert_eq!(
            kind, expected_kind,
            "applied kind matches the observed reply"
        );
        let entry = cache.entry(name, Family::A).expect("entry");
        let evidence = entry
            .evidence()
            .expect("reply-derived evidence bound at publication");
        let bound = entry.bindings().len();
        (kind, evidence, bound)
    }

    /// A real parsed obsolete NXDOMAIN through the production apply seam is
    /// refused before any cache, schedule, or incident mutation when the
    /// current generations no longer own the query-start snapshot. The
    /// queried family still matches; only the other family advanced, so a
    /// guard that checks both families must refuse (a queried-only guard
    /// could not).
    #[test]
    fn obsolete_nxdomain_rejected_before_publication_mutation() {
        let mut ws = ResponseWorkspace::default();
        let preseed = parse_reply_into(
            &mut ws,
            "sub.example.org",
            Family::A,
            0x4501,
            &direct_a("sub.example.org", 0x4501, [1, 2, 3, 4], 120),
        )
        .expect("validated positive preseed");
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let preseed_generation = cache.entry(name, Family::A).expect("entry").generation();
        preseed
            .observe()
            .apply(
                &mut cache,
                &mut schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation: preseed_generation,
                    receipt: 5_000,
                    now: 5_000,
                    query_family: None,
                    other_generation: None,
                },
                ApplyOrigin {
                    source: ResolverSource::index(1).expect("index"),
                    query_floor: 5_000,
                    origin_authenticated: true,
                    origin_policy: RecursionPolicy::Undeclared,
                },
            )
            .expect("preseed positive applies");
        let queried_start = cache.entry(name, Family::A).expect("entry").generation();
        let other_start = cache.entry(name, Family::Aaaa).expect("entry").generation();
        cache
            .evict_nodata(name, Family::Aaaa)
            .expect("advance the other family only");
        let other_advanced = cache.entry(name, Family::Aaaa).expect("entry").generation();
        assert_ne!(
            other_advanced, other_start,
            "precondition: only the other family advanced after the snapshot"
        );

        let mut msg = header(0x4502, true, 3, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        let nxdomain = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4502, &msg)
            .expect("validated obsolete NXDOMAIN");
        let refused = nxdomain.observe().apply(
            &mut cache,
            &mut schedules,
            crate::dns::publication::ApplyContext {
                index: 0,
                generation: queried_start,
                query_family: Some(Family::A),
                other_generation: Some(other_start),
                receipt: 6_000,
                now: 6_000,
            },
            ApplyOrigin {
                source: ResolverSource::UNKNOWN,
                query_floor: 5_000,
                origin_authenticated: false,
                origin_policy: RecursionPolicy::Undeclared,
            },
        );
        assert!(
            matches!(
                refused,
                Err(crate::dns::wire::DnsError::Cache(
                    crate::dns::cache::CacheError::StaleGeneration
                ))
            ),
            "an NXDOMAIN obsolete for the other family must be refused, got {refused:?}"
        );
        let entry = cache.entry(name, Family::A).expect("entry");
        assert_eq!(
            entry.generation(),
            queried_start,
            "refusal must not advance the queried entry"
        );
        assert!(
            entry.evidence().is_some(),
            "preexisting proof must survive the refusal"
        );
        assert_eq!(
            entry.bindings().len(),
            1,
            "preexisting positive bindings must survive the refusal"
        );
        assert_eq!(
            cache.entry(name, Family::Aaaa).expect("entry").generation(),
            other_advanced,
            "only the deliberate pre-advance mutates the other family"
        );
    }

    fn owned_cache_fixture() -> (Cache, Schedules) {
        let mut ws = ResponseWorkspace::default();
        let preseed = parse_reply_into(
            &mut ws,
            "sub.example.org",
            Family::A,
            0x4501,
            &direct_a("sub.example.org", 0x4501, [1, 2, 3, 4], 120),
        )
        .expect("validated positive preseed");
        let mut cache = Cache::new(2).expect("cache");
        let mut schedules = Schedules::new(2).expect("schedules");
        let name = cache.name_index(0).expect("index");
        let preseed_generation = cache.entry(name, Family::A).expect("entry").generation();
        preseed
            .observe()
            .apply(
                &mut cache,
                &mut schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation: preseed_generation,
                    receipt: 5_000,
                    now: 5_000,
                    query_family: None,
                    other_generation: None,
                },
                ApplyOrigin {
                    source: ResolverSource::index(1).expect("index"),
                    query_floor: 5_000,
                    origin_authenticated: true,
                    origin_policy: RecursionPolicy::Undeclared,
                },
            )
            .expect("preseed positive applies");
        (cache, schedules)
    }

    #[test]
    fn parsed_negative_provenance() {
        let mut ws = ResponseWorkspace::default();
        for (label, rcode, tid) in [("NX", 3u8, 0x5301u16), ("NODATA", 0u8, 0x5302u16)] {
            let mut msg = header(tid, true, rcode, 1, 0, 1, 0);
            msg[3] |= 0x20;
            msg.extend_from_slice(&qname_bytes("sub.example.org"));
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&root_soa_record(300, 60));
            let reply = parse_reply_into(&mut ws, "sub.example.org", Family::A, tid, &msg)
                .expect("validated negative reply");
            assert_eq!(
                reply.supporting_ttl_cap(),
                Some(60),
                "{label} SOA TTL/MINIMUM cap is 60"
            );
            let (mut cache, mut schedules) = owned_cache_fixture();
            let name = cache.name_index(0).expect("index");
            let tracked = cache
                .generations_before_query(name, Family::A)
                .expect("generation snapshot");
            let (kind, _extreme, _incidents) = reply
                .observe()
                .apply(
                    &mut cache,
                    &mut schedules,
                    crate::dns::publication::ApplyContext {
                        index: 0,
                        generation: tracked.queried,
                        receipt: 6_001,
                        now: 6_001,
                        query_family: Some(Family::A),
                        other_generation: Some(tracked.other),
                    },
                    ApplyOrigin {
                        source: ResolverSource::index(1).expect("index"),
                        query_floor: 6_000,
                        origin_authenticated: true,
                        origin_policy: RecursionPolicy::Undeclared,
                    },
                )
                .expect("accepted negative applies");
            assert_eq!(kind, PublishedKind::Negative, "{label} publishes Negative");
            let projected = cache
                .negative_projection(name, Family::A, 6_001)
                .expect("owner projection");
            let evidence = match projected {
                Some(crate::dns::cache::NegativeProof::Nx { evidence, .. }) => {
                    assert_eq!(rcode, 3, "NXDOMAIN projects Nx");
                    evidence
                }
                Some(crate::dns::cache::NegativeProof::NoData { evidence }) => {
                    assert_eq!(rcode, 0, "NODATA projects NoData");
                    evidence
                }
                None => panic!("{label} negative applied but owner projection is None"),
            };
            assert!(evidence.raw_ad(), "AD bit retained in negative evidence");
            assert_eq!(
                evidence.source(),
                ResolverSource::index(1).expect("index"),
                "selected source index 1 retained"
            );
            assert!(!evidence.qualified(), "{label} never production-qualified");
            assert!(
                evidence.origin_authenticated(),
                "{label} authenticated-origin fact retained"
            );
            assert_eq!(
                evidence.class(),
                crate::dns::cache::evidence::ProofClass::Authenticated,
                "{label} complete pin origin classifies Authenticated"
            );
            assert_eq!(
                evidence.evidential_start(),
                6_000,
                "query floor anchors the evidential start"
            );
            assert_eq!(
                evidence.evidential_deadline(),
                Some(6_060),
                "SOA MINIMUM 60 caps the lease at 6060"
            );
            assert!(
                evidence.valid_class(6_050).is_some(),
                "lease is valid inside the 6000..6060 window"
            );
            assert!(
                evidence.valid_class(6_060).is_none(),
                "lease expires exactly at 6060"
            );
            assert_eq!(
                cache
                    .entry(name, Family::A)
                    .expect("entry")
                    .bindings()
                    .len(),
                0,
                "negative application clears A addresses"
            );
        }
    }

    #[test]
    fn nodata_incident_recovery() {
        let mut ws = ResponseWorkspace::default();
        let mut msg = header(0x4700, true, 0, 1, 0, 1, 0);
        msg[3] |= 0x20;
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        let (mut cache, mut schedules) = owned_cache_fixture();
        let name = cache.name_index(0).expect("index");
        let tracked = cache
            .generations_before_query(name, Family::A)
            .expect("query-start generation snapshot");
        schedules
            .note_exchange_failure(
                0,
                Family::A,
                6_000,
                crate::dns::transport::FailureReason::Connect,
            )
            .expect("open the A incident");
        schedules
            .note_exchange_failure(
                0,
                Family::Aaaa,
                6_000,
                crate::dns::transport::FailureReason::Connect,
            )
            .expect("open the AAAA incident");
        let sibling_before = schedules.incident(0, Family::Aaaa);
        assert!(
            sibling_before.is_some(),
            "precondition: the sibling AAAA incident is open before the NODATA"
        );
        let nodata = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4700, &msg)
            .expect("validated NODATA");
        let (_kind, _extreme, incidents) = nodata
            .observe()
            .apply(
                &mut cache,
                &mut schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation: tracked.queried,
                    receipt: 6_001,
                    now: 6_001,
                    query_family: Some(Family::A),
                    other_generation: Some(tracked.other),
                },
                ApplyOrigin {
                    source: ResolverSource::index(1).expect("index"),
                    query_floor: 6_000,
                    origin_authenticated: true,
                    origin_policy: RecursionPolicy::Undeclared,
                },
            )
            .expect("accepted NODATA publishes");
        assert_eq!(
            incidents.per_type,
            [
                PerTypeTransition::Recovered { duration: 1 },
                PerTypeTransition::None,
            ],
            "a validated NODATA recovers only the queried A incident, leaving AAAA open"
        );
        assert_eq!(
            schedules.incident(0, Family::A),
            Some(crate::dns::schedule::TypeIncident::Closed),
            "the queried family incident is closed"
        );
        assert_eq!(
            schedules.incident(0, Family::Aaaa),
            sibling_before,
            "the sibling AAAA incident is exactly unchanged"
        );
    }

    #[test]
    fn guard_fixture() {
        let (cache, _schedules) = owned_cache_fixture();
        let name = cache.name_index(0).expect("index");
        let entry = cache.entry(name, Family::A).expect("entry");
        assert!(entry.evidence().is_some(), "live positive proof bound");
        assert_eq!(entry.bindings().len(), 1, "one address bound");
        let queried = entry.generation();
        let other = cache.entry(name, Family::Aaaa).expect("entry").generation();
        let aaaa = cache.entry(name, Family::Aaaa).expect("entry");
        assert_eq!(entry.generation(), queried, "A generation stable");
        assert_eq!(aaaa.generation(), other, "Aaaa generation stable");
    }

    fn nodata_ownership_message() -> Vec<u8> {
        let mut msg = header(0x4600, true, 0, 1, 0, 1, 0);
        msg.extend_from_slice(&qname_bytes("sub.example.org"));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&soa_record("example.org", 300, 60));
        msg
    }

    fn assert_fixture_families_diverge() {
        let (fixture_cache, _fixture_schedules) = owned_cache_fixture();
        let fixture_name = fixture_cache.name_index(0).expect("index");
        let initial = fixture_cache
            .entry(fixture_name, Family::Aaaa)
            .expect("entry")
            .generation();
        assert_ne!(
            fixture_cache
                .entry(fixture_name, Family::A)
                .expect("entry")
                .generation(),
            initial,
            "fixture advanced A past the initial generation"
        );
    }

    fn nodata_row_setup(
        advance: Option<Family>,
        query_family: Family,
        snapshot_after: bool,
    ) -> (Cache, Schedules, NameIndex, Generations) {
        let (mut cache, schedules) = owned_cache_fixture();
        let name = cache.name_index(0).expect("index");
        let mut pair = cache
            .generations_before_query(name, query_family)
            .expect("query-start snapshot");
        if let Some(family) = advance {
            cache
                .evict_nodata(name, family)
                .expect("deliberate family advance");
        }
        if snapshot_after {
            pair = cache
                .generations_before_query(name, query_family)
                .expect("post-advance snapshot");
        }
        (cache, schedules, name, pair)
    }

    fn apply_nodata(
        cache: &mut Cache,
        schedules: &mut Schedules,
        tracked: Generations,
        query_family: Family,
    ) -> Result<PublishedKind, DnsError> {
        let mut ws = ResponseWorkspace::default();
        let msg = nodata_ownership_message();
        let nodata = parse_reply_into(&mut ws, "sub.example.org", Family::A, 0x4600, &msg)
            .expect("validated NODATA");
        nodata
            .observe()
            .apply(
                cache,
                schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation: tracked.queried,
                    query_family: Some(query_family),
                    other_generation: Some(tracked.other),
                    receipt: 6_000,
                    now: 6_000,
                },
                ApplyOrigin {
                    source: ResolverSource::UNKNOWN,
                    query_floor: 5_000,
                    origin_authenticated: false,
                    origin_policy: RecursionPolicy::Undeclared,
                },
            )
            .map(|(kind, _, _)| kind)
    }

    fn stale_generation_refused(result: &Result<PublishedKind, DnsError>) -> bool {
        matches!(
            result,
            Err(crate::dns::wire::DnsError::Cache(
                crate::dns::cache::CacheError::StaleGeneration
            ))
        )
    }

    #[test]
    fn nodata_generation_ownership_matrix() {
        assert_fixture_families_diverge();
        for (advance, query_family, snapshot_after, reject) in [
            (Some(Family::A), Family::A, false, true),
            (Some(Family::Aaaa), Family::Aaaa, true, true),
            (Some(Family::Aaaa), Family::A, false, false),
        ] {
            let (mut cache, mut schedules, name, pair) =
                nodata_row_setup(advance, query_family, snapshot_after);
            if snapshot_after {
                assert_eq!(pair.queried, pair.other, "A1 == AAAA1 at the mismatch row");
            }
            let cache_baseline = cache;
            let schedules_baseline = schedules;
            let a_after = cache.entry(name, Family::A).expect("entry").generation();
            let aaaa_after = cache.entry(name, Family::Aaaa).expect("entry").generation();
            let result = apply_nodata(&mut cache, &mut schedules, pair, query_family);
            if reject {
                assert!(
                    stale_generation_refused(&result),
                    "obsolete NODATA refused before mutation"
                );
                assert_eq!(
                    schedules, schedules_baseline,
                    "rejected without schedule mutation"
                );
                assert_eq!(cache, cache_baseline, "rejected without cache mutation");
            } else {
                let kind = result.expect("accepted NODATA publishes");
                assert_eq!(kind, PublishedKind::Negative, "queried Negative published");
                let accepted_entry = cache.entry(name, Family::A).expect("entry");
                assert_ne!(
                    accepted_entry.generation(),
                    a_after,
                    "Negative publish advanced A"
                );
                assert_eq!(accepted_entry.bindings().len(), 0, "A bindings cleared");
                assert!(
                    accepted_entry.evidence().is_none(),
                    "A positive evidence cleared"
                );
                assert_eq!(
                    cache.entry(name, Family::Aaaa).expect("entry").generation(),
                    aaaa_after,
                    "other family retained; no all-family NX evict"
                );
            }
        }
    }

    #[test]
    fn eligible_positive_binds_reply_derived_evidence_witnesses() {
        let (_kind, evidence, bound) = apply_positive_reply(
            [93, 184, 216, 34],
            ApplyOrigin {
                source: ResolverSource::index(1).expect("index"),
                query_floor: 5_000,
                origin_authenticated: true,
                origin_policy: RecursionPolicy::Undeclared,
            },
            PublishedKind::ResolvedPositive,
            false,
        );
        assert_eq!(bound, 1, "the eligible positive publishes one address");
        assert!(!evidence.raw_ad(), "raw AD witness from the same reply");
        assert_eq!(
            evidence.source(),
            ResolverSource::index(1).expect("index"),
            "actual-selected-source witness"
        );
        assert_eq!(
            evidence.evidential_start(),
            5_000,
            "query-start floor witness"
        );
        assert_eq!(
            evidence.raw_supporting_ttl(),
            Some(120),
            "support-TTL cap witness"
        );
        assert_eq!(
            evidence.class(),
            crate::dns::cache::evidence::ProofClass::Authenticated,
            "completed strict-pin origin with an attributable source is Authenticated"
        );
    }

    #[test]
    fn ineligible_positive_still_binds_reply_derived_evidence() {
        let (kind, evidence, bound) = apply_positive_reply(
            [10, 0, 0, 1],
            ApplyOrigin {
                source: ResolverSource::index(1).expect("index"),
                query_floor: 5_000,
                origin_authenticated: true,
                origin_policy: RecursionPolicy::Undeclared,
            },
            PublishedKind::NoEligible,
            false,
        );
        assert_eq!(kind, PublishedKind::NoEligible);
        assert_eq!(
            bound, 0,
            "an all-ineligible positive publishes zero addresses"
        );
        assert_eq!(
            evidence.raw_supporting_ttl(),
            Some(120),
            "an all-ineligible positive still binds the same reply-derived evidence, never a silent None"
        );
        assert_eq!(evidence.evidential_start(), 5_000);
    }

    fn authenticated_preseed() -> (Cache, Schedules, PublishedKind) {
        use crate::dns::cache::evidence::AssuranceRequirement;

        let mut ws = ResponseWorkspace::default();
        let (mut cache, mut schedules) = (
            Cache::with_requirement(2, AssuranceRequirement::ResolverAuthenticated)
                .expect("strong requirement cache"),
            Schedules::new(2).expect("schedules"),
        );
        let name = cache.name_index(0).expect("index");
        let generation = cache.entry(name, Family::A).expect("entry").generation();
        let preseed = parse_reply_into(
            &mut ws,
            "sub.example.org",
            Family::A,
            0x4601,
            &direct_a("sub.example.org", 0x4601, [1, 2, 3, 4], 1200),
        )
        .expect("validated authenticated preseed");
        let (kind, _extreme, _incidents) = preseed
            .observe()
            .apply(
                &mut cache,
                &mut schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation,
                    receipt: 5_000,
                    now: 5_000,
                    query_family: None,
                    other_generation: None,
                },
                ApplyOrigin {
                    source: ResolverSource::index(1).expect("index"),
                    query_floor: 5_000,
                    origin_authenticated: true,
                    origin_policy: RecursionPolicy::Undeclared,
                },
            )
            .expect("still-valid authenticated positive publishes");
        (cache, schedules, kind)
    }

    fn assert_authenticated_seed(cache: Cache, name: NameIndex, kind: PublishedKind) {
        assert_eq!(
            kind,
            PublishedKind::ResolvedPositive,
            "auth preseed publishes"
        );
        let proof = cache.entry(name, Family::A).expect("entry").evidence();
        assert_eq!(
            proof.map(|ev| ev.valid_class(6_000)),
            Some(Some(ProofClass::Authenticated)),
            "seed holds a still-valid authenticated proof"
        );
        assert_eq!(
            cache
                .entry(name, Family::A)
                .expect("entry")
                .bindings()
                .len(),
            1,
            "seed leaves a fresh binding"
        );
        assert_eq!(
            cache.entry(name, Family::A).expect("entry").state(6_000),
            crate::dns::cache::EntryState::Fresh,
            "seed entry is observed fresh at the rejection point"
        );
    }

    fn apply_below_minimum(
        ws: &mut ResponseWorkspace,
        msg: &[u8],
        tid: u16,
        cache: &mut Cache,
        schedules: &mut Schedules,
        tracked: Generations,
    ) -> Result<(), DnsError> {
        let reply = parse_reply_into(ws, "sub.example.org", Family::A, tid, msg)
            .expect("validated below-minimum reply");
        reply
            .observe()
            .apply(
                cache,
                schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation: tracked.queried,
                    receipt: 6_000,
                    now: 6_000,
                    query_family: Some(Family::A),
                    other_generation: Some(tracked.other),
                },
                ApplyOrigin {
                    source: ResolverSource::index(1).expect("index"),
                    query_floor: 6_000,
                    origin_authenticated: false,
                    origin_policy: RecursionPolicy::Undeclared,
                },
            )
            .map(|_| ())
    }

    #[test]
    fn below_minimum_publication_preserves_owned_state_under_strong_requirement() {
        use crate::dns::cache::CacheError;

        let mut ws = ResponseWorkspace::default();
        let (cache, schedules, kind) = authenticated_preseed();
        let name = cache.name_index(0).expect("index");
        assert_authenticated_seed(cache, name, kind);
        let cache_baseline = cache;
        let schedules_baseline = schedules;

        let cases = [
            ("positive", 0x4602u16),
            ("nxdomain", 0x4603u16),
            ("nodata", 0x4604u16),
        ];
        for (label, tid) in cases {
            let (mut cache, mut schedules) = (cache_baseline, schedules_baseline);
            let name = cache.name_index(0).expect("index");
            let tracked = cache
                .generations_before_query(name, Family::A)
                .expect("generation snapshot");
            let msg = match label {
                "positive" => direct_a("sub.example.org", tid, [5, 6, 7, 8], 120),
                "nxdomain" | "nodata" => {
                    let mut m = header(
                        tid,
                        true,
                        if label == "nxdomain" { 3u8 } else { 0u8 },
                        1,
                        0,
                        1,
                        0,
                    );
                    m[3] |= 0x20;
                    m.extend_from_slice(&qname_bytes("sub.example.org"));
                    m.extend_from_slice(&1u16.to_be_bytes());
                    m.extend_from_slice(&1u16.to_be_bytes());
                    m.extend_from_slice(&root_soa_record(300, 60));
                    m
                }
                other => panic!("unknown fixture label: {other}"),
            };
            let result =
                apply_below_minimum(&mut ws, &msg, tid, &mut cache, &mut schedules, tracked);
            assert!(
                matches!(
                    result,
                    Err(DnsError::Cache(CacheError::InsufficientAssurance))
                ),
                "{label}: below-minimum candidate rejected with the typed insufficient-assurance error"
            );
            assert_eq!(cache, cache_baseline, "{label}: cache untouched");
            assert_eq!(
                schedules, schedules_baseline,
                "{label}: schedules untouched"
            );
        }
    }

    #[test]
    fn stale_generation_precedes_insufficient_assurance_for_strong_cache() {
        use crate::dns::cache::CacheError;
        use crate::dns::cache::evidence::AssuranceRequirement;
        use crate::dns::schedule::Soa;
        use crate::dns::wire::DnsError;
        let (mut cache, schedules) = (
            Cache::with_requirement(2, AssuranceRequirement::ResolverAuthenticated)
                .expect("strong-requirement cache"),
            Schedules::new(2).expect("schedules"),
        );
        let name = cache.name_index(0).expect("index");
        let tracked = cache
            .generations_before_query(name, Family::A)
            .expect("query-start snapshot");
        cache
            .evict_nodata(name, Family::A)
            .expect("advance the queried A generation past its snapshot");
        assert_ne!(
            cache.entry(name, Family::A).expect("entry").generation(),
            tracked.queried,
            "precondition: A advanced past the INITIAL snapshot"
        );
        let other_now = cache.entry(name, Family::Aaaa).expect("entry").generation();
        assert_eq!(other_now, tracked.other, "other snapshot remains current");
        let addr = crate::eligibility::NumericAddr::V4(std::net::Ipv4Addr::new(5, 6, 7, 8));
        let baseline = cache;
        let baseline_sched = schedules;
        let soa = Soa::new(300, 60);
        let no_data = ExchangeOutcome::NoData {
            family: Family::A,
            soa: Some(soa),
        };
        let positive = ExchangeOutcome::Positive {
            family: Family::A,
            bindings: BindingList::from_slice(&[addr]).expect("list"),
            ttl: 120,
        };
        let cases = [
            ("positive", positive),
            ("nxdomain", ExchangeOutcome::NxDomain { soa: Some(soa) }),
            (
                "nodata",
                ExchangeOutcome::NoData {
                    family: Family::A,
                    soa: Some(soa),
                },
            ),
        ];
        for (label, outcome) in cases {
            let (mut cache, mut schedules) = (baseline, baseline_sched);
            let refused = crate::dns::publication::apply_route(
                &mut cache,
                &mut schedules,
                crate::dns::publication::ApplyContext {
                    index: 0,
                    generation: tracked.queried,
                    receipt: 6_000,
                    now: 6_000,
                    query_family: Some(Family::A),
                    other_generation: Some(tracked.other),
                },
                &outcome,
                None,
            );
            let Err(DnsError::Cache(error)) = refused else {
                panic!("{label}: stale refusal precedes the assurance gate")
            };
            assert_eq!(error, CacheError::StaleGeneration, "{label}: exact stale");
            assert_eq!(cache, baseline, "{label}: cache untouched");
            assert_eq!(schedules, baseline_sched, "{label}: schedules untouched");
        }
        let (mut cache, mut schedules) = (baseline, baseline_sched);
        let refused = crate::dns::publication::apply_route(
            &mut cache,
            &mut schedules,
            crate::dns::publication::ApplyContext {
                index: 0,
                generation: other_now,
                receipt: 6_000,
                now: 6_000,
                query_family: Some(Family::Aaaa),
                other_generation: Some(other_now),
            },
            &no_data,
            None,
        );
        let Err(DnsError::Cache(error)) = refused else {
            panic!("NoData-A on a current AAAA snapshot is stale before policy")
        };
        assert_eq!(
            error,
            CacheError::StaleGeneration,
            "family-mismatch stale precedes assurance"
        );
        assert_eq!(cache, baseline, "cache untouched");
        assert_eq!(schedules, baseline_sched, "schedules untouched");
    }

    #[test]
    fn declared_policy_provenance_prefers_delegated_else_authenticated() {
        let origin = |policy| ApplyOrigin {
            source: ResolverSource::index(1).expect("index"),
            query_floor: 5_000,
            origin_authenticated: true,
            origin_policy: policy,
        };
        let (_, evidence, _) = apply_positive_reply(
            [93, 184, 216, 34],
            origin(RecursionPolicy::RootValidatingNoStale),
            PublishedKind::ResolvedPositive,
            true,
        );
        assert_eq!(
            evidence.class(),
            ProofClass::Delegated,
            "declared policy + authenticated origin + AD1 is Delegated"
        );
        let (_, evidence, _) = apply_positive_reply(
            [93, 184, 216, 34],
            origin(RecursionPolicy::Undeclared),
            PublishedKind::ResolvedPositive,
            true,
        );
        assert_eq!(
            evidence.class(),
            ProofClass::Authenticated,
            "undeclared policy never production-qualified"
        );
        let (_, evidence, _) = apply_positive_reply(
            [93, 184, 216, 34],
            origin(RecursionPolicy::RootValidatingNoStale),
            PublishedKind::ResolvedPositive,
            false,
        );
        assert_eq!(
            evidence.class(),
            ProofClass::Authenticated,
            "declared policy without AD not promoted"
        );
    }
}

/// The fixed query identity every property parse replays against.
const PROPERTY_TID: u16 = 0x4137;

/// The observation facts bound to one reply parse: extreme-TTL flag, raw AD
/// bit, and conservative supporting-TTL cap.
#[derive(Debug, PartialEq, Eq)]
struct Observation {
    extreme_ttl: bool,
    raw_ad: bool,
    supporting_ttl_cap: Option<u32>,
}

struct ObservedParse {
    outcome: Result<ExchangeOutcome, DnsError>,
    observation: Option<Observation>,
}

/// Parses one reply through the same entry the reply tests use, keeping the
/// observation facts bound to that same parse. The caller owns the workspace so
/// a property can compare two parses through one reused workspace.
fn parse_with_observation(
    ws: &mut ResponseWorkspace,
    zones: &BailiwickZones,
    msg: &[u8],
) -> ObservedParse {
    match ParsedReply::parse_reply(
        ws,
        zones,
        &fqdn("sub.example.org"),
        Family::A,
        PROPERTY_TID,
        msg,
    ) {
        Ok(reply) => {
            let observation = Observation {
                extreme_ttl: reply.extreme_ttl(),
                raw_ad: reply.raw_ad_fact(),
                supporting_ttl_cap: reply.supporting_ttl_cap(),
            };
            ObservedParse {
                outcome: Ok(reply.outcome),
                observation: Some(observation),
            }
        }
        Err(err) => ObservedParse {
            outcome: Err(err),
            observation: None,
        },
    }
}

/// Parses `msg` twice through one workspace that has already parsed an
/// unrelated valid reply, and asserts both parses classify and observe
/// identically. The reuse is structural: the claim is that determinism does not
/// depend on a pristine workspace, not that any particular workspace field is
/// reset. The per-field reset contract is pinned deterministically by
/// `parse_reply_binds_its_own_flag_and_payload_across_workspace_reuse`.
fn assert_stable_parse(msg: &[u8]) {
    let cfg = config();
    let zones = BailiwickZones::from_allowlist(cfg.allowlist(), cfg.cname_bailiwick())
        .expect("validated config keeps suffix count within ALLOWLIST_MAX");
    let primer = direct_a("other.test", 0x7777, [198, 51, 100, 9], 60);
    let mut ws = ResponseWorkspace::default();
    ParsedReply::parse_reply(
        &mut ws,
        &zones,
        &fqdn("other.test"),
        Family::A,
        0x7777,
        &primer,
    )
    .expect("the unrelated primer reply is valid");

    let first = parse_with_observation(&mut ws, &zones, msg);
    let second = parse_with_observation(&mut ws, &zones, msg);
    assert_eq!(
        first.outcome, second.outcome,
        "two parses of identical bytes must classify identically"
    );
    assert_eq!(
        first.observation, second.observation,
        "two parses of identical bytes must observe identically"
    );
}

/// Totality and determinism: arbitrary attacker bytes never panic the reply
/// parser, and identical bytes with the fixed tid, fqdn and family always
/// classify and observe identically — both for raw bytes and for a
/// well-formed question followed by arbitrary record-section bytes.
#[hegel::test(derandomize = true)]
fn dns_reply_parser_is_total_and_deterministic(tc: hegel::TestCase) {
    let mut raw = tc.draw(hegel::generators::binary().max_size(512));
    let [tid_hi, tid_lo] = PROPERTY_TID.to_be_bytes();
    if raw.len() >= 2 {
        raw[0] = tid_hi;
        raw[1] = tid_lo;
    }
    assert_stable_parse(&raw);

    let tail = tc.draw(hegel::generators::binary().max_size(512));
    let counters = tail.first().copied().unwrap_or(0);
    let mut reply = header(
        PROPERTY_TID,
        true,
        0,
        1,
        u16::from(counters & 3),
        u16::from((counters >> 2) & 3),
        u16::from((counters >> 4) & 3),
    );
    reply.extend_from_slice(&qname_bytes("sub.example.org"));
    reply.extend_from_slice(&family_qtype(Family::A).to_be_bytes());
    reply.extend_from_slice(&CLASS_IN.to_be_bytes());
    reply.extend_from_slice(&tail);
    assert_stable_parse(&reply);
}
