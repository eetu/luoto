//! The sandbox's only resolver. Env-internal names get real answers; every other name gets
//! a fake address from 198.18.0.0/15 that maps back to the name on the transparent path.
//! No query is ever forwarded, so DNS is not a channel out — and every lookup is visible.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;

use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use lru::LruCache;
use luoto_shared::events::{Event, EventKind, Intake};
use luoto_shared::host::normalize_host;
use luoto_shared::policy::Policy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use crate::limits::{self, DNS_TCP_IDLE};
use crate::state::{State, lock};

const BASE: u32 = u32::from_be_bytes([198, 18, 0, 16]);
const POOL: u32 = (1 << 17) - 32;
const TTL: u32 = 30;

pub struct FakeIps {
    next: u32,
    by_name: LruCache<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
}

impl Default for FakeIps {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeIps {
    pub fn new() -> Self {
        FakeIps {
            next: 0,
            by_name: LruCache::new(NonZeroUsize::new(65_536).expect("nonzero")),
            by_ip: HashMap::new(),
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn is_fake(ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        o[0] == 198 && (o[1] & 0xfe) == 18
    }

    /// Returns the address for `name` and whether it was newly allocated.
    pub fn ip_for(&mut self, name: &str) -> (Ipv4Addr, bool) {
        if let Some(ip) = self.by_name.get(name) {
            return (*ip, false);
        }
        let ip = Ipv4Addr::from(BASE + (self.next % POOL));
        self.next = self.next.wrapping_add(1);
        if let Some(old) = self.by_ip.insert(ip, name.to_string()) {
            self.by_name.pop(&old);
        }
        if let Some((evicted, eip)) = self.by_name.push(name.to_string(), ip)
            && evicted != name
        {
            self.by_ip.remove(&eip);
        }
        (ip, true)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn name_for(&self, ip: Ipv4Addr) -> Option<String> {
        self.by_ip.get(&ip).cloned()
    }
}

/// The reply to `query`, and an event for a name that took a new fake address.
fn reply_to(state: &State, query: &[u8]) -> Option<Vec<u8>> {
    let policy = state.policy();
    let (reply, fresh) = answer(
        &policy,
        state.cfg.gate_ip,
        &mut lock(&state.fake_ips),
        query,
    )?;
    if let Some(name) = fresh {
        state.events.emit(Event {
            kind: Some(EventKind::Dns),
            intake: Some(Intake::Dns),
            host: Some(name),
            message: Some("resolved locally; nothing was sent upstream".into()),
            ..Default::default()
        });
    }
    Some(reply)
}

/// The reply to `query`, and the name it gave a new fake address, if it did.
fn answer(
    policy: &Policy,
    gate_ip: IpAddr,
    fake_ips: &mut FakeIps,
    query: &[u8],
) -> Option<(Vec<u8>, Option<String>)> {
    let msg = Message::from_vec(query).ok()?;
    if msg.metadata.message_type != MessageType::Query {
        return None;
    }
    let mut resp = Message::response(msg.metadata.id, msg.metadata.op_code);
    resp.metadata.recursion_desired = msg.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    // One question a message, as resolvers take it: hundreds in one would each take a fake
    // address and write an event, flushing addresses in use and the events before them.
    let [q] = msg.queries.as_slice() else {
        resp.metadata.response_code = ResponseCode::FormErr;
        return Some((resp.to_vec().ok()?, None));
    };
    resp.add_query(q.clone());
    let raw = q.name().to_ascii();
    let Ok(name) = normalize_host(raw.trim_end_matches('.')) else {
        resp.metadata.response_code = ResponseCode::NXDomain;
        return Some((resp.to_vec().ok()?, None));
    };
    if q.query_type() != RecordType::A {
        // AAAA, HTTPS, SVCB, TXT, …: empty NOERROR so clients fall back to A.
        return Some((resp.to_vec().ok()?, None));
    }
    let gate_v4 = match gate_ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    };
    let internal = policy
        .internal_names
        .iter()
        .find(|n| n.name == name)
        .map(|n| n.ip)
        .or(if name == luoto_shared::GATE_HOST {
            gate_v4
        } else {
            None
        });
    let (ip, fresh) = match internal {
        Some(ip) => (ip, None),
        None => {
            let (ip, fresh) = fake_ips.ip_for(&name);
            (ip, fresh.then_some(name))
        }
    };
    resp.add_answer(Record::from_rdata(q.name().clone(), TTL, RData::A(A(ip))));
    Some((resp.to_vec().ok()?, fresh))
}

pub async fn serve_udp(state: Arc<State>, socket: UdpSocket) {
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        if let Some(reply) = reply_to(&state, &buf[..n]) {
            let _ = socket.send_to(&reply, peer).await;
        }
    }
}

pub async fn serve_tcp(state: Arc<State>, listener: TcpListener) {
    loop {
        let (mut stream, _peer) = limits::accept(&listener).await;
        let Some(slot) = limits::admit(&state, Intake::Dns) else {
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _slot = slot;
            loop {
                let mut len = [0u8; 2];
                if !matches!(
                    timeout(DNS_TCP_IDLE, stream.read_exact(&mut len)).await,
                    Ok(Ok(_))
                ) {
                    return;
                }
                let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                if !matches!(
                    timeout(DNS_TCP_IDLE, stream.read_exact(&mut buf)).await,
                    Ok(Ok(_))
                ) {
                    return;
                }
                let Some(reply) = reply_to(&state, &buf) else {
                    return;
                };
                let mut out = (reply.len() as u16).to_be_bytes().to_vec();
                out.extend_from_slice(&reply);
                if !matches!(
                    timeout(DNS_TCP_IDLE, stream.write_all(&out)).await,
                    Ok(Ok(()))
                ) {
                    return;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ips_are_stable_and_reversible() {
        let mut f = FakeIps::new();
        let (a, fresh) = f.ip_for("example.com");
        assert!(fresh && FakeIps::is_fake(a));
        assert_eq!(f.ip_for("example.com"), (a, false));
        assert_eq!(f.name_for(a).as_deref(), Some("example.com"));
        let (b, _) = f.ip_for("other.test");
        assert_ne!(a, b);
    }

    /// A query for `names`, each of `record` type.
    fn query(names: &[&str], record: RecordType) -> Vec<u8> {
        let mut m = Message::new(7, MessageType::Query, hickory_proto::op::OpCode::Query);
        for n in names {
            let name = hickory_proto::rr::Name::from_ascii(n).unwrap();
            m.add_query(hickory_proto::op::Query::query(name, record));
        }
        m.to_vec().unwrap()
    }

    /// The reply to `q`: its code, the addresses it answers, and the name given a new fake one.
    fn ask(
        policy: &Policy,
        fake: &mut FakeIps,
        q: &[u8],
    ) -> (ResponseCode, Vec<Ipv4Addr>, Option<String>) {
        let gate: IpAddr = "10.255.255.1".parse().unwrap();
        let (reply, fresh) = answer(policy, gate, fake, q).unwrap();
        let m = Message::from_vec(&reply).unwrap();
        assert_eq!(m.metadata.id, 7);
        let ips = m
            .answers
            .iter()
            .map(|r| match &r.data {
                RData::A(a) => a.0,
                other => panic!("an answer of {other:?}"),
            })
            .collect();
        (m.metadata.response_code, ips, fresh)
    }

    #[test]
    fn names_get_fake_addresses_and_only_internal_ones_real() {
        let policy = Policy {
            internal_names: vec![luoto_shared::policy::InternalName {
                name: "db.internal".into(),
                ip: "10.255.255.7".parse().unwrap(),
            }],
            ..Default::default()
        };
        let mut fake = FakeIps::new();

        let (code, ips, fresh) = ask(&policy, &mut fake, &query(&["Example.COM."], RecordType::A));
        assert_eq!(code, ResponseCode::NoError);
        assert!(ips.len() == 1 && FakeIps::is_fake(ips[0]), "{ips:?}");
        assert_eq!(fresh.as_deref(), Some("example.com"));
        assert_eq!(fake.name_for(ips[0]).as_deref(), Some("example.com"));
        // Asked again: the same address, nothing new to report.
        let again = ask(&policy, &mut fake, &query(&["example.com."], RecordType::A));
        assert_eq!(again, (ResponseCode::NoError, ips, None));

        let real = ask(&policy, &mut fake, &query(&["db.internal."], RecordType::A));
        assert_eq!(
            real,
            (
                ResponseCode::NoError,
                vec!["10.255.255.7".parse().unwrap()],
                None
            )
        );
        let gate = format!("{}.", luoto_shared::GATE_HOST);
        let (_, ips, fresh) = ask(&policy, &mut fake, &query(&[&gate], RecordType::A));
        assert_eq!((ips, fresh), (vec!["10.255.255.1".parse().unwrap()], None));
    }

    #[test]
    fn other_records_are_empty_and_one_question_a_message() {
        let policy = Policy::default();
        let mut fake = FakeIps::new();
        for record in [RecordType::AAAA, RecordType::HTTPS, RecordType::TXT] {
            let r = ask(&policy, &mut fake, &query(&["example.com."], record));
            assert_eq!(r, (ResponseCode::NoError, vec![], None), "{record:?}");
        }
        let two = query(&["a.example.", "b.example."], RecordType::A);
        assert_eq!(
            ask(&policy, &mut fake, &two),
            (ResponseCode::FormErr, vec![], None)
        );
        // None of them took an address.
        assert_eq!(fake.ip_for("x.example").0, Ipv4Addr::from(BASE));
    }

    /// However many names come and go, an address names one name, and that name has that
    /// address: the pool wraps and the cache evicts without leaving a stale pair. The names
    /// come from a seeded generator.
    #[test]
    fn a_fake_address_and_its_name_agree_after_the_pool_wraps() {
        let mut rng = crate::screen::props::Rng(0x6661_6b65_5f69_7073);
        let mut fake = FakeIps::new();
        let mut fresh = 0u32;
        let mut n = 0u32;
        while fresh < POOL + 5_000 {
            // Some names asked again and again, kept recent; most new.
            let name = if rng.below(4) == 0 {
                format!("hot{}.test", rng.below(64))
            } else {
                n += 1;
                format!("n{n}.test")
            };
            let (ip, new) = fake.ip_for(&name);
            assert!(FakeIps::is_fake(ip));
            // What the transparent intake reads the address as.
            assert_eq!(fake.name_for(ip), Some(name), "after {fresh} addresses");
            fresh += u32::from(new);
        }
        let mut named = 0;
        for i in 0..POOL {
            let ip = Ipv4Addr::from(BASE + i);
            if let Some(name) = fake.name_for(ip) {
                named += 1;
                assert_eq!(fake.ip_for(&name), (ip, false), "{name}");
            }
        }
        assert!(named > 60_000, "{named} names kept");
    }
}
