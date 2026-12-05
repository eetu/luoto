//! Upstream connections kept for the next client connection to the same place, so a new
//! socket from the sandbox skips the DNS lookup, connect and TLS handshake. A connection gets
//! here only from a request the policy allowed, which dialed it (resolved, vetted, connected)
//! or used it, and leaves only for a request the policy allowed that fits it: the same
//! destination, a reach its dial was vetted for, and the policy it was dialed under. Applying
//! a policy empties the pool; requests carry nothing of each other but the connection.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hyper::client::conn::{http1 as client1, http2 as client2};

use crate::body::Body;
use crate::handler::Target;
use crate::state::lock;
use crate::upstream::Reach;

/// Connections of each protocol kept at once, oldest closed first: the descriptors they hold
/// are kept back from the client connections' (`limits::Limits::fit`).
pub const POOLED: usize = 32;
/// How long a connection waits here for its next request: less than servers commonly keep
/// one open unused, so it is rarely closed under a request.
const IDLE: Duration = Duration::from_secs(30);
/// Destinations remembered as answering an offer of HTTP/2 with HTTP/1.1.
const H1_ONLY: usize = 64;

/// Where an upstream connection goes.
#[derive(Clone, PartialEq)]
pub struct Dest {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl Dest {
    pub fn of(t: &Target) -> Self {
        Dest {
            host: t.host.clone(),
            port: t.port,
            tls: t.tls,
        }
    }
}

/// An upstream connection kept for later requests, with what its dial could reach and the
/// policy it was dialed under ([`Pool::generation`]): a request uses it only where its own
/// decision allows as much, under the same policy.
pub struct Kept<S> {
    pub dest: Dest,
    pub reach: Reach,
    pub generation: u64,
    pub sender: S,
}

impl<S> Kept<S> {
    pub fn fits(&self, dest: &Dest, reach: Reach, generation: u64) -> bool {
        self.dest == *dest && self.reach.serves(reach) && self.generation == generation
    }
}

#[derive(Default)]
pub struct Pool {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    generation: u64,
    /// Between requests, oldest first.
    h1: VecDeque<(Kept<client1::SendRequest<Body>>, Instant)>,
    /// Left by the client connections that used them, oldest first.
    h2: VecDeque<(Kept<client2::SendRequest<Body>>, Instant)>,
    h1_only: VecDeque<Dest>,
}

impl Inner {
    fn prune(&mut self) {
        let fresh = |since: &Instant| since.elapsed() < IDLE;
        self.h1
            .retain(|(k, since)| fresh(since) && !k.sender.is_closed());
        self.h2
            .retain(|(k, since)| fresh(since) && !k.sender.is_closed());
    }
}

impl Pool {
    /// The policy in force, as connections are stamped with it: read together with the policy
    /// (`State::policy_pooled`), so a connection never outlives here the policy it was dialed
    /// under.
    pub fn generation(&self) -> u64 {
        lock(&self.inner).generation
    }

    /// Close every kept connection and let none dialed before now in: a policy was applied.
    pub fn flush(&self) {
        let dropped = {
            let mut inner = lock(&self.inner);
            inner.generation += 1;
            inner.h1_only.clear();
            (std::mem::take(&mut inner.h1), std::mem::take(&mut inner.h2))
        };
        drop(dropped);
    }

    pub fn take_h1(
        &self,
        dest: &Dest,
        reach: Reach,
        generation: u64,
    ) -> Option<Kept<client1::SendRequest<Body>>> {
        let mut inner = lock(&self.inner);
        inner.prune();
        let i = inner
            .h1
            .iter()
            .rposition(|(k, _)| k.fits(dest, reach, generation))?;
        inner.h1.remove(i).map(|(k, _)| k)
    }

    pub fn put_h1(&self, kept: Kept<client1::SendRequest<Body>>) {
        let mut inner = lock(&self.inner);
        if kept.generation == inner.generation && !kept.sender.is_closed() {
            inner.h1.push_back((kept, Instant::now()));
        }
        inner.prune();
        while inner.h1.len() > POOLED {
            inner.h1.pop_front();
        }
    }

    pub fn take_h2(
        &self,
        dest: &Dest,
        reach: Reach,
        generation: u64,
    ) -> Option<Kept<client2::SendRequest<Body>>> {
        let mut inner = lock(&self.inner);
        inner.prune();
        let i = inner
            .h2
            .iter()
            .rposition(|(k, _)| k.fits(dest, reach, generation))?;
        inner.h2.remove(i).map(|(k, _)| k)
    }

    pub fn put_h2(&self, kept: Kept<client2::SendRequest<Body>>) {
        let mut inner = lock(&self.inner);
        if kept.generation == inner.generation && !kept.sender.is_closed() {
            inner.h2.push_back((kept, Instant::now()));
        }
        inner.prune();
        while inner.h2.len() > POOLED {
            inner.h2.pop_front();
        }
    }

    pub fn h1_only(&self, dest: &Dest, generation: u64) -> bool {
        let inner = lock(&self.inner);
        inner.generation == generation && inner.h1_only.contains(dest)
    }

    pub fn set_h1_only(&self, dest: &Dest, generation: u64) {
        let mut inner = lock(&self.inner);
        if inner.generation == generation && !inner.h1_only.contains(dest) {
            inner.h1_only.push_back(dest.clone());
            if inner.h1_only.len() > H1_ONLY {
                inner.h1_only.pop_front();
            }
        }
    }

    /// Close what has waited past [`IDLE`], though no request comes to take it.
    pub async fn reap(&self) {
        let mut tick = tokio::time::interval(IDLE);
        loop {
            tick.tick().await;
            lock(&self.inner).prune();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper_util::rt::TokioIo;

    /// A connection to nobody that answers: the server's end comes with it.
    async fn h1() -> (client1::SendRequest<Body>, tokio::io::DuplexStream) {
        let (ours, theirs) = tokio::io::duplex(1024);
        let (sender, conn) = client1::handshake(TokioIo::new(ours)).await.unwrap();
        tokio::spawn(conn);
        (sender, theirs)
    }

    fn to(host: &str, port: u16) -> Dest {
        Dest {
            host: host.into(),
            port,
            tls: true,
        }
    }

    const PUBLIC: Reach = Reach {
        private: false,
        private_only: false,
    };
    const PRIVATE: Reach = Reach {
        private: true,
        private_only: false,
    };

    #[tokio::test]
    async fn a_kept_connection_goes_only_to_a_request_it_fits_under_its_policy() {
        let pool = Pool::default();
        let old = pool.generation();
        let (sender, _server) = h1().await;
        let kept = |sender, generation| Kept {
            dest: to("a.example", 443),
            reach: PRIVATE,
            generation,
            sender,
        };
        pool.put_h1(kept(sender, old));
        assert!(pool.take_h1(&to("b.example", 443), PRIVATE, old).is_none());
        assert!(pool.take_h1(&to("a.example", 80), PRIVATE, old).is_none());
        assert!(
            pool.take_h1(&to("a.example", 443), PUBLIC, old).is_none(),
            "dialed where private addresses were allowed"
        );
        let taken = pool.take_h1(&to("a.example", 443), PRIVATE, old);
        pool.put_h1(taken.expect("it fits"));

        pool.flush();
        let now = pool.generation();
        assert!(pool.take_h1(&to("a.example", 443), PRIVATE, old).is_none());
        assert!(pool.take_h1(&to("a.example", 443), PRIVATE, now).is_none());
        // Nor is one dialed under the policy before let in after.
        let (sender, _server) = h1().await;
        pool.put_h1(kept(sender, old));
        assert!(pool.take_h1(&to("a.example", 443), PRIVATE, now).is_none());
        assert!(pool.take_h1(&to("a.example", 443), PRIVATE, old).is_none());
    }

    #[tokio::test]
    async fn a_connection_its_server_closed_is_not_kept() {
        let pool = Pool::default();
        let g = pool.generation();
        let (sender, server) = h1().await;
        drop(server);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !sender.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        pool.put_h1(Kept {
            dest: to("a.example", 443),
            reach: PUBLIC,
            generation: g,
            sender,
        });
        assert!(pool.take_h1(&to("a.example", 443), PUBLIC, g).is_none());
    }
}
