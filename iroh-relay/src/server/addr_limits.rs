//! Per-address connection limits for a relay that strangers can use.
//!
//! [`AddrLimits`] wraps another [`AccessControl`]. Before it asks the
//! inner one, it checks the client's address
//! ([`ClientRequest::client_ip`]): how many of its connections are live,
//! and how many it opened lately. An IPv4 address counts alone. An IPv6
//! address counts by its /64, which one host or one home usually holds.
//! Exempt endpoint ids (a co-located server) skip both limits.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Mutex,
    time::Instant,
};

use iroh_base::EndpointId;

use super::{Access, AccessControl, ClientRequest, ConnectionId, DynAccessControl};

/// The most address buckets kept at once. Full (idle) buckets go first.
const MAX_BUCKETS: usize = 65_536;

/// The limits per client address.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AddrLimitsConfig {
    /// Live connections one address may hold.
    pub max_conns: usize,
    /// New connections one address may open per minute, steady.
    pub conns_per_minute: f64,
    /// New connections one address may open at once.
    pub conns_burst: f64,
}

/// An address's limit key: the IPv4 address, or the IPv6 /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    V4([u8; 4]),
    V6([u16; 4]),
}

fn key_of(ip: IpAddr) -> Key {
    match ip.to_canonical() {
        IpAddr::V4(v4) => Key::V4(v4.octets()),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Key::V6([s[0], s[1], s[2], s[3]])
        }
    }
}

#[derive(Debug, Default)]
struct State {
    live: HashMap<Key, usize>,
    conns: HashMap<ConnectionId, Key>,
    /// (tokens, last refill) per address.
    buckets: HashMap<Key, (f64, Instant)>,
}

/// An [`AccessControl`] that caps each client address, then asks `inner`.
// r[impl relay.addr.limits]
#[derive(Debug)]
pub struct AddrLimits {
    inner: std::sync::Arc<dyn DynAccessControl>,
    cfg: AddrLimitsConfig,
    exempt: HashSet<EndpointId>,
    state: Mutex<State>,
}

impl AddrLimits {
    /// Wraps `inner` with `cfg`. Endpoints in `exempt` skip the limits.
    pub fn new(
        inner: std::sync::Arc<dyn DynAccessControl>,
        cfg: AddrLimitsConfig,
        exempt: impl IntoIterator<Item = EndpointId>,
    ) -> Self {
        Self {
            inner,
            cfg,
            exempt: exempt.into_iter().collect(),
            state: Mutex::new(State::default()),
        }
    }

    /// Takes one slot and one token for `key`, or says which limit is
    /// full.
    fn reserve(&self, key: Key, conn: ConnectionId, now: Instant) -> Result<(), &'static str> {
        let mut st = self.state.lock().expect("poisoned");
        let live = st.live.get(&key).copied().unwrap_or(0);
        if live >= self.cfg.max_conns {
            return Err("too many live connections from your address");
        }
        let (rate, burst) = (self.cfg.conns_per_minute / 60.0, self.cfg.conns_burst);
        let refill = |(t, at): (f64, Instant)| (t + now.duration_since(at).as_secs_f64() * rate).min(burst);
        if !st.buckets.contains_key(&key) && st.buckets.len() >= MAX_BUCKETS {
            st.buckets.retain(|_, b| refill(*b) < burst);
        }
        let tokens = st.buckets.get(&key).copied().map_or(burst, refill);
        if tokens < 1.0 {
            st.buckets.insert(key, (tokens, now));
            return Err("too many new connections from your address");
        }
        st.buckets.insert(key, (tokens - 1.0, now));
        *st.live.entry(key).or_default() += 1;
        st.conns.insert(conn, key);
        Ok(())
    }

    fn release(&self, conn: ConnectionId) {
        let mut st = self.state.lock().expect("poisoned");
        if let Some(key) = st.conns.remove(&conn) {
            if let Some(n) = st.live.get_mut(&key) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    st.live.remove(&key);
                }
            }
        }
    }

    /// Live connections held by `ip`'s address key.
    pub fn live_from(&self, ip: IpAddr) -> usize {
        let st = self.state.lock().expect("poisoned");
        st.live.get(&key_of(ip)).copied().unwrap_or(0)
    }
}

impl AccessControl for AddrLimits {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let limited = !self.exempt.contains(&request.endpoint_id());
        let key = request.client_ip().map(key_of).filter(|_| limited);
        if let Some(key) = key {
            if let Err(why) = self.reserve(key, request.connection_id(), Instant::now()) {
                tracing::info!(ip = ?request.client_ip(), "relay access denied: {why}");
                return Access::Deny {
                    reason: Some(why.to_string()),
                };
            }
        }
        let access = self.inner.on_connect(request).await;
        if key.is_some() && !matches!(access, Access::Allow) {
            self.release(request.connection_id());
        }
        access
    }

    fn on_disconnect(&self, endpoint_id: EndpointId, connection_id: ConnectionId) {
        self.release(connection_id);
        self.inner.on_disconnect(endpoint_id, connection_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_counts_by_its_64() {
        let a: IpAddr = "2001:db8:1:2::5".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::1".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::5".parse().unwrap();
        assert_eq!(key_of(a), key_of(b));
        assert_ne!(key_of(a), key_of(c));
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        assert_eq!(key_of(mapped), key_of("203.0.113.9".parse().unwrap()));
    }

    // r[verify relay.addr.limits]
    #[test]
    fn live_and_new_connections_are_capped() {
        let lim = AddrLimits::new(
            std::sync::Arc::new(super::super::AllowAll),
            AddrLimitsConfig {
                max_conns: 2,
                conns_per_minute: 60.0,
                conns_burst: 3.0,
            },
            [],
        );
        let k = key_of("203.0.113.9".parse().unwrap());
        let now = Instant::now();
        let ids: Vec<ConnectionId> = (0..5).map(|_| ConnectionId::next()).collect();
        assert!(lim.reserve(k, ids[0], now).is_ok());
        assert!(lim.reserve(k, ids[1], now).is_ok());
        assert_eq!(
            lim.reserve(k, ids[2], now),
            Err("too many live connections from your address")
        );
        lim.release(ids[0]);
        assert!(lim.reserve(k, ids[2], now).is_ok());
        lim.release(ids[1]);
        // The burst of 3 is spent: the next one waits for a refill.
        assert_eq!(
            lim.reserve(k, ids[3], now),
            Err("too many new connections from your address")
        );
        let later = now + std::time::Duration::from_secs(2);
        assert!(lim.reserve(k, ids[3], later).is_ok());
        // Another address has its own limits.
        let other = key_of("198.51.100.1".parse().unwrap());
        assert!(lim.reserve(other, ids[4], later).is_ok());
    }
}
