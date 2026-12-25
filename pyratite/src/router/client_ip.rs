//! The address a request came from, for rate limiting.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Once;

use axum::extract::ConnectInfo;
use http::{Extensions, HeaderMap};
use uuid::Uuid;

const FORWARDED_FOR: &str = "x-forwarded-for";

/// Who a request is counted against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    Ip(IpAddr),
    /// The address is not known. `service` is the service that sent the
    /// request without stating it.
    Unknown { service: Option<Uuid> },
}

impl From<Option<IpAddr>> for Client {
    fn from(ip: Option<IpAddr>) -> Self {
        ip.map_or(Self::Unknown { service: None }, Self::Ip)
    }
}

/// Reverse proxies whose `X-Forwarded-For` is believed: IP addresses and CIDR
/// ranges. The default trusts none, and then the header is ignored.
///
/// Anything that can connect from one of these addresses can state any client
/// address, so name the proxy or its network as narrowly as possible. Other
/// headers, such as `Forwarded` and `X-Real-IP`, are never read: not every
/// proxy removes them from the client's request.
///
/// Parses from a comma-separated list, such as `10.0.0.5, 172.18.0.0/16`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<Network>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Network {
    address: IpAddr,
    prefix: u32,
}

impl Network {
    fn parse(entry: &str) -> Option<Self> {
        let (address, prefix) = match entry.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.parse::<u32>().ok()?)),
            None => (entry, None),
        };
        let address: IpAddr = address.parse().ok()?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(bits);
        // Peers and forwarded hops are canonicalized too. The first 96
        // bits of a mapped address are the IPv6 mapping prefix.
        let canonical = address.to_canonical();
        let (address, prefix, bits) = if canonical != address {
            (canonical, prefix.checked_sub(96)?, 32)
        } else {
            (address, prefix, bits)
        };
        // A range of everything would let every client state its address.
        (1..=bits).contains(&prefix).then_some(Self { address, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.address, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()) >> (32 - self.prefix) == 0,
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()) >> (128 - self.prefix) == 0,
            _ => false,
        }
    }
}

impl FromStr for TrustedProxies {
    type Err = anyhow::Error;

    fn from_str(list: &str) -> Result<Self, Self::Err> {
        list.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                Network::parse(entry).ok_or_else(|| {
                    anyhow::anyhow!(
                        "{entry:?} is not an IP address or a CIDR range smaller than /0"
                    )
                })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl TrustedProxies {
    /// The client of a request: the peer address, or what a trusted peer's
    /// `X-Forwarded-For` says. `None` when it cannot be known.
    pub(crate) fn client_ip(&self, extensions: &Extensions, headers: &HeaderMap) -> Option<IpAddr> {
        let ConnectInfo(peer) = extensions.get::<ConnectInfo<SocketAddr>>()?;
        let peer = peer.ip().to_canonical();
        if !self.contains(peer) {
            if self.0.is_empty() && is_local(peer) && headers.contains_key(FORWARDED_FOR) {
                warn_unconfigured_proxy();
            }
            return Some(peer);
        }
        // Each proxy appends the address it was called from, so read from the
        // right and stop at the first address that is not a trusted proxy.
        // Whatever the client sent itself is further left and never reached.
        let mut client = peer;
        for line in headers.get_all(FORWARDED_FOR).iter().rev() {
            for entry in line.as_bytes().rsplit(|byte| *byte == b',') {
                let entry = entry.trim_ascii();
                if entry.is_empty() {
                    continue;
                }
                // Written by a trusted proxy that did not know the address.
                client = parse_forwarded(entry)?;
                if !self.contains(client) {
                    return Some(client);
                }
            }
        }
        Some(client)
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|network| network.contains(ip))
    }
}

/// `192.0.2.1`, `192.0.2.1:443`, `2001:db8::1`, `[2001:db8::1]` or
/// `[2001:db8::1]:443`.
fn parse_forwarded(entry: &[u8]) -> Option<IpAddr> {
    let entry = std::str::from_utf8(entry).ok()?;
    let ip = entry
        .parse::<IpAddr>()
        .or_else(|_| entry.parse::<SocketAddr>().map(|addr| addr.ip()))
        .ok()
        .or_else(|| entry.strip_prefix('[')?.strip_suffix(']')?.parse().ok())?;
    Some(ip.to_canonical())
}

fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.segments()[0] & 0xfe00 == 0xfc00,
    }
}

fn warn_unconfigured_proxy() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing::warn!(
            "a request came through a local reverse proxy that is not trusted: everyone \
             behind it shares one address for rate limiting. Name the proxy in \
             PYRATITE_TRUSTED_PROXIES (`trusted_proxies` when embedded)"
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(trusted: &str, peer: Option<&str>, headers: &[(&'static str, &str)]) -> Option<String> {
        let mut extensions = Extensions::new();
        if let Some(peer) = peer {
            extensions.insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4000)));
        }
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(*name, value.parse().unwrap());
        }
        let trusted: TrustedProxies = trusted.parse().unwrap();
        trusted.client_ip(&extensions, &map).map(|ip| ip.to_string())
    }

    #[test]
    fn an_untrusted_peer_is_the_client_whatever_it_sends() {
        let sent = [
            ("x-forwarded-for", "192.0.2.1"),
            ("forwarded", "for=192.0.2.1"),
            ("x-real-ip", "192.0.2.1"),
        ];
        for trusted in ["", "10.0.0.0/8"] {
            let peer = Some("203.0.113.9");
            assert_eq!(client(trusted, peer, &sent).as_deref(), Some("203.0.113.9"));
            assert_eq!(client(trusted, None, &sent), None);
        }
        let peer = Some("::ffff:203.0.113.9");
        assert_eq!(client("", peer, &[]).as_deref(), Some("203.0.113.9"));
    }

    #[test]
    fn a_trusted_proxy_names_the_client() {
        let via = |headers: &[(&'static str, &str)]| {
            client("10.0.0.5, 172.18.0.0/16,2001:db8:5::/48", Some("::ffff:10.0.0.5"), headers)
        };
        for (value, expected) in [
            ("203.0.113.9", "203.0.113.9"),
            // The client's own entries are left of its address.
            ("192.0.2.1, 203.0.113.9", "203.0.113.9"),
            ("nonsense, 10.0.0.5, 203.0.113.9", "203.0.113.9"),
            ("192.0.2.1, 203.0.113.9, 172.18.3.4, 2001:db8:5::1", "203.0.113.9"),
            ("203.0.113.9:4711", "203.0.113.9"),
            ("::ffff:203.0.113.9", "203.0.113.9"),
            ("2001:db8::1", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("203.0.113.9, ", "203.0.113.9"),
            // Only proxies: the furthest one.
            ("172.18.0.9, 10.0.0.5", "172.18.0.9"),
            ("", "10.0.0.5"),
        ] {
            assert_eq!(via(&[("x-forwarded-for", value)]).as_deref(), Some(expected), "{value}");
        }
        for unknown in ["unknown", "192.0.2.1, _hidden", "203.0.113.9, 1.2.3"] {
            assert_eq!(via(&[("x-forwarded-for", unknown)]), None, "{unknown}");
        }
        // Repeated lines are one list, and no other header is read.
        let repeated = [
            ("x-forwarded-for", "192.0.2.1"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-forwarded-for", "172.18.0.9"),
        ];
        assert_eq!(via(&repeated).as_deref(), Some("203.0.113.9"));
        let other = [("forwarded", "for=192.0.2.1"), ("x-real-ip", "192.0.2.1")];
        assert_eq!(via(&other).as_deref(), Some("10.0.0.5"));
    }

    #[test]
    fn mapped_proxy_addresses_match_canonical_peers_and_hops() {
        let trusted = "::ffff:10.0.0.5, ::ffff:172.18.0.0/112";
        let sent = [("x-forwarded-for", "203.0.113.9, ::ffff:172.18.3.4")];
        for peer in ["10.0.0.5", "::ffff:10.0.0.5"] {
            assert_eq!(client(trusted, Some(peer), &sent).as_deref(), Some("203.0.113.9"));
        }
        assert_eq!(client(trusted, Some("172.19.0.1"), &sent).as_deref(), Some("172.19.0.1"));
        for bad in ["::ffff:0.0.0.0/96", "::ffff:10.0.0.0/95", "::ffff:10.0.0.0/129"] {
            assert!(bad.parse::<TrustedProxies>().is_err(), "{bad}");
        }
    }

    #[test]
    fn only_addresses_and_bounded_ranges_are_accepted() {
        assert_eq!("".parse::<TrustedProxies>().unwrap(), TrustedProxies::default());
        for bad in ["0.0.0.0/0", "::/0", "10.0.0.0/33", "::1/129", "traefik", "10.0.0.5,x", "10.0.0.5/"] {
            assert!(bad.parse::<TrustedProxies>().is_err(), "{bad}");
        }
    }
}
