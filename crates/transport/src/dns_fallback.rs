//! Name lookups that survive a network resolver which refuses n0's hostnames.
//!
//! iroh resolves hostnames - n0's relays and the pkarr server `dns.iroh.link` - with
//! the system's nameservers. On Android those are read from the Wi-Fi network over
//! JNI and queried directly, so the phone's Private DNS setting is never used. Some
//! home routers refuse `dns.iroh.link` outright (seen on a router at 192.168.29.1
//! answering "DNS operation refused", while public resolvers answer it). Then:
//!
//! - the host cannot publish its address, its log repeating
//!   `Failed to publish to pkarr ... dns error: Resolve failed`, and
//! - a phone holding the compact `portty3:` QR, which carries only the NodeId,
//!   cannot look the host up. First pairing fails with
//!   `connect: No addressing information available`.
//!
//! Nobody installing the app should have to change their DNS to pair, so
//! [`dns_resolver`] keeps the system resolver first - normal networks, split-horizon
//! names and captive portals behave exactly as before - and only when that lookup
//! fails or stalls repeats it against public resolvers. What such a fallback query
//! carries is the hostname being resolved (n0's relay and pkarr hosts), never a
//! NodeId: peer lookups stay on HTTPS, see `build_endpoint`.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use iroh::dns::{BoxIter, DnsError, DnsProtocol, DnsResolver, Resolver, TxtRecordData};

/// How long the system resolver gets before the public fallback is asked.
///
/// iroh gives a whole lookup `DNS_TIMEOUT` (3 s), and that budget wraps this
/// resolver - primary attempt and fallback together. A refusal comes back in
/// milliseconds, so this only matters when the system resolver stalls instead.
const PRIMARY_BUDGET: Duration = Duration::from_millis(1400);

/// How long the public fallback gets once the system resolver has failed.
const FALLBACK_BUDGET: Duration = Duration::from_millis(1500);

/// Public resolvers used only after the system resolver failed: Cloudflare and
/// Google, over UDP and TCP (TCP covers a truncated answer and networks that
/// drop outbound UDP to port 53 but allow TCP).
const PUBLIC_NAMESERVERS: [(IpAddr, DnsProtocol); 6] = [
    (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), DnsProtocol::Udp),
    (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), DnsProtocol::Udp),
    (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), DnsProtocol::Tcp),
    (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), DnsProtocol::Tcp),
    (
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        DnsProtocol::Udp,
    ),
    (
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
        DnsProtocol::Udp,
    ),
];

/// The resolver every Portty endpoint uses: the system's nameservers first, the
/// public ones only when the system lookup fails.
pub fn dns_resolver() -> DnsResolver {
    DnsResolver::custom(FallbackResolver::new(DnsResolver::new(), public_resolver()))
}

fn public_resolver() -> DnsResolver {
    DnsResolver::builder()
        .with_nameservers(
            PUBLIC_NAMESERVERS
                .iter()
                .map(|(ip, proto)| (SocketAddr::new(*ip, 53), *proto)),
        )
        .build()
}

/// Resolves through `primary`, and through `fallback` only if `primary` errors or
/// runs out of [`PRIMARY_BUDGET`].
#[derive(Debug, Clone)]
pub struct FallbackResolver {
    primary: DnsResolver,
    fallback: DnsResolver,
}

impl FallbackResolver {
    pub fn new(primary: DnsResolver, fallback: DnsResolver) -> Self {
        Self { primary, fallback }
    }

    async fn lookup<T, F, Fut>(&self, host: String, op: F) -> Result<Vec<T>, DnsError>
    where
        F: Fn(DnsResolver, String, Duration) -> Fut,
        Fut: Future<Output = Result<Vec<T>, DnsError>>,
    {
        let primary = op(self.primary.clone(), host.clone(), PRIMARY_BUDGET);
        let fallback = || op(self.fallback.clone(), host.clone(), FALLBACK_BUDGET);
        first_then_fallback(primary, PRIMARY_BUDGET, fallback, &host).await
    }
}

/// Await `primary` for at most `budget`; on an error or a stall, return
/// `fallback()` instead. `fallback` is only constructed - and so only sends a
/// query - when it is needed.
async fn first_then_fallback<T, E, P, F, FFut>(
    primary: P,
    budget: Duration,
    fallback: F,
    host: &str,
) -> Result<T, E>
where
    P: Future<Output = Result<T, E>>,
    F: FnOnce() -> FFut,
    FFut: Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    match tokio::time::timeout(budget, primary).await {
        Ok(Ok(found)) => return Ok(found),
        Ok(Err(error)) => {
            tracing::debug!(%host, %error, "system DNS lookup failed; asking the public fallback");
        }
        Err(_) => {
            tracing::debug!(%host, ?budget, "system DNS lookup stalled; asking the public fallback");
        }
    }
    fallback().await
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

impl Resolver for FallbackResolver {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        let this = self.clone();
        Box::pin(async move {
            let found = this
                .lookup(host, |resolver, host, budget| async move {
                    let addrs = resolver.lookup_ipv4(host, budget).await?;
                    Ok(addrs
                        .filter_map(|addr| match addr {
                            IpAddr::V4(v4) => Some(v4),
                            IpAddr::V6(_) => None,
                        })
                        .collect())
                })
                .await?;
            Ok(Box::new(found.into_iter()) as BoxIter<Ipv4Addr>)
        })
    }

    fn lookup_ipv6(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        let this = self.clone();
        Box::pin(async move {
            let found = this
                .lookup(host, |resolver, host, budget| async move {
                    let addrs = resolver.lookup_ipv6(host, budget).await?;
                    Ok(addrs
                        .filter_map(|addr| match addr {
                            IpAddr::V6(v6) => Some(v6),
                            IpAddr::V4(_) => None,
                        })
                        .collect())
                })
                .await?;
            Ok(Box::new(found.into_iter()) as BoxIter<Ipv6Addr>)
        })
    }

    fn lookup_txt(&self, host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        let this = self.clone();
        Box::pin(async move {
            let found = this
                .lookup(host, |resolver, host, budget| async move {
                    Ok(resolver.lookup_txt(host, budget).await?.collect())
                })
                .await?;
            Ok(Box::new(found.into_iter()) as BoxIter<TxtRecordData>)
        })
    }

    fn clear_cache(&self) {
        self.primary.clear_cache();
        self.fallback.clear_cache();
    }

    /// Called by iroh after a network change. Resetting the inner resolvers makes
    /// the system one re-read the new network's nameservers (on Android: the new
    /// Wi-Fi's), which is the whole point of keeping it first.
    fn reset(&self) -> Box<dyn Resolver> {
        self.primary.reset();
        self.fallback.reset();
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    const BUDGET: Duration = Duration::from_millis(200);

    #[tokio::test]
    async fn a_working_system_lookup_never_asks_the_fallback() {
        let asked = Arc::new(AtomicBool::new(false));
        let flag = asked.clone();
        let got: Result<&str, String> = first_then_fallback(
            async { Ok("system") },
            BUDGET,
            move || {
                flag.store(true, Ordering::SeqCst);
                async { Ok("public") }
            },
            "example.org",
        )
        .await;
        assert_eq!(got, Ok("system"));
        assert!(
            !asked.load(Ordering::SeqCst),
            "the fallback must not even be built"
        );
    }

    #[tokio::test]
    async fn a_refusing_system_resolver_falls_back_to_the_public_one() {
        // The router at the reporting site answered `dns.iroh.link` with REFUSED.
        let got: Result<&str, String> = first_then_fallback(
            async { Err("DNS operation refused".to_string()) },
            BUDGET,
            || async { Ok("public") },
            "dns.iroh.link",
        )
        .await;
        assert_eq!(got, Ok("public"));
    }

    #[tokio::test]
    async fn a_stalled_system_resolver_falls_back_after_its_budget() {
        let started = std::time::Instant::now();
        let got: Result<&str, String> = first_then_fallback(
            std::future::pending(),
            BUDGET,
            || async { Ok("public") },
            "dns.iroh.link",
        )
        .await;
        assert_eq!(got, Ok("public"));
        let waited = started.elapsed();
        assert!(
            waited >= BUDGET,
            "fell back before the budget ran out: {waited:?}"
        );
        assert!(
            waited < BUDGET * 10,
            "waited far past the budget: {waited:?}"
        );
    }

    #[tokio::test]
    async fn when_both_fail_the_fallback_error_is_reported() {
        let got: Result<&str, String> = first_then_fallback(
            async { Err("refused".to_string()) },
            BUDGET,
            || async { Err("unreachable".to_string()) },
            "dns.iroh.link",
        )
        .await;
        assert_eq!(got, Err("unreachable".to_string()));
    }

    #[test]
    fn the_fallback_budget_fits_inside_irohs_lookup_timeout() {
        // iroh wraps the whole lookup - both attempts - in `DNS_TIMEOUT`.
        assert!(PRIMARY_BUDGET + FALLBACK_BUDGET <= iroh::dns::DNS_TIMEOUT);
    }

    #[test]
    fn the_public_fallback_is_only_public_resolvers() {
        for (ip, _) in PUBLIC_NAMESERVERS {
            let public = match ip {
                IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local()),
                IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unicast_link_local()),
            };
            assert!(public, "{ip} is not a public resolver");
        }
    }
}
