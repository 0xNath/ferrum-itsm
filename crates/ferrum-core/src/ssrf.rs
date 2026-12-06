#![forbid(unsafe_code)]

//! Shared SSRF host/IP validation and connect-time public DNS resolution guard.
//!
//! Used by outbound HTTP clients (`ferrum-webhooks`, `ferrum-cmdb`, `ferrum-siem`,
//! `ferrum-ai`) and config validation (`AppConfig::validate`) so URL validation and
//! connect-time DNS resolution share a single source of truth without duplicating
//! IPv4/IPv6 CIDR tables.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Returns `true` if `host` refers to a loopback hostname (`localhost`, `localhost.`)
/// or loopback IP literal (`127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized == "localhost" {
        return true;
    }
    host.trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Returns `true` if `ip` is non-public (private, loopback, link-local, CGNAT,
/// unspecified, multicast, benchmarking, reserved, ULA, IPv4-mapped/compatible,
/// NAT64, or 6to4 wrapping a non-public IPv4 address).
pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => is_disallowed_v6(v6),
    }
}

fn is_disallowed_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || octets[0] == 0 // RFC 1122 "this network" 0.0.0.0/8
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) // IETF protocol assignments 192.0.0.0/24
        || (octets[0] == 198 && (octets[1] & 0b1111_1110) == 18) // Benchmarking 198.18.0.0/15
        || (octets[0] & 0xf0) == 240 // Reserved 240.0.0.0/4
}

fn is_disallowed_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let seg0 = segs[0];
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // Unique local fc00::/7
        || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
        || ip.to_ipv4_mapped().is_some_and(is_disallowed_v4)
    {
        return true;
    }
    // Deprecated IPv4-compatible IPv6 (::a.b.c.d, ::/96)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        if is_disallowed_v4(embedded) {
            return true;
        }
    }
    // NAT64 well-known prefix (64:ff9b::/96)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        if is_disallowed_v4(embedded) {
            return true;
        }
    }
    // 6to4 prefix (2002::/16) wrapping a non-public IPv4
    if seg0 == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        if is_disallowed_v4(embedded) {
            return true;
        }
    }
    false
}

/// Returns `true` if `host` is a local/internal hostname or a non-public IP literal.
pub fn is_disallowed_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return is_disallowed_ip(ip);
    }
    false
}

/// Resolves `host` via the async Tokio resolver and rejects the lookup if ANY resolved
/// address is non-public (defending against DNS-rebinding and split-horizon SSRF).
pub async fn resolve_public_addrs(host: &str) -> io::Result<Vec<SocketAddr>> {
    if is_disallowed_host(host) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SSRF guard blocked disallowed host '{host}'"),
        ));
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, 0)).await?.collect();
    if resolved.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no DNS records resolved for '{host}'"),
        ));
    }
    for addr in &resolved {
        if is_disallowed_ip(addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SSRF DNS guard rejected non-public resolved IP '{}' for host '{host}'",
                    addr.ip()
                ),
            ));
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_non_public_ipv4_ipv6_nat64_6to4_and_hostnames() {
        for bad_host in [
            "localhost",
            "localhost.",
            "sub.localhost.",
            "printer.local.",
            "metadata.google.internal.",
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.1.2.3",
            "192.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "[::1]",
            "[fc00::1]",
            "[fe80::1]",
            "[::ffff:127.0.0.1]",
            "[::127.0.0.1]",
            "[64:ff9b::169.254.169.254]",
            "[2002:0a00:0001::1]",
        ] {
            assert!(
                is_disallowed_host(bad_host),
                "expected '{bad_host}' to be disallowed"
            );
        }

        for ok_host in [
            "api.openai.com",
            "hooks.example.org",
            "93.184.216.34",
            "[2606:2800:220:1:248:1893:25c8:1946]",
        ] {
            assert!(
                !is_disallowed_host(ok_host),
                "expected '{ok_host}' to be allowed"
            );
        }
    }

    #[tokio::test]
    async fn resolve_public_addrs_rejects_loopback_targets() {
        for target in ["localhost", "127.0.0.1", "::1", "0.0.0.0"] {
            let err = resolve_public_addrs(target)
                .await
                .expect_err("loopback/unspecified target must be rejected at resolve time");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }
}
