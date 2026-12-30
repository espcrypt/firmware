//! Which SSH keys can be used without a question: those that the app made for
//! a server in the network at home. The vault has the address of that server.

use alloc::{string::ToString, vec::Vec};
use core::net::IpAddr;

use base64::{Engine as _, engine::general_purpose::STANDARD};

/// Whether an address only works inside a network at home, as the app has it.
pub fn inside(host: &str) -> bool {
    match host.split('%').next().unwrap_or("").parse() {
        Ok(IpAddr::V4(ip)) => return ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        Ok(IpAddr::V6(ip)) => return ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
        Err(_) => {}
    }
    let host = host.trim_end_matches('.').to_string().to_ascii_lowercase();
    let ends = [".local", ".lan", ".home", ".internal", ".home.arpa", ".fritz.box"];
    !host.is_empty() && (!host.contains('.') || ends.iter().any(|end| host.ends_with(end)))
}

/// Whether a public key as in authorized_keys is the one of `public`, which
/// the vault keeps another way. The point of a curve or the large number of
/// RSA is the same in both. In the line it is always the last part.
pub fn same_key(line: &str, public: &[u8]) -> bool {
    let Some(raw) = line.split_whitespace().nth(1).and_then(|text| STANDARD.decode(text).ok()) else {
        return false;
    };
    last_part(&raw).is_some_and(|part| public.windows(part.len()).any(|here| here == part))
}

fn last_part(mut key: &[u8]) -> Option<&[u8]> {
    let mut parts = Vec::new();
    while !key.is_empty() {
        let (size, rest) = key.split_first_chunk::<4>()?;
        let (part, rest) = rest.split_at_checked(u32::from_be_bytes(*size) as usize)?;
        parts.push(part);
        key = rest;
    }
    parts.pop().filter(|part| part.len() >= 32)
}
