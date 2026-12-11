//! One-shot IPv4 LAN discovery. Replies supply addresses, not identities.
use std::{
    collections::BTreeSet,
    io,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{net::UdpSocket, time};

pub async fn discover() -> io::Result<Vec<String>> {
    let mut targets = BTreeSet::from([SocketAddr::from((Ipv4Addr::BROADCAST, 7779))]);
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for interface in interfaces {
            if !interface.is_loopback()
                && let if_addrs::IfAddr::V4(addr) = interface.addr
                && let Some(broadcast) = addr.broadcast
            {
                targets.insert(SocketAddr::from((broadcast, 7779)));
            }
        }
    }
    query(targets, Duration::from_millis(1500)).await
}

async fn query(
    targets: impl IntoIterator<Item = SocketAddr>,
    window: Duration,
) -> io::Result<Vec<String>> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.set_broadcast(true)?;
    for target in targets {
        // An interface can disappear or reject broadcast while another works.
        let _ = socket.send_to(b"BACKCHANNEL?", target).await;
    }
    let deadline = time::Instant::now() + window;
    let mut seen = BTreeSet::new();
    let mut addresses = Vec::new();
    let mut buf = [0; 64];
    while let Ok(reply) = time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
        let (n, source) = reply?;
        let Ok(packet) = std::str::from_utf8(&buf[..n]) else {
            continue;
        };
        let mut fields = packet.split_ascii_whitespace();
        if fields.next() != Some("BACKCHANNEL") {
            continue;
        }
        let Some(port) = fields
            .next()
            .and_then(|port| port.parse::<u16>().ok())
            .filter(|port| *port > 0)
        else {
            continue;
        };
        let scheme = match (fields.next(), fields.next()) {
            (None, None) => "",
            (Some("tls"), None) => "tls://",
            _ => continue,
        };
        let addr = format!("{scheme}{}:{port}", source.ip());
        if seen.insert(addr.clone()) {
            addresses.push(addr);
        }
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn collects_valid_unique_replies() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = responder.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0; 64];
            let (n, peer) = responder.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"BACKCHANNEL?");
            for packet in [
                "invalid",
                "BACKCHANNEL 7777 tls",
                "BACKCHANNEL 7777 tls",
                "BACKCHANNEL 7778",
            ] {
                responder.send_to(packet.as_bytes(), peer).await.unwrap();
            }
        });
        assert_eq!(
            query([addr], Duration::from_millis(150)).await.unwrap(),
            ["tls://127.0.0.1:7777", "127.0.0.1:7778"]
        );
        task.await.unwrap();
    }
}
