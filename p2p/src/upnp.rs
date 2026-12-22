use core::net::SocketAddr;

use anyhow::Result;
use eth2_libp2p::{ListenAddress, NetworkConfig};
use igd_next::{Gateway, PortMappingProtocol, SearchOptions};
use logging::{info_with_peers, warn_with_peers};

pub struct PortMappings {
    udp_mapping: u16,
}

impl Drop for PortMappings {
    fn drop(&mut self) {
        if let Err(error) = self.remove() {
            warn_with_peers!("Unable to remove UPnP port mappings: {error}");
        }
    }
}

// TCP/QUIC port mappings are covered by `libp2p::upnp`
impl PortMappings {
    pub fn new(network_config: &NetworkConfig) -> Result<Self> {
        let gateway = igd_next::search_gateway(SearchOptions::default())?;
        let external_ip = gateway.get_external_ip()?;
        let udp_port = network_config.listen_addrs().udp_port();
        let upnp_udp_socket_addr = SocketAddr::new(external_ip, udp_port);

        let local_udp_addr = match network_config.listen_addrs() {
            ListenAddress::V4(addr) | ListenAddress::DualStack(addr, _) => {
                addr.discovery_socket_addr()
            }
            ListenAddress::V6(addr) => addr.discovery_socket_addr(),
        };

        gateway.add_port(
            PortMappingProtocol::UDP,
            udp_port,
            local_udp_addr,
            0,
            "grandine-upnp-udp",
        )?;

        info_with_peers!(
            "created UPnP mapping for discovery service {local_udp_addr}/{upnp_udp_socket_addr}"
        );

        Ok(Self {
            udp_mapping: udp_port,
        })
    }

    fn remove(&self) -> Result<()> {
        let gateway = igd_next::search_gateway(SearchOptions::default())?;
        remove_upnp_mapping(&gateway, PortMappingProtocol::UDP, self.udp_mapping);
        Ok(())
    }
}

fn remove_upnp_mapping(gateway: &Gateway, protocol: PortMappingProtocol, external_port: u16) {
    match gateway.remove_port(protocol, external_port) {
        Ok(()) => info_with_peers!("Removed UPnP mapping for {protocol} port {external_port}"),
        Err(error) => {
            warn_with_peers!(
                "Unable to remove UPnP mapping for {protocol} port {external_port}: {error}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use core::{
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };
    use std::{
        io::{Read as _, Write as _},
        net::{TcpListener, UdpSocket},
        sync::Arc,
        thread,
    };

    use super::*;

    // A gateway is found by an unauthenticated SSDP reply, and its description is fetched from the
    // address in that reply. Anyone who can answer the search controls the XML.
    // A parser that recurses into every element would overflow the stack and abort the process.
    #[test]
    fn deeply_nested_gateway_description_is_an_error() -> Result<()> {
        const DEPTH: usize = 100_000;

        let description = format!("{}{}", "<a>".repeat(DEPTH), "</a>".repeat(DEPTH));
        let http = TcpListener::bind("127.0.0.1:0")?;
        let http_port = http.local_addr()?.port();
        let served = Arc::new(AtomicBool::new(false));
        let served_by_thread = Arc::clone(&served);

        thread::spawn(move || -> Result<()> {
            let (mut stream, _) = http.accept()?;
            let mut request = [0; 4096];
            let _ = stream.read(&mut request)?;

            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{description}",
                description.len(),
            )?;

            served_by_thread.store(true, Ordering::SeqCst);

            Ok(())
        });

        let ssdp = UdpSocket::bind("127.0.0.1:0")?;
        let ssdp_addr = ssdp.local_addr()?;

        thread::spawn(move || -> Result<()> {
            let mut search = [0; 1024];
            let (_, searcher) = ssdp.recv_from(&mut search)?;

            let reply = format!(
                "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\n\
                 ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:test\r\n\
                 LOCATION: http://127.0.0.1:{http_port}/description.xml\r\n\r\n",
            );

            ssdp.send_to(reply.as_bytes(), searcher)?;

            Ok(())
        });

        let mut options = SearchOptions::default();

        options.bind_addr = "127.0.0.1:0".parse()?;
        options.broadcast_address = ssdp_addr;
        options.timeout = Some(Duration::from_secs(5));
        // Loopback gateways are not trusted by default.
        options.allowed_gateway_ips = vec!["127.0.0.1".parse()?];

        igd_next::search_gateway(options).expect_err("the only gateway should be skipped");
        assert!(served.load(Ordering::SeqCst));

        Ok(())
    }
}
