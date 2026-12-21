// The UDP socket, with addresses as the library has them.

use enr::{Address, Endpoint};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

/// How many milliseconds `receive` waits at most.
const WAIT: u64 = 50;

pub struct Network {
    socket: UdpSocket,
    buffer: [u8; 2048],
}

pub fn address(ip: IpAddr) -> Option<Address> {
    match ip {
        IpAddr::V4(ip) => Address::read(&ip.octets()),
        IpAddr::V6(ip) => Address::read(&ip.octets()),
    }
}

fn socket_address(endpoint: &Endpoint) -> SocketAddr {
    let ip = match endpoint.address {
        Address::V4(bytes) => IpAddr::V4(Ipv4Addr::from(bytes)),
        Address::V6(bytes) => IpAddr::V6(Ipv6Addr::from(bytes)),
    };
    SocketAddr::new(ip, endpoint.port)
}

impl Network {
    pub fn new(listen: SocketAddr) -> Result<Network, String> {
        let fail = |error: std::io::Error| format!("{listen}: {error}");
        let socket = UdpSocket::bind(listen).map_err(fail)?;
        socket
            .set_read_timeout(Some(Duration::from_millis(WAIT)))
            .map_err(fail)?;
        Ok(Network {
            socket,
            buffer: [0; 2048],
        })
    }

    pub fn send(&self, to: &Endpoint, packet: &[u8]) -> bool {
        self.socket.send_to(packet, socket_address(to)).is_ok()
    }

    /// The next packet and who sent it, or nothing if none comes for a moment.
    pub fn receive(&mut self) -> Result<Option<(Endpoint, Vec<u8>)>, String> {
        let (length, from) = match self.socket.recv_from(&mut self.buffer) {
            Ok(packet) => packet,
            Err(error) => {
                return match error.kind() {
                    // Linux says the last when a node that we sent to isn't there.
                    ErrorKind::WouldBlock
                    | ErrorKind::TimedOut
                    | ErrorKind::Interrupted
                    | ErrorKind::ConnectionRefused => Ok(None),
                    _ => Err(format!("can't receive: {error}")),
                };
            }
        };
        let Some(address) = address(from.ip()) else {
            return Ok(None);
        };
        let endpoint = Endpoint {
            address,
            port: from.port(),
        };
        let bytes = self.buffer.get(..length).unwrap_or(&[]).to_vec();
        Ok(Some((endpoint, bytes)))
    }
}
