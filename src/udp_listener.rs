//! UDP listener that survives receive errors.
//!
//! Same job as `webrtc_util::conn::conn_udp_listener`, whose read loop ends for good on
//! the first receive error. On Windows, sending to a peer that already closed its socket
//! makes a later receive on our socket fail with `WSAECONNRESET` (10054), so one lost
//! connection was enough to never receive anything again.

use async_trait::async_trait;
use std::{
    any::Any,
    collections::HashMap,
    io::{self, ErrorKind},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc},
    task::JoinHandle,
};
use webrtc_dtls::content::ContentType;
use webrtc_util::{Buffer, Conn, Error, Result, conn::Listener};

const RECEIVE_MTU: usize = 8192;
const LISTEN_BACKLOG: usize = 128;

pub(crate) struct UdpListener {
    socket: Arc<UdpSocket>,
    accept_rx: Mutex<mpsc::Receiver<Arc<UdpConn>>>,
    read_task: JoinHandle<()>,
}

impl UdpListener {
    pub(crate) async fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        let (accept_tx, accept_rx) = mpsc::channel(LISTEN_BACKLOG);
        let read_task = tokio::spawn(read_loop(socket.clone(), accept_tx));
        Ok(Self {
            socket,
            accept_rx: Mutex::new(accept_rx),
            read_task,
        })
    }
}

impl Drop for UdpListener {
    fn drop(&mut self) {
        self.read_task.abort();
    }
}

/// passes incoming datagrams to the connection of their sender
async fn read_loop(socket: Arc<UdpSocket>, accept_tx: mpsc::Sender<Arc<UdpConn>>) {
    let mut conns: HashMap<SocketAddr, Arc<UdpConn>> = HashMap::new();
    let mut buf = vec![0u8; RECEIVE_MTU];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            // a previous send reached a closed port, the socket itself is fine
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {
                log::debug!("a peer closed its connection: {e}");
                continue;
            }
            Err(e) => {
                log::warn!("failed to receive: {e}");
                // don't spin if the error persists
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let packet = &buf[..len];
        let conn = match conns.get(&peer) {
            Some(conn) => conn.clone(),
            None => {
                // only a handshake can start a new connection
                if packet.first() != Some(&(ContentType::Handshake as u8)) {
                    continue;
                }
                let conn = Arc::new(UdpConn {
                    socket: socket.clone(),
                    peer,
                    buffer: Buffer::new(0, 0),
                });
                if accept_tx.try_send(conn.clone()).is_err() {
                    continue;
                }
                conns.insert(peer, conn.clone());
                conn
            }
        };
        let _ = conn.buffer.write(packet).await;
    }
}

#[async_trait]
impl Listener for UdpListener {
    async fn accept(&self) -> Result<(Arc<dyn Conn + Send + Sync>, SocketAddr)> {
        let conn = self.accept_rx.lock().await.recv().await;
        let conn = conn.ok_or(Error::ErrClosedListener)?;
        let peer = conn.peer;
        Ok((conn, peer))
    }

    async fn close(&self) -> Result<()> {
        self.read_task.abort();
        Ok(())
    }

    async fn addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}

/// connection to a single peer over the socket of the listener
struct UdpConn {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    buffer: Buffer,
}

#[async_trait]
impl Conn for UdpConn {
    async fn connect(&self, addr: SocketAddr) -> Result<()> {
        Ok(self.socket.connect(addr).await?)
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        Ok(self.buffer.read(buf, None).await?)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        Ok((self.recv(buf).await?, self.peer))
    }

    async fn send(&self, buf: &[u8]) -> Result<usize> {
        self.send_to(buf, self.peer).await
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize> {
        Ok(self.socket.send_to(buf, target).await?)
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HANDSHAKE: &[u8] = &[ContentType::Handshake as u8, 1, 2, 3];

    async fn connect(listener: &impl Listener) -> (UdpSocket, Arc<dyn Conn + Send + Sync>) {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .connect(listener.addr().await.unwrap())
            .await
            .unwrap();
        client.send(HANDSHAKE).await.unwrap();
        let accept = tokio::time::timeout(Duration::from_secs(5), listener.accept());
        let (conn, peer) = accept.await.expect("listener is dead").unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        (client, conn)
    }

    /// report closed ports on receive, like Windows does by default
    #[cfg(target_os = "linux")]
    fn report_closed_ports(socket: &UdpSocket) {
        use std::os::fd::AsRawFd;
        let on: libc::c_int = 1;
        let ret = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_RECVERR,
                (&raw const on).cast(),
                size_of_val(&on) as libc::socklen_t,
            )
        };
        assert_eq!(ret, 0);
    }

    #[tokio::test]
    async fn accepts_after_sending_to_closed_peer() {
        let listener = UdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        #[cfg(target_os = "linux")]
        report_closed_ports(&listener.socket);

        let (client, conn) = connect(&listener).await;
        drop(client);
        for _ in 0..3 {
            let _ = conn.send(b"pong").await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;

        let (_client, conn) = connect(&listener).await;
        let mut buf = [0; 16];
        let len = conn.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], HANDSHAKE);
    }

    #[tokio::test]
    async fn ignores_unknown_peer_without_handshake() {
        let listener = UdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.addr().await.unwrap();
        stranger.send_to(&[23, 1, 2, 3], addr).await.unwrap();
        // accepts this client, not the stranger
        connect(&listener).await;
    }
}
