//! One verified TLS 1.3 connection to an approved destination.
//!
//! No proxy, no connection reuse and no second address: another try is another attempt, and
//! that is for the host to admit.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use keynexus_types::{CanonicalDestination, EgressNetworkPolicy, ProbeResultCode};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};

use crate::http::Incoming;

/// How long a wait lasts before cancellation is looked at again.
const STEP: Duration = Duration::from_millis(50);
/// Threads that may be looking up or connecting, including those nobody waits for any more.
/// The system offers no way to interrupt a lookup, so they are counted instead.
const MAX_DIALS: usize = 8;

/// Looks up the addresses of a host name. May block; the caller stops waiting on its own.
pub trait ResolveHost: Send + Sync {
    /// Returns the addresses in order of preference.
    fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>>;
}

/// The operating system's resolver.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl ResolveHost for SystemResolver {
    fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        Ok((host, 0).to_socket_addrs()?.map(|a| a.ip()).collect())
    }
}

/// How long one attempt may take, and whether anyone still wants it.
pub(crate) struct Budget<'a> {
    pub(crate) deadline: Instant,
    pub(crate) cancelled: &'a dyn Fn() -> bool,
}

impl Budget<'_> {
    /// Time to wait before asking again. Never zero.
    pub(crate) fn step(&self) -> Result<Duration, ProbeResultCode> {
        if (self.cancelled)() {
            return Err(ProbeResultCode::Cancelled);
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left < Duration::from_millis(1) {
            return Err(ProbeResultCode::TransportFailed);
        }
        Ok(left.min(STEP))
    }
}

pub(crate) struct Dialer {
    pub(crate) tls: Arc<ClientConfig>,
    pub(crate) policy: EgressNetworkPolicy,
    pub(crate) resolver: Arc<dyn ResolveHost>,
    pub(crate) running: Arc<AtomicUsize>,
}

/// Gives the place of a dialing thread back, also when it panics.
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Tells a dialing thread that its result is no longer wanted.
struct Abandon(Arc<AtomicBool>);

impl Drop for Abandon {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl Dialer {
    /// Connects and completes certificate and name verification. Sends nothing else.
    pub(crate) fn dial(
        &self,
        destination: &CanonicalDestination,
        budget: &Budget<'_>,
    ) -> Result<Connection, ProbeResultCode> {
        let name = ServerName::try_from(destination.tls_server_name().to_string())
            .map_err(|_| ProbeResultCode::BindingMismatch)?;
        let sock = self.connect(destination, budget)?;
        // The address that was reached, not the one that was meant.
        let peer = sock
            .peer_addr()
            .map_err(|_| ProbeResultCode::TransportFailed)?;
        if peer.port() != destination.port() || self.policy.validate_resolved_ip(peer.ip()).is_err()
        {
            return Err(ProbeResultCode::BindingMismatch);
        }
        let _ = sock.set_nodelay(true);
        let tls = ClientConnection::new(Arc::clone(&self.tls), name)
            .map_err(|_| ProbeResultCode::TransportFailed)?;
        let mut connection = Connection { tls, sock };
        connection.handshake(budget)?;
        Ok(connection)
    }

    fn connect(
        &self,
        destination: &CanonicalDestination,
        budget: &Budget<'_>,
    ) -> Result<TcpStream, ProbeResultCode> {
        budget.step()?;
        if self.running.fetch_add(1, Ordering::AcqRel) >= MAX_DIALS {
            self.running.fetch_sub(1, Ordering::AcqRel);
            return Err(ProbeResultCode::TransportFailed);
        }
        let place = Place(Arc::clone(&self.running));
        let abandon = Abandon(Arc::default());
        let abandoned = Arc::clone(&abandon.0);
        let (host, port) = (
            destination.tls_server_name().to_string(),
            destination.port(),
        );
        let resolver = Arc::clone(&self.resolver);
        let policy = self.policy.clone();
        let deadline = budget.deadline;
        let (send, receive) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("keynexus-ai-dial".into())
            .spawn(move || {
                let _place = place;
                let result = connect_blocking(&host, port, &*resolver, &policy, || {
                    let left = deadline.saturating_duration_since(Instant::now());
                    (!abandoned.load(Ordering::Acquire) && !left.is_zero()).then_some(left)
                });
                let _ = send.send(result);
            })
            .map_err(|_| ProbeResultCode::TransportFailed)?;
        loop {
            match receive.recv_timeout(budget.step()?) {
                Ok(result) => return result,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(ProbeResultCode::TransportFailed);
                }
            }
        }
    }
}

/// `time_left` is `None` once nobody waits.
fn connect_blocking(
    host: &str,
    port: u16,
    resolver: &dyn ResolveHost,
    policy: &EgressNetworkPolicy,
    time_left: impl Fn() -> Option<Duration>,
) -> Result<TcpStream, ProbeResultCode> {
    const FAILED: ProbeResultCode = ProbeResultCode::TransportFailed;
    let addresses = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => resolver.resolve(host).map_err(|_| FAILED)?,
    };
    if addresses.is_empty() {
        return Err(FAILED);
    }
    let approved = addresses
        .into_iter()
        .find(|&ip| policy.validate_resolved_ip(ip).is_ok())
        .ok_or(ProbeResultCode::BindingMismatch)?;
    let left = time_left().ok_or(FAILED)?;
    TcpStream::connect_timeout(&SocketAddr::new(approved, port), left).map_err(|_| FAILED)
}

/// A connection whose peer has been verified.
pub(crate) struct Connection {
    tls: ClientConnection,
    sock: TcpStream,
}

impl Connection {
    fn handshake(&mut self, budget: &Budget<'_>) -> Result<(), ProbeResultCode> {
        while self.tls.is_handshaking() {
            self.flush(budget)?;
            if self.tls.is_handshaking() {
                self.receive(budget)?;
            }
        }
        self.flush(budget)
    }

    /// Hands over the bytes once. A failure leaves open whether they arrived.
    pub(crate) fn send(
        &mut self,
        bytes: &[u8],
        budget: &Budget<'_>,
    ) -> Result<(), ProbeResultCode> {
        self.tls
            .writer()
            .write_all(bytes)
            .map_err(|_| ProbeResultCode::TransportFailed)?;
        self.flush(budget)
    }

    /// Says goodbye after a check that sends no request.
    pub(crate) fn close(mut self, budget: &Budget<'_>) {
        self.tls.send_close_notify();
        let _ = self.flush(budget);
    }

    pub(crate) fn reading<'a>(&'a mut self, budget: &'a Budget<'a>) -> Reading<'a> {
        Reading {
            connection: self,
            budget,
        }
    }

    fn flush(&mut self, budget: &Budget<'_>) -> Result<(), ProbeResultCode> {
        while self.tls.wants_write() {
            let step = budget.step()?;
            self.sock
                .set_write_timeout(Some(step))
                .map_err(|_| ProbeResultCode::TransportFailed)?;
            match self.tls.write_tls(&mut self.sock) {
                Ok(0) => return Err(ProbeResultCode::TransportFailed),
                Ok(_) => {}
                Err(e) if is_wait(&e) => {}
                Err(_) => return Err(ProbeResultCode::TransportFailed),
            }
        }
        Ok(())
    }

    /// Takes in what arrives next. `false` when the peer has closed the socket.
    fn receive(&mut self, budget: &Budget<'_>) -> Result<bool, ProbeResultCode> {
        let n = loop {
            let step = budget.step()?;
            self.sock
                .set_read_timeout(Some(step))
                .map_err(|_| ProbeResultCode::TransportFailed)?;
            match self.tls.read_tls(&mut self.sock) {
                Ok(n) => break n,
                Err(e) if is_wait(&e) => {}
                Err(_) => return Err(ProbeResultCode::TransportFailed),
            }
        };
        if let Err(error) = self.tls.process_new_packets() {
            // Tell the peer why, if that can be done without waiting long.
            let _ = self.flush(budget);
            return Err(match error {
                rustls::Error::InvalidCertificate(_) => ProbeResultCode::BindingMismatch,
                _ => ProbeResultCode::TransportFailed,
            });
        }
        if n == 0 && self.tls.is_handshaking() {
            return Err(ProbeResultCode::TransportFailed);
        }
        Ok(n > 0)
    }
}

fn is_wait(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

pub(crate) struct Reading<'a> {
    connection: &'a mut Connection,
    budget: &'a Budget<'a>,
}

impl Incoming for Reading<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, ProbeResultCode> {
        loop {
            // Also asked while data keeps arriving, or a slow drip would never end.
            self.budget.step()?;
            match self.connection.tls.reader().read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // The socket ended without the TLS goodbye: the data may be cut.
                Err(_) => return Err(ProbeResultCode::TransportFailed),
            }
            self.connection.flush(self.budget)?;
            self.connection.receive(self.budget)?;
        }
    }
}
