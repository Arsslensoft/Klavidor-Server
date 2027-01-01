//! The listener: what stands between a TCP connection and the router.
//!
//! `axum::serve` hands every connection to hyper and limits nothing, and hyper's own timeout for the
//! head of a request starts only after the connection has been sniffed for HTTP/1 or HTTP/2, so a
//! client that connects and sends nothing is never timed out. The accept loop here adds:
//!
//! - a bound on the time until the first request's head has arrived (10 seconds), enforced around
//!   the whole connection, so a client that sends nothing, or a byte at a time, is dropped;
//! - hyper's header-read timeout for the later requests of a kept-alive connection, set above what
//!   a reverse proxy keeps an idle connection for (125 seconds), so the proxy, not this server,
//!   ends an idle connection, and no request is sent down one that is about to close;
//! - a write-progress timeout: a write that moves no data for 60 seconds fails the connection, so a
//!   client that never reads its response doesn't hold the connection (and its buffers) for ever;
//! - a cap on the connections one client address holds (an IPv6 address by its /48), with the
//!   trusted proxies exempt, because behind a proxy every connection comes from the proxy; for
//!   those, the same number caps the requests with a body that one forwarded client has unanswered,
//!   and a quarter of the connection pool caps every request of that client until its answer has
//!   been sent ([`limit_proxied_client`]);
//! - a cap on the answers one client address has unread, so HTTP/2 streams with a shut window
//!   cannot pin memory or open files without bound; further ones are answered 429;
//! - a cap on all connections (4096 by default, and at most three quarters of the open-file limit);
//! - for HTTP/2, which has no header-read timeout in hyper, pings that drop a dead peer, a bound on
//!   the streams and header size of one connection, and a graceful end after it has had no request
//!   in flight for the header-read timeout;
//! - for HTTP/2, where a client that keeps its flow-control window shut leaves no write pending: a
//!   request is in flight until its answer's body has been handed over, an answer that has had
//!   nothing taken from it for five write timeouts (5 minutes) is let go of (its file and held
//!   bytes), and the connection is dropped only when no other request on it is making progress, or
//!   when it doesn't end that long after it was asked to.
//!
//! A connection counts for as long as its socket lives, so a WebSocket, which leaves the HTTP
//! connection when it upgrades, still counts: the permit lives in the socket.

use crate::config::Config;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as ConnectionBuilder;
use kemlock_api_kem::problem::rate_limited;
use kemlock_api_kem::ratelimit::Proxy;
use kemlock_app::privacy::ClientAddr;
use std::collections::HashMap;
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tower::ServiceExt as _;

/// How long a new connection has to get the head of its first request to the server.
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the head of a later request may take to arrive on a kept-alive connection, which is
/// also how long such a connection may sit idle. Above what common proxies keep an idle upstream
/// connection for (Caddy and nginx: 2 minutes and 1 minute), so they close it first.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(125);

/// How long a write may make no progress before the connection is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a stop waits for requests in flight before it ends the connections still open.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// What the listener enforces before a request reaches the router.
#[derive(Debug, Clone)]
pub struct ServeLimits {
    /// How long a connection may take to deliver the head of its first request.
    pub first_request_timeout: Duration,
    /// How long the head of a later request may take, and how long a connection may be idle.
    pub header_read_timeout: Duration,
    /// How long a write may make no progress.
    pub write_timeout: Duration,
    /// How many connections are held at once in all; 0 for no limit.
    pub max_connections: usize,
    /// How many connections one address holds at once; 0 for no limit.
    pub max_connections_per_ip: usize,
    /// How many answers one address may have unread at once; 0 for no limit.
    pub max_answers_per_ip: usize,
    /// Addresses (or blocks of them) the per-address limit doesn't apply to: the trusted proxies.
    pub exempt: Vec<Proxy>,
}

/// The soft limit on open files this process runs under, read from `/proc/self/limits`. `None`
/// where there is no such file (not Linux) or the limit is "unlimited".
fn open_file_limit() -> Option<u64> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    parse_open_file_limit(&limits)
}

/// The soft "Max open files" value of the text of `/proc/self/limits`.
fn parse_open_file_limit(limits: &str) -> Option<u64> {
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max open files"))?;
    line.split_whitespace().nth(3)?.parse().ok()
}

/// `max` connections lowered to what the open-file limit leaves room for: three quarters of it,
/// because a connection holds a descriptor and the database, the files and the outgoing requests
/// need some. 0 (no cap) stays 0, as the operator asked, and an unknown limit changes nothing.
fn within_file_limit(max: usize, limit: Option<u64>) -> usize {
    let Some(limit) = limit else { return max };
    if max == 0 {
        return 0;
    }
    let room = usize::try_from(limit.saturating_mul(3) / 4).unwrap_or(usize::MAX);
    max.min(room.max(1))
}

/// A quarter of `pool`, the connection cap the listener runs after the open-file cut. 0 when
/// the operator asked for no pool cap.
pub(crate) fn proxied_answer_cap(pool: usize) -> usize {
    if pool == 0 {
        0
    } else {
        (pool / 4).max(1)
    }
}

impl ServeLimits {
    pub fn from_config(config: &Config) -> Self {
        Self {
            first_request_timeout: FIRST_REQUEST_TIMEOUT,
            header_read_timeout: HEADER_READ_TIMEOUT,
            write_timeout: WRITE_TIMEOUT,
            max_connections: within_file_limit(config.max_connections, open_file_limit()),
            max_connections_per_ip: config.max_connections_per_ip,
            max_answers_per_ip: if config.max_connections_per_ip == 0 {
                0
            } else {
                config
                    .max_connections_per_ip
                    .max(H2_MAX_CONCURRENT_STREAMS as usize)
            },
            exempt: config.trusted_proxies.clone(),
        }
    }
}

/// How many write timeouts an HTTP/2 answer may sit with nothing taken from it. Far longer than a
/// slow but steady download leaves between two pieces, which share the connection's window with its
/// other streams.
const STALLS_PER_WRITE_TIMEOUT: u32 = 5;

/// The largest piece of an answer handed to the connection at once. A longer one is cut up, so that
/// a client that takes nothing holds the rest here, where it is seen.
const BODY_PIECE: usize = 16 * 1024;

/// The timeouts a connection runs under.
#[derive(Debug, Clone, Copy)]
struct Timeouts {
    first_request: Duration,
    header_read: Duration,
    write: Duration,
    /// How long an HTTP/2 answer may have nothing taken from it.
    stall: Duration,
}

/// Which connections are open, in all and per address.
#[derive(Debug)]
struct Tracker {
    state: Mutex<TrackerState>,
    /// Told when a connection ends, so a full accept loop looks again.
    freed: tokio::sync::Notify,
    max_total: usize,
    max_per_address: usize,
    exempt: Vec<Proxy>,
}

#[derive(Debug, Default)]
struct TrackerState {
    total: usize,
    per_address: HashMap<IpAddr, usize>,
}

/// What a client is counted under: its address, an IPv6 one by its /48 (one site holds a whole /48
/// or more, so counting single addresses, /64s or /56s would count it as many, and one /48 could
/// take every slot).
fn address_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut segments = v6.segments();
            for segment in &mut segments[3..] {
                *segment = 0;
            }
            IpAddr::V6(Ipv6Addr::from(segments))
        }
        v4 => v4,
    }
}

impl Tracker {
    fn new(limits: &ServeLimits) -> Arc<Self> {
        Arc::new(Tracker {
            state: Mutex::new(TrackerState::default()),
            freed: tokio::sync::Notify::new(),
            max_total: limits.max_connections,
            max_per_address: limits.max_connections_per_ip,
            exempt: limits.exempt.clone(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, TrackerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the cap on all connections is reached.
    fn full(&self) -> bool {
        self.max_total > 0 && self.lock().total >= self.max_total
    }

    /// Counts a connection from `peer`, or `None` when that address holds as many as it may.
    fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<Permit> {
        let exempt = self.exempt.iter().any(|proxy| proxy.contains(peer));
        let key = address_key(peer);
        let mut state = self.lock();
        if !exempt
            && self.max_per_address > 0
            && state.per_address.get(&key).copied().unwrap_or(0) >= self.max_per_address
        {
            return None;
        }
        state.total += 1;
        if !exempt {
            *state.per_address.entry(key).or_insert(0) += 1;
        }
        drop(state);
        Some(Permit {
            tracker: Arc::clone(self),
            ip_slot: Arc::new(IpSlot {
                tracker: Arc::clone(self),
                address: Mutex::new((!exempt).then_some(key)),
            }),
        })
    }
}

/// Per-IP portion of a connection's [`Permit`], releasable once the connection upgrades to an
/// authenticated `/kem/v1/live` WebSocket (which is bounded by per-account / per-runner socket
/// caps and still holds the global connection permit until close).
#[derive(Debug)]
struct IpSlot {
    tracker: Arc<Tracker>,
    address: Mutex<Option<IpAddr>>,
}

impl IpSlot {
    fn release(&self) {
        let key = self
            .address
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(key) = key {
            let mut state = self.tracker.lock();
            let gone = match state.per_address.get_mut(&key) {
                Some(count) => {
                    *count = count.saturating_sub(1);
                    *count == 0
                }
                None => false,
            };
            if gone {
                state.per_address.remove(&key);
            }
        }
    }
}

/// One counted connection; it ends when this is dropped.
#[derive(Debug)]
struct Permit {
    tracker: Arc<Tracker>,
    ip_slot: Arc<IpSlot>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.ip_slot.release();
        {
            let mut state = self.tracker.lock();
            state.total = state.total.saturating_sub(1);
        }
        self.tracker.freed.notify_one();
    }
}

/// The answers one client address has not yet taken. HTTP/2 lets one connection hold a hundred
/// streams, so the connection cap alone does not bound unread answers.
#[derive(Debug)]
struct Answers {
    max: usize,
    exempt: Vec<Proxy>,
    open: Mutex<HashMap<IpAddr, usize>>,
}

impl Answers {
    fn new(limits: &ServeLimits) -> Arc<Self> {
        Arc::new(Answers {
            max: limits.max_answers_per_ip,
            exempt: limits.exempt.clone(),
            open: Mutex::new(HashMap::new()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<AnswerPermit> {
        if self.max == 0 || self.exempt.iter().any(|proxy| proxy.contains(peer)) {
            return Some(AnswerPermit {
                answers: None,
                key: address_key(peer),
            });
        }
        let key = address_key(peer);
        let mut open = self.lock();
        let count = open.entry(key).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        drop(open);
        Some(AnswerPermit {
            answers: Some(Arc::clone(self)),
            key,
        })
    }
}

struct AnswerPermit {
    answers: Option<Arc<Answers>>,
    key: IpAddr,
}

impl Drop for AnswerPermit {
    fn drop(&mut self) {
        let Some(answers) = &self.answers else {
            return;
        };
        let mut open = answers.lock();
        if let Some(count) = open.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.key);
            }
        }
    }
}

/// Holds `permit` until the body is handed over or dropped.
struct HeldAnswer {
    inner: Body,
    _permit: AnswerPermit,
}

impl HttpBody for HeldAnswer {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.get_mut().inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The requests of each client of a trusted proxy that have not yet been answered. The
/// per-address cap on connections can't count them (they all arrive from the proxy), and one
/// client sending bodies a byte at a time would hold every connection the proxy may open.
/// A second, higher cap counts every request until its answer's body has ended, so a client
/// that asks for large files and reads nothing cannot take the pool.
#[derive(Debug)]
pub struct ProxiedClients {
    max: usize,
    max_answers: usize,
    trusted: Vec<Proxy>,
    open: Mutex<HashMap<IpAddr, usize>>,
    answers: Mutex<HashMap<IpAddr, usize>>,
}

impl ProxiedClients {
    /// `max` bodies for each client and `max_answers` requests in all (0 for no limit), where
    /// `trusted` are the proxies.
    pub fn new(max: usize, max_answers: usize, trusted: Vec<Proxy>) -> Arc<Self> {
        Arc::new(ProxiedClients {
            max,
            max_answers,
            trusted,
            open: Mutex::new(HashMap::new()),
            answers: Mutex::new(HashMap::new()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_answers(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.answers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whom a request from `peer` for `client` is counted under: `None` unless a trusted proxy
    /// speaks for another address. A proxy that names nobody is not counted, as its users would
    /// all share one count.
    fn key(&self, peer: IpAddr, client: IpAddr) -> Option<IpAddr> {
        let trusted = |ip: IpAddr| self.trusted.iter().any(|proxy| proxy.contains(ip));
        let (peer, client) = (peer.to_canonical(), client.to_canonical());
        ((self.max > 0 || self.max_answers > 0) && trusted(peer) && !trusted(client))
            .then(|| address_key(client))
    }

    fn admit(self: &Arc<Self>, key: IpAddr) -> Option<Proxied> {
        if self.max == 0 {
            return Some(Proxied {
                clients: None,
                answers: false,
                key,
            });
        }
        Self::take(self, key, false)
    }

    fn admit_answer(self: &Arc<Self>, key: IpAddr) -> Option<Proxied> {
        if self.max_answers == 0 {
            return Some(Proxied {
                clients: None,
                answers: true,
                key,
            });
        }
        Self::take(self, key, true)
    }

    fn take(this: &Arc<Self>, key: IpAddr, answers: bool) -> Option<Proxied> {
        let max = if answers { this.max_answers } else { this.max };
        let mut open = if answers {
            this.lock_answers()
        } else {
            this.lock()
        };
        let count = open.entry(key).or_insert(0);
        if *count >= max {
            return None;
        }
        *count += 1;
        drop(open);
        Some(Proxied {
            clients: Some(Arc::clone(this)),
            answers,
            key,
        })
    }
}

/// One counted request; it ends when this is dropped.
struct Proxied {
    clients: Option<Arc<ProxiedClients>>,
    answers: bool,
    key: IpAddr,
}

impl Drop for Proxied {
    fn drop(&mut self) {
        let Some(clients) = &self.clients else {
            return;
        };
        let mut open = if self.answers {
            clients.lock_answers()
        } else {
            clients.lock()
        };
        if let Some(count) = open.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.key);
            }
        }
    }
}

/// Holds `permit` until the answer's body has been handed over or dropped.
struct HeldProxied {
    inner: Body,
    _permit: Proxied,
}

impl HttpBody for HeldProxied {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.get_mut().inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn upgraded(response: &Response) -> bool {
    response.status() == axum::http::StatusCode::SWITCHING_PROTOCOLS
        || response
            .headers()
            .get(axum::http::header::UPGRADE)
            .is_some()
}

/// The middleware for [`ProxiedClients`]: 429 for a client that has as many requests with a body
/// unanswered as it may, or as many requests in all whose answers are still going out. Upgraded
/// sockets are left out of the second count. It needs the client address settled, so it goes
/// inside [`settle_client_address`](crate::client_addr::settle_client_address).
pub async fn limit_proxied_client(
    State(clients): State<Arc<ProxiedClients>>,
    request: Request,
    next: Next,
) -> Response {
    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>();
    let client = request.extensions().get::<ClientAddr>();
    let key = match (peer, client) {
        (Some(peer), Some(client)) => clients.key(peer.0.ip(), client.0),
        _ => None,
    };
    let Some(key) = key else {
        return next.run(request).await;
    };
    // A request without a body is whole once its head is here.
    let _counted = if request.body().is_end_stream() {
        None
    } else {
        match clients.admit(key) {
            Some(counted) => Some(counted),
            None => return rate_limited(1).into_response(),
        }
    };
    // An upgrade attempt may still run while the client holds its share of answers, so a
    // live socket can open. The header alone does not exempt a normal answer: a GET that
    // only claims to upgrade is counted, and refused when that share is full.
    let upgrade_attempt = request.headers().contains_key(axum::http::header::UPGRADE)
        || request.method() == axum::http::Method::CONNECT;
    let answer = clients.admit_answer(key);
    if answer.is_none() && !upgrade_attempt {
        return rate_limited(1).into_response();
    }
    let response = next.run(request).await;
    if upgraded(&response) {
        return response;
    }
    let Some(answer) = answer else {
        return rate_limited(1).into_response();
    };
    if response.body().is_end_stream() {
        return response;
    }
    let (parts, body) = response.into_parts();
    Response::from_parts(
        parts,
        Body::new(HeldProxied {
            inner: body,
            _permit: answer,
        }),
    )
}

/// A socket that fails a write that makes no progress for `write_timeout`, and holds the
/// connection's [`Permit`] for as long as it lives, which is until the socket closes: after a
/// WebSocket upgrade hyper hands this very value on.
struct GuardedIo<T> {
    inner: T,
    write_timeout: Duration,
    /// Started when a write can't proceed, cleared when one does.
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
    _permit: Option<Permit>,
}

impl<T> GuardedIo<T> {
    fn new(inner: T, write_timeout: Duration, permit: Option<Permit>) -> Self {
        GuardedIo {
            inner,
            write_timeout,
            stalled: None,
            _permit: permit,
        }
    }

    /// A write is pending: wait, until it has been pending for the write timeout.
    fn stall<R>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<R>> {
        let timeout = self.write_timeout;
        let sleep = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the client took no data for the write timeout",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    /// A write got somewhere (or failed): the clock starts again at the next stall.
    fn progressed<R>(&mut self, result: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        if result.is_ready() {
            self.stalled = None;
        }
        result
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for GuardedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for GuardedIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Pending => this.stall(cx),
            ready => this.progressed(ready),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Pending => this.stall(cx),
            ready => this.progressed(ready),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => this.stall(cx),
            ready => this.progressed(ready),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => this.stall(cx),
            ready => this.progressed(ready),
        }
    }
}

/// Serves `router` on `listener` until `shutdown` resolves, then lets the requests in flight
/// finish (for at most [`DRAIN_TIMEOUT`]) and returns. Like `axum::serve` it answers WebSocket
/// upgrades and gives the handlers each client's `ConnectInfo<SocketAddr>`; it adds the limits of
/// [`ServeLimits`]. A connection from an address that holds as many as it may is closed at once;
/// when the cap on all connections is reached the listener stops accepting, and further clients
/// wait in the operating system's queue until a connection ends.
pub async fn serve(
    listener: tokio::net::TcpListener,
    router: Router,
    limits: ServeLimits,
    shutdown: impl Future<Output = ()>,
) {
    let mut shutdown = std::pin::pin!(shutdown);
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let tracker = Tracker::new(&limits);
    let answers = Answers::new(&limits);
    let timeouts = Timeouts {
        first_request: limits.first_request_timeout,
        header_read: limits.header_read_timeout,
        write: limits.write_timeout,
        stall: limits
            .write_timeout
            .saturating_mul(STALLS_PER_WRITE_TIMEOUT),
    };
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            // Reaps the finished connection tasks.
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept(), if !tracker.full() => {
                match accepted {
                    Ok((stream, peer)) => match tracker.admit(peer.ip()) {
                        Some(permit) => {
                            connections.spawn(serve_connection(
                                stream,
                                peer,
                                permit,
                                router.clone(),
                                timeouts,
                                stopping.clone(),
                                Arc::clone(&answers),
                            ));
                        }
                        None => {
                            tracing::debug!(%peer, "closed a connection: its address holds too many");
                            drop(stream);
                        }
                    },
                    Err(e) if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionRefused
                    ) => {}
                    Err(e) => {
                        // Out of file descriptors, most likely: wait for some to free up.
                        tracing::warn!(error = %e, "can't accept a connection");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
            // At the cap on all connections: look again when one ends.
            () = tracker.freed.notified(), if tracker.full() => {}
        }
    }
    // No new connections; the open ones finish their request and close.
    drop(listener);
    let _ = stop.send(true);
    let drained = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(DRAIN_TIMEOUT, drained).await.is_err() {
        tracing::warn!(
            open = connections.len(),
            "ending the connections still open after the stop"
        );
        connections.abort_all();
    }
}

/// How many requests a connection has in flight and when it last finished one, for telling an
/// idle HTTP/2 connection (which hyper's header-read timeout doesn't cover) from a busy one.
#[derive(Debug)]
struct Activity {
    in_flight: std::sync::atomic::AtomicUsize,
    last: Mutex<tokio::time::Instant>,
    /// Whether the connection speaks HTTP/2.
    http2: AtomicBool,
    /// For each answer's body not yet handed over, when a piece of it was last taken and the
    /// slot the stall check can empty.
    bodies: Mutex<HashMap<u64, BodyWatch>>,
    next_body: AtomicU64,
}

/// What the stall check and the body share: the unread piece, the rest of the answer, and whether
/// the check has let go of them.
#[derive(Debug)]
struct Slot {
    cancelled: AtomicBool,
    inner: Mutex<Option<Body>>,
    rest: Mutex<Bytes>,
}

impl Slot {
    fn lock_inner(&self) -> MutexGuard<'_, Option<Body>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_rest(&self) -> MutexGuard<'_, Bytes> {
        self.rest.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drops the file and the held bytes; the next poll of the body ends with an error.
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.lock_inner().take();
        *self.lock_rest() = Bytes::new();
    }

    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
struct BodyWatch {
    taken: tokio::time::Instant,
    slot: Arc<Slot>,
}

impl Activity {
    fn new() -> Self {
        Activity {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            last: Mutex::new(tokio::time::Instant::now()),
            http2: AtomicBool::new(false),
            bodies: Mutex::new(HashMap::new()),
            next_body: AtomicU64::new(0),
        }
    }

    fn bodies(&self) -> MutexGuard<'_, HashMap<u64, BodyWatch>> {
        self.bodies.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `body` with its request, `in_flight`, held until the connection has taken all of it.
    fn watch(self: &Arc<Self>, body: Body, in_flight: InFlight) -> Body {
        if body.is_end_stream() {
            return body;
        }
        let id = self.next_body.fetch_add(1, Ordering::Relaxed);
        let slot = Arc::new(Slot {
            cancelled: AtomicBool::new(false),
            inner: Mutex::new(Some(body)),
            rest: Mutex::new(Bytes::new()),
        });
        self.bodies().insert(
            id,
            BodyWatch {
                taken: tokio::time::Instant::now(),
                slot: Arc::clone(&slot),
            },
        );
        Body::new(Watched {
            slot,
            id,
            request: in_flight,
        })
    }

    /// Lets go of each answer that has had nothing taken from it for `limit`.
    fn cancel_stalled(&self, limit: Duration) {
        for watch in self.bodies().values() {
            if watch.taken.elapsed() >= limit {
                watch.slot.cancel();
            }
        }
    }

    /// Whether a request is still being answered or an answer is still being taken.
    fn making_progress(&self, limit: Duration) -> bool {
        let bodies = self.bodies();
        if bodies
            .values()
            .any(|watch| !watch.slot.cancelled() && watch.taken.elapsed() < limit)
        {
            return true;
        }
        self.in_flight.load(Ordering::Relaxed) > bodies.len()
    }

    /// Whether an answer has had nothing taken from it for `limit`.
    fn stalled_for(&self, limit: Duration) -> bool {
        self.bodies()
            .values()
            .any(|watch| watch.taken.elapsed() >= limit)
    }

    fn begin(&self) {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a request in flight until the returned guard is dropped. A request that never
    /// finishes (a client's RST_STREAM drops its future part way) still ends, so the count can't
    /// stay above zero and keep an HTTP/2 connection from ever being found idle.
    fn enter(self: &Arc<Self>) -> InFlight {
        self.begin();
        InFlight(Arc::clone(self))
    }

    fn end(&self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = tokio::time::Instant::now();
    }

    /// Whether no request is in flight and the last one ended at least `idle` ago.
    fn idle_for(&self, idle: Duration) -> bool {
        self.in_flight.load(Ordering::Relaxed) == 0
            && self
                .last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .elapsed()
                >= idle
    }
}

/// One request in flight on a connection; it ends when this is dropped, however the request's
/// future ends.
#[derive(Debug)]
struct InFlight(Arc<Activity>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// The body of an answer on its way out: it notes when the connection takes from it.
struct Watched {
    slot: Arc<Slot>,
    id: u64,
    request: InFlight,
}

impl Watched {
    /// The next piece of `rest`.
    fn piece(&mut self) -> Frame<Bytes> {
        let mut rest = self.slot.lock_rest();
        let n = rest.len().min(BODY_PIECE);
        let piece = rest.split_to(n);
        drop(rest);
        if let Some(watch) = self.request.0.bodies().get_mut(&self.id) {
            watch.taken = tokio::time::Instant::now();
        }
        Frame::data(piece)
    }

    fn gone() -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Poll::Ready(Some(Err(axum::Error::new(io::Error::other(
            "the answer was not taken in time",
        )))))
    }
}

impl HttpBody for Watched {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = self.get_mut();
        if this.slot.cancelled() {
            return Self::gone();
        }
        if this.slot.lock_rest().is_empty() {
            let mut inner = this.slot.lock_inner();
            let Some(body) = inner.as_mut() else {
                return Self::gone();
            };
            match std::task::ready!(Pin::new(body).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => *this.slot.lock_rest() = data,
                    Err(other) => return Poll::Ready(Some(Ok(other))),
                },
                end => return Poll::Ready(end),
            }
        }
        if this.slot.cancelled() {
            return Self::gone();
        }
        Poll::Ready(Some(Ok(this.piece())))
    }

    fn is_end_stream(&self) -> bool {
        if self.slot.cancelled() {
            return false;
        }
        self.slot.lock_rest().is_empty()
            && self
                .slot
                .lock_inner()
                .as_ref()
                .is_none_or(HttpBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let held = self.slot.lock_rest().len() as u64;
        let mut hint = self
            .slot
            .lock_inner()
            .as_ref()
            .map(HttpBody::size_hint)
            .unwrap_or_default();
        if let Some(upper) = hint.upper() {
            hint.set_upper(upper.saturating_add(held));
        }
        hint.set_lower(hint.lower().saturating_add(held));
        hint
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.request.0.bodies().remove(&self.id);
    }
}

/// How often a connection looks at whether it has been idle for too long.
const IDLE_CHECK_EVERY: Duration = Duration::from_secs(15);

/// How often an HTTP/2 connection is pinged, and how long the answer may take: a peer that has
/// gone away without closing is dropped after the two.
const H2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const H2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// How many requests one HTTP/2 connection may have open at once, and how large its request
/// headers may be. Defined here so [`ServeLimits::from_config`] can use the stream cap.
const H2_MAX_CONCURRENT_STREAMS: u32 = 100;
const H2_MAX_HEADER_LIST_SIZE: u32 = 32 * 1024;

/// One client's connection: HTTP/1 (and HTTP/2 when the client opens with it) over `stream`, the
/// requests answered by `router`, ended gracefully once `stopping` turns true. The connection is
/// dropped when no request has begun within the first-request timeout, and, HTTP/2 included, ended
/// gracefully once it has had no request in flight for the header-read timeout.
async fn serve_connection(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    permit: Permit,
    router: Router,
    timeouts: Timeouts,
    mut stopping: tokio::sync::watch::Receiver<bool>,
    answers: Arc<Answers>,
) {
    let started = Arc::new(AtomicBool::new(false));
    let activity = Arc::new(Activity::new());
    let ip_releaser = {
        let ip_slot = Arc::clone(&permit.ip_slot);
        kemlock_api_kem::live::IpPermitReleaser::new(move || ip_slot.release())
    };
    let service = hyper::service::service_fn({
        let started = Arc::clone(&started);
        let activity = Arc::clone(&activity);
        let ip_releaser = ip_releaser.clone();
        let answers = Arc::clone(&answers);
        move |mut request: axum::http::Request<hyper::body::Incoming>| {
            started.store(true, Ordering::Relaxed);
            // What `into_make_service_with_connect_info` adds, for the handlers that name the peer.
            request
                .extensions_mut()
                .insert(ConnectInfo(peer));
            request.extensions_mut().insert(ip_releaser.clone());
            if request.version() == axum::http::Version::HTTP_2 {
                activity.http2.store(true, Ordering::Relaxed);
            }
            let router = router.clone();
            let activity = Arc::clone(&activity);
            let answers = Arc::clone(&answers);
            async move {
                // Held for the whole request, its answer's body included, and dropped with it if
                // the client resets the stream and hyper drops this future or the body.
                let in_flight = activity.enter();
                let Some(permit) = answers.admit(peer.ip()) else {
                    return Ok(rate_limited(1).into_response());
                };
                router.oneshot(request).await.map(|response| {
                    response.map(|body| {
                        let body = activity.watch(body, in_flight);
                        if body.is_end_stream() {
                            drop(permit);
                            body
                        } else {
                            Body::new(HeldAnswer {
                                inner: body,
                                _permit: permit,
                            })
                        }
                    })
                })
            }
        }
    });
    let io = TokioIo::new(GuardedIo::new(stream, timeouts.write, Some(permit)));
    let mut builder = ConnectionBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(timeouts.header_read);
    // HTTP/2 has no header-read timeout in hyper: a dead peer is found by pings, a flood of streams
    // is bounded, and an idle connection is ended by the check below.
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(H2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(H2_KEEP_ALIVE_TIMEOUT)
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
    let connection = builder.serve_connection_with_upgrades(io, service);
    let mut connection = std::pin::pin!(connection);
    let first_request = tokio::time::sleep(timeouts.first_request);
    let mut first_request = std::pin::pin!(first_request);
    let mut waiting_for_first_request = true;
    let mut asked_to_stop = false;
    let mut idle_check = tokio::time::interval(
        IDLE_CHECK_EVERY
            .min(timeouts.stall / 2)
            .max(Duration::from_millis(10)),
    );
    idle_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            result = connection.as_mut() => {
                if let Err(e) = result {
                    tracing::debug!(%peer, error = %e, "a connection ended with an error");
                }
                break;
            }
            // hyper's own timeout starts only once it has told HTTP/1 from HTTP/2, so a client that
            // sends nothing is caught here.
            () = &mut first_request, if waiting_for_first_request => {
                if started.load(Ordering::Relaxed) {
                    waiting_for_first_request = false;
                } else {
                    tracing::debug!(%peer, "closed a connection that sent no request in time");
                    break;
                }
            }
            // An HTTP/2 connection that has sat with no request for as long as an idle HTTP/1 one
            // may: ended gracefully, so a request on its way still gets its answer.
            // HTTP/1 needs no more than this and the write timeout. Over HTTP/2 a shut window
            // leaves no write pending, and a graceful end waits for every stream.
            _ = idle_check.tick() => {
                let http2 = activity.http2.load(Ordering::Relaxed);
                if http2 {
                    activity.cancel_stalled(timeouts.stall);
                    if (activity.stalled_for(timeouts.stall)
                        && !activity.making_progress(timeouts.stall))
                        || (asked_to_stop
                            && activity.idle_for(timeouts.header_read + timeouts.stall))
                    {
                        tracing::debug!(%peer, "closed a connection whose answers were not taken");
                        break;
                    }
                }
                if !asked_to_stop
                    && !waiting_for_first_request
                    && activity.idle_for(timeouts.header_read)
                {
                    asked_to_stop = true;
                    connection.as_mut().graceful_shutdown();
                }
            }
            // Resolves when the server is stopping (or gone); asks for one more answer at most.
            _ = stopping.changed(), if !asked_to_stop => {
                asked_to_stop = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A router with one route that names the peer it was reached from.
    fn peer_router() -> Router {
        async fn peer(
            axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
        ) -> String {
            peer.ip().to_string()
        }
        Router::new().route("/", axum::routing::get(peer))
    }

    /// Serves `peer_router` on a free local port; the sender stops it, the handle ends with it.
    async fn serve_for_test(
        limits: ServeLimits,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        serve_router_for_test(limits, peer_router(), "127.0.0.1:0").await
    }

    async fn serve_router_for_test(
        limits: ServeLimits,
        router: Router,
        bind: &str,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind(bind).await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            serve(listener, router, limits, async {
                let _ = stopped.await;
            })
            .await;
        });
        (address, stop, task)
    }

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: test\r\n\r\n";

    /// Reads until the answer's body (the peer's address) has arrived.
    async fn read_answer(stream: &mut tokio::net::TcpStream) -> String {
        let mut answer = Vec::new();
        let mut chunk = [0u8; 512];
        while !answer.ends_with(b"127.0.0.1") {
            let read = stream.read(&mut chunk).await.expect("read");
            assert_ne!(read, 0, "the connection closed before the answer");
            answer.extend_from_slice(&chunk[..read]);
        }
        String::from_utf8(answer).expect("utf-8")
    }

    /// Sends one request over `stream` and reads the answer.
    async fn ask(stream: &mut tokio::net::TcpStream) -> String {
        stream.write_all(REQUEST).await.expect("write");
        read_answer(stream).await
    }

    /// Whether the server closes `stream` within `within` (whatever it had sent first).
    async fn closed_within(stream: &mut tokio::net::TcpStream, within: Duration) -> bool {
        let mut rest = Vec::new();
        tokio::time::timeout(within, stream.read_to_end(&mut rest))
            .await
            .is_ok()
    }

    fn limits() -> ServeLimits {
        ServeLimits {
            first_request_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(60),
            max_connections: 0,
            max_connections_per_ip: 0,
            max_answers_per_ip: 0,
            exempt: Vec::new(),
        }
    }

    async fn connect(address: SocketAddr) -> tokio::net::TcpStream {
        tokio::net::TcpStream::connect(address)
            .await
            .expect("connect")
    }

    async fn finish(stop: tokio::sync::oneshot::Sender<()>, task: tokio::task::JoinHandle<()>) {
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the server stopped")
            .expect("task");
    }

    #[tokio::test]
    async fn the_listener_answers_and_names_the_peer() {
        let (address, stop, task) = serve_for_test(limits()).await;
        let mut stream = connect(address).await;
        let answer = ask(&mut stream).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        drop(stream);
        finish(stop, task).await;
    }

    #[tokio::test]
    async fn a_client_that_sends_nothing_at_all_is_cut_off() {
        let (address, stop, task) = serve_for_test(ServeLimits {
            first_request_timeout: Duration::from_millis(300),
            ..limits()
        })
        .await;
        // Not one byte: hyper's own header timeout has not started for such a connection.
        let mut silent = connect(address).await;
        assert!(
            closed_within(&mut silent, Duration::from_secs(5)).await,
            "a silent connection held the server"
        );
        finish(stop, task).await;
    }

    #[tokio::test]
    async fn a_client_that_never_finishes_its_headers_is_cut_off() {
        let (address, stop, task) = serve_for_test(ServeLimits {
            first_request_timeout: Duration::from_millis(300),
            ..limits()
        })
        .await;
        let mut stream = connect(address).await;
        // The start of a request, then nothing.
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nX-Slow: ")
            .await
            .expect("write");
        assert!(
            closed_within(&mut stream, Duration::from_secs(5)).await,
            "the half-sent request held the connection open"
        );
        finish(stop, task).await;
    }

    #[tokio::test]
    async fn a_connection_is_not_cut_off_early_once_it_has_made_a_request() {
        let (address, stop, task) = serve_for_test(ServeLimits {
            first_request_timeout: Duration::from_millis(300),
            ..limits()
        })
        .await;
        let mut stream = connect(address).await;
        ask(&mut stream).await;
        // Past the first-request limit and idle: kept alive, and it answers again.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let answer = ask(&mut stream).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        finish(stop, task).await;
    }

    #[tokio::test]
    async fn an_idle_kept_alive_connection_ends_after_the_header_timeout() {
        let (address, stop, task) = serve_for_test(ServeLimits {
            header_read_timeout: Duration::from_millis(300),
            ..limits()
        })
        .await;
        let mut stream = connect(address).await;
        ask(&mut stream).await;
        assert!(
            closed_within(&mut stream, Duration::from_secs(5)).await,
            "an idle connection stayed open"
        );
        finish(stop, task).await;
    }

    #[tokio::test]
    async fn connections_past_the_total_limit_wait_for_one_to_end() {
        let (address, stop, task) = serve_for_test(ServeLimits {
            max_connections: 1,
            ..limits()
        })
        .await;
        let mut first = connect(address).await;
        ask(&mut first).await;
        // The second connects (the operating system queues it) but isn't served while the first
        // is open.
        let mut second = connect(address).await;
        let waiting = tokio::time::timeout(Duration::from_millis(400), ask(&mut second)).await;
        assert!(
            waiting.is_err(),
            "a second connection was served over the limit"
        );
        drop(first);
        // The request `ask` sent is still queued, and the answer follows once the slot is free.
        let answer = tokio::time::timeout(Duration::from_secs(5), read_answer(&mut second))
            .await
            .expect("the second connection was served once the first ended");
        assert!(answer.contains("200"), "{answer}");
        finish(stop, task).await;
    }

    #[tokio::test]
    async fn an_address_may_hold_only_so_many_connections() {
        let (address, stop, task) = serve_for_test(ServeLimits {
            max_connections_per_ip: 1,
            ..limits()
        })
        .await;
        let mut first = connect(address).await;
        ask(&mut first).await;
        // From the same address: closed at once, and the first is unaffected.
        let mut second = connect(address).await;
        let _ = second.write_all(REQUEST).await;
        assert!(
            closed_within(&mut second, Duration::from_secs(5)).await,
            "a second connection from one address was kept"
        );
        let answer = ask(&mut first).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        // Once the first ends, the address may connect again (the server notices the close a
        // moment later, so a try or two may still be refused).
        drop(first);
        let mut served = false;
        for _ in 0..50 {
            let mut stream = connect(address).await;
            let _ = stream.write_all(REQUEST).await;
            let mut chunk = [0u8; 64];
            if let Ok(Ok(read)) =
                tokio::time::timeout(Duration::from_millis(200), stream.read(&mut chunk)).await
                && read > 0
            {
                served = true;
                break;
            }
        }
        assert!(served, "the address was never let back in");
        finish(stop, task).await;
    }

    #[tokio::test]
    async fn a_trusted_proxy_is_exempt_from_the_address_limit() {
        let (address, stop, task) = serve_for_test(ServeLimits {
            max_connections_per_ip: 1,
            exempt: vec![Proxy::parse("127.0.0.1").expect("an address")],
            ..limits()
        })
        .await;
        let mut first = connect(address).await;
        let mut second = connect(address).await;
        assert!(ask(&mut first).await.starts_with("HTTP/1.1 200"));
        assert!(ask(&mut second).await.starts_with("HTTP/1.1 200"));
        finish(stop, task).await;
    }

    #[tokio::test]
    async fn a_stop_ends_idle_connections_and_returns() {
        let (address, stop, task) = serve_for_test(limits()).await;
        let mut idle = connect(address).await;
        ask(&mut idle).await;
        // The connection stays open, kept alive; the stop must not wait for the client.
        finish(stop, task).await;
    }

    #[test]
    fn addresses_are_counted_per_address_and_ipv6_per_48() {
        let mut limits = limits();
        limits.max_connections_per_ip = 2;
        limits.max_connections = 3;
        limits.exempt = vec![Proxy::parse("10.0.0.1").expect("an address")];
        let tracker = Tracker::new(&limits);
        let ip = |text: &str| text.parse::<IpAddr>().expect("an address");

        let a = tracker.admit(ip("192.0.2.1")).expect("one");
        let b = tracker.admit(ip("192.0.2.1")).expect("two");
        assert!(tracker.admit(ip("192.0.2.1")).is_none(), "a third");
        assert!(!tracker.full());
        // Another address is its own count; the proxy is exempt but still counts in total.
        let c = tracker.admit(ip("192.0.2.2")).expect("another address");
        assert!(tracker.full(), "three of three");
        drop(a);
        assert!(!tracker.full());
        let d = tracker.admit(ip("10.0.0.1")).expect("the proxy");
        let e = tracker.admit(ip("10.0.0.1")).expect("the proxy again");
        drop((b, c, d, e));
        assert_eq!(tracker.lock().total, 0);
        assert!(tracker.lock().per_address.is_empty());

        // One /48 is one client: a site holds 65,536 /64s, and a /48 holds 256 /56s.
        let x = tracker.admit(ip("2001:db8:1:2::1")).expect("one");
        let y = tracker.admit(ip("2001:db8:1:2:ffff::9")).expect("two");
        assert!(tracker.admit(ip("2001:db8:1:2::3")).is_none());
        assert!(
            tracker.admit(ip("2001:db8:1:3::1")).is_none(),
            "another /64 of the /48"
        );
        assert!(
            tracker.admit(ip("2001:db8:1:100::1")).is_none(),
            "another /56 of the /48"
        );
        let _next = tracker.admit(ip("2001:db8:2::1")).expect("the next /48");
        // An IPv4 address mapped into IPv6 is that IPv4 address.
        let _z = tracker.admit(ip("192.0.2.9")).expect("one");
        let _w = tracker.admit(ip("::ffff:192.0.2.9")).expect("two");
        assert!(tracker.admit(ip("192.0.2.9")).is_none());
        drop((x, y));
    }

    #[test]
    fn the_open_file_limit_is_read_from_proc_and_caps_the_total_of_connections() {
        let text = "Limit                     Soft Limit           Hard Limit           Units     \n\
                    Max cpu time              unlimited            unlimited            seconds   \n\
                    Max open files            1024                 524288               files     \n";
        assert_eq!(parse_open_file_limit(text), Some(1024));
        assert_eq!(
            parse_open_file_limit("Max open files unlimited unlimited files"),
            None
        );
        assert_eq!(parse_open_file_limit("nothing here"), None);
        // Three quarters of the limit at most; no cap and an unknown limit stay as they are.
        assert_eq!(within_file_limit(4096, Some(1024)), 768);
        assert_eq!(within_file_limit(4096, Some(65535)), 4096);
        assert_eq!(within_file_limit(0, Some(1024)), 0);
        assert_eq!(within_file_limit(4096, None), 4096);
        assert_eq!(within_file_limit(10, Some(0)), 1);
    }

    #[test]
    fn a_proxied_answer_cap_is_a_quarter_of_the_pool_after_the_open_file_cut() {
        let pool = within_file_limit(4096, Some(1024));
        assert_eq!(pool, 768);
        assert_eq!(proxied_answer_cap(pool), 192);
        assert!(proxied_answer_cap(pool) < pool);
        assert_eq!(proxied_answer_cap(4096), 1024);
        assert_eq!(proxied_answer_cap(0), 0);
        assert_eq!(proxied_answer_cap(2), 1);
    }

    #[tokio::test]
    async fn a_connection_is_idle_only_with_nothing_in_flight_for_long_enough() {
        let idle = Duration::from_millis(60);
        let pause = Duration::from_millis(120);
        let activity = Activity::new();
        assert!(!activity.idle_for(idle));
        tokio::time::sleep(pause).await;
        assert!(activity.idle_for(idle));
        // A request in flight is never idle, however long it takes.
        activity.begin();
        tokio::time::sleep(pause).await;
        assert!(!activity.idle_for(idle));
        // Ending it starts the clock again.
        activity.end();
        assert!(!activity.idle_for(idle));
        tokio::time::sleep(pause).await;
        assert!(activity.idle_for(idle));
    }

    #[tokio::test]
    async fn a_request_dropped_part_way_is_no_longer_in_flight() {
        let idle = Duration::from_millis(40);
        let activity = Arc::new(Activity::new());
        let request = activity.enter();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!activity.idle_for(idle), "in flight while it is held");
        // A reset stream drops the request's future without finishing it.
        drop(request);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(activity.idle_for(idle), "dropping it ends it");
    }

    #[tokio::test]
    async fn a_write_that_moves_nothing_fails_after_the_write_timeout() {
        // A 16-byte pipe nobody reads: the first bytes go, then writes stall.
        let (writer, _reader) = tokio::io::duplex(16);
        let mut io = GuardedIo::new(writer, Duration::from_millis(100), None);
        let big = vec![7u8; 4096];
        let outcome = tokio::time::timeout(Duration::from_secs(5), io.write_all(&big))
            .await
            .expect("the write timed out on its own, not the test's");
        let error = outcome.expect_err("a stalled write fails");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn a_write_that_keeps_moving_is_not_cut_off() {
        let (writer, mut reader) = tokio::io::duplex(16);
        let mut io = GuardedIo::new(writer, Duration::from_millis(300), None);
        let big = vec![7u8; 640];
        let drain = tokio::spawn(async move {
            let mut got = 0;
            let mut chunk = [0u8; 16];
            while got < 640 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let n = reader.read(&mut chunk).await.expect("read");
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        });
        // Longer than the timeout in all (40 reads of 20 ms), but never stalled for as long.
        io.write_all(&big).await.expect("slow but steady");
        assert_eq!(drain.await.expect("the reader"), 640);
    }

    /// An HTTP/2 client that opens a stream with no room for the answer, and then only waits.
    #[tokio::test]
    async fn an_http2_answer_nobody_takes_ends_the_connection() {
        let (address, stop, task) = serve_for_test(ServeLimits {
            first_request_timeout: Duration::from_millis(300),
            write_timeout: Duration::from_millis(60),
            ..limits()
        })
        .await;
        let mut stream = connect(address).await;
        let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        // SETTINGS: an initial window of nothing.
        sent.extend_from_slice(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0]);
        // HEADERS on stream 1, the whole request: GET http://test/
        sent.extend_from_slice(&[0, 0, 9, 1, 5, 0, 0, 0, 1, 0x82, 0x86, 0x84, 0x41, 4]);
        sent.extend_from_slice(b"test");
        stream.write_all(&sent).await.expect("write");
        assert!(
            closed_within(&mut stream, Duration::from_secs(5)).await,
            "an answer nobody takes held the connection"
        );
        finish(stop, task).await;
    }

    /// Reads one HTTP/2 frame: length, type, flags, stream and payload.
    async fn read_h2_frame(
        stream: &mut tokio::net::TcpStream,
    ) -> std::io::Result<(u8, u8, u32, Vec<u8>)> {
        let mut head = [0u8; 9];
        stream.read_exact(&mut head).await?;
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        let stream_id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        Ok((head[3], head[4], stream_id, payload))
    }

    async fn write_h2_frame(
        stream: &mut tokio::net::TcpStream,
        kind: u8,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) {
        let len = payload.len() as u32;
        let mut frame = Vec::with_capacity(9 + payload.len());
        frame.extend_from_slice(&len.to_be_bytes()[1..]);
        frame.push(kind);
        frame.push(flags);
        frame.extend_from_slice(&stream_id.to_be_bytes());
        frame.extend_from_slice(payload);
        stream.write_all(&frame).await.expect("write");
    }

    fn h2_get(stream_id: u32, path: &str) -> Vec<u8> {
        let mut block = vec![0x82, 0x86, 0x04, path.len() as u8];
        block.extend_from_slice(path.as_bytes());
        block.extend_from_slice(&[0x41, 4]);
        block.extend_from_slice(b"test");
        let mut frame = Vec::new();
        let len = block.len() as u32;
        frame.extend_from_slice(&len.to_be_bytes()[1..]);
        frame.extend_from_slice(&[1, 5, 0, 0, 0, stream_id as u8]);
        frame.extend_from_slice(&block);
        frame
    }

    /// One stream that never takes its answer must not cut another that does.
    #[tokio::test]
    async fn a_stalled_http2_stream_is_let_go_while_another_moves() {
        use std::future::Future;

        /// Pieces spaced over more than the stall, so the second stream is still going when
        /// the first is let go.
        #[derive(Debug)]
        struct Paced {
            left: usize,
            wait: Option<Pin<Box<tokio::time::Sleep>>>,
        }

        impl HttpBody for Paced {
            type Data = Bytes;
            type Error = std::io::Error;

            fn poll_frame(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                let this = self.get_mut();
                if this.left == 0 {
                    return Poll::Ready(None);
                }
                if this.wait.is_none() {
                    this.wait = Some(Box::pin(tokio::time::sleep(Duration::from_millis(40))));
                }
                if let Some(wait) = this.wait.as_mut()
                    && wait.as_mut().poll(cx).is_pending()
                {
                    return Poll::Pending;
                }
                this.wait = None;
                this.left -= 1;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![1u8; 64])))))
            }
        }

        let router = Router::new()
            .route(
                "/move",
                axum::routing::get(|| async {
                    Body::new(Paced {
                        left: 40,
                        wait: None,
                    })
                }),
            )
            .route(
                "/stall",
                axum::routing::get(|| async { vec![7u8; 256 * 1024] }),
            );
        let (address, stop, task) = serve_router_for_test(
            ServeLimits {
                first_request_timeout: Duration::from_millis(300),
                write_timeout: Duration::from_millis(60),
                ..limits()
            },
            router,
            "127.0.0.1:0",
        )
        .await;
        let mut stream = connect(address).await;
        let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        sent.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        sent.extend_from_slice(&h2_get(1, "/stall"));
        sent.extend_from_slice(&h2_get(3, "/move"));
        stream.write_all(&sent).await.expect("write");

        let started = tokio::time::Instant::now();
        let stall = Duration::from_millis(60 * 5);
        // The stall check runs at most half a stall later. Open stream 1 after that, while
        // stream 3 is still taking pieces: hyper holds the next piece while the window is
        // shut, so the cancelled body is seen only once the window moves.
        let open_stall_window = stall + Duration::from_millis(200);
        let deadline = started + stall + Duration::from_secs(2);
        let mut stalled_let_go = false;
        let mut moved_after = 0usize;
        let mut stall_window_opened = false;
        while tokio::time::Instant::now() < deadline {
            if !stall_window_opened && started.elapsed() >= open_stall_window {
                write_h2_frame(&mut stream, 8, 0, 1, &65_535u32.to_be_bytes()).await;
                stall_window_opened = true;
            }
            let read =
                tokio::time::timeout(Duration::from_millis(200), read_h2_frame(&mut stream)).await;
            let (kind, flags, id, payload) = match read {
                Ok(Ok(frame)) => frame,
                Ok(Err(error)) => {
                    panic!("the connection ended while another stream was moving: {error}")
                }
                Err(_) => continue,
            };
            match kind {
                4 if flags & 1 == 0 => {
                    write_h2_frame(&mut stream, 4, 1, 0, &[]).await;
                }
                6 if flags & 1 == 0 => {
                    write_h2_frame(&mut stream, 6, 1, 0, &payload).await;
                }
                3 if id == 1 => stalled_let_go = true,
                7 => panic!("the connection was cut while another stream was moving"),
                0 => {
                    // Keep the connection window open, and stream 3's. Stream 1 stays shut
                    // until the stall has passed, then it is opened above.
                    if !payload.is_empty() {
                        let inc = (payload.len() as u32).to_be_bytes();
                        write_h2_frame(&mut stream, 8, 0, 0, &inc).await;
                        if id == 3 {
                            write_h2_frame(&mut stream, 8, 0, 3, &inc).await;
                            if stalled_let_go {
                                moved_after += payload.len();
                            }
                        }
                    }
                }
                _ => {}
            }
            if stalled_let_go && moved_after > 0 {
                break;
            }
        }
        assert!(stalled_let_go, "the stalled stream was not let go");
        assert!(
            moved_after > 0,
            "the moving stream got no bytes after the stalled one was let go"
        );
        let mut probe = [0u8; 1];
        let still = tokio::time::timeout(Duration::from_millis(50), stream.read(&mut probe)).await;
        assert!(
            still.is_err() || matches!(still, Ok(Ok(n)) if n > 0),
            "the connection was cut while another stream was moving"
        );
        drop(stream);
        finish(stop, task).await;
    }

    async fn connect_from(local: &str, server: SocketAddr) -> tokio::net::TcpStream {
        let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
        socket
            .bind(format!("{local}:0").parse().expect("an address"))
            .expect("bind");
        socket.connect(server).await.expect("connect")
    }

    /// Many unread HTTP/2 answers from one address are refused past the cap; another address
    /// still gets its file.
    #[tokio::test]
    async fn unread_http2_answers_past_the_cap_are_refused_and_another_address_is_served() {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&hits);
        let router = Router::new().route(
            "/file",
            axum::routing::get(move || {
                let counted = Arc::clone(&counted);
                async move {
                    counted.fetch_add(1, Ordering::Relaxed);
                    vec![7u8; 1024]
                }
            }),
        );
        let (address, stop, task) = serve_router_for_test(
            ServeLimits {
                max_answers_per_ip: 2,
                ..limits()
            },
            router,
            "0.0.0.0:0",
        )
        .await;
        let server = SocketAddr::from(([127, 0, 0, 1], address.port()));
        let mut stalled = connect_from("127.0.0.1", server).await;
        let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        // SETTINGS: an initial window of nothing.
        sent.extend_from_slice(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0]);
        for id in [1_u32, 3, 5, 7, 9] {
            sent.extend_from_slice(&h2_get(id, "/file"));
        }
        stalled.write_all(&sent).await.expect("write");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            hits.load(Ordering::Relaxed) <= 2,
            "unread answers ran past the cap: {}",
            hits.load(Ordering::Relaxed)
        );
        // The other address is answered even while the first holds its unread streams.
        let mut other = connect_from("127.0.0.2", server).await;
        other
            .write_all(b"GET /file HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut got = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let read = tokio::time::timeout(Duration::from_secs(5), other.read(&mut chunk))
                .await
                .expect("the other address waited")
                .expect("read");
            if read == 0 {
                break;
            }
            got.extend_from_slice(&chunk[..read]);
            if got.windows(12).any(|w| w == b"HTTP/1.1 200") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&got);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        drop(stalled);
        drop(other);
        finish(stop, task).await;
    }

    #[tokio::test]
    async fn a_watched_answer_arrives_whole_and_is_in_flight_until_then() {
        let activity = Arc::new(Activity::new());
        let text = vec![7u8; 3 * BODY_PIECE + 5];
        let body = activity.watch(Body::from(text.clone()), activity.enter());
        assert!(!activity.idle_for(Duration::ZERO), "in flight with its body");
        assert_eq!(body.size_hint().exact(), Some(text.len() as u64));
        let read = axum::body::to_bytes(body, usize::MAX).await.expect("read");
        assert_eq!(&read[..], &text[..]);
        assert!(activity.idle_for(Duration::ZERO), "handed over");
        assert!(activity.bodies().is_empty());
    }

    #[tokio::test]
    async fn a_proxys_client_may_have_only_so_many_bodies_unanswered() {
        use tower::ServiceExt as _;

        let ip = |text: &str| text.parse::<IpAddr>().expect("an address");
        let proxy = Proxy::parse("10.0.0.1").expect("an address");
        let clients = ProxiedClients::new(1, 8, vec![proxy]);
        let app = Router::new()
            .route("/", axum::routing::post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&clients),
                limit_proxied_client,
            ));
        let ask = |client: IpAddr, body: Body| {
            let mut request = Request::builder()
                .method("POST")
                .uri("/")
                .body(body)
                .expect("request");
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(ip("10.0.0.1"), 40_000)));
            request.extensions_mut().insert(ClientAddr(client));
            app.clone().oneshot(request)
        };
        let client = ip("198.51.100.7");
        // One of its requests is under way.
        let held = clients.admit(client).expect("room for one");
        let refused = ask(client, Body::from("x")).await.expect("response");
        assert_eq!(refused.status(), 429);
        // Another client, and a request without a body, are answered.
        let other = ask(ip("198.51.100.8"), Body::from("x")).await;
        assert_eq!(other.expect("response").status(), 200);
        let bare = ask(client, Body::empty()).await;
        assert_eq!(bare.expect("response").status(), 200);
        drop(held);
        let after = ask(client, Body::from("x")).await;
        assert_eq!(after.expect("response").status(), 200);
        assert!(clients.lock().is_empty());
        // The proxy itself, and a peer that is no proxy, are not counted.
        assert_eq!(clients.key(ip("10.0.0.1"), ip("10.0.0.1")), None);
        assert_eq!(clients.key(ip("203.0.113.5"), ip("198.51.100.7")), None);
    }

    #[tokio::test]
    async fn a_proxys_client_may_have_only_so_many_answers_going_out() {
        use tower::ServiceExt as _;

        let ip = |text: &str| text.parse::<IpAddr>().expect("an address");
        let proxy = Proxy::parse("10.0.0.1").expect("an address");
        let clients = ProxiedClients::new(8, 1, vec![proxy]);
        let app = Router::new()
            .route("/", axum::routing::get(|| async { "file-bytes" }))
            .route(
                "/upgrade",
                axum::routing::get(|| async {
                    let mut response = Response::new(Body::from("switched"));
                    *response.status_mut() = axum::http::StatusCode::SWITCHING_PROTOCOLS;
                    response
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&clients),
                limit_proxied_client,
            ));
        let ask = |client: IpAddr, path: &'static str| {
            let mut request = Request::builder()
                .method("GET")
                .uri(path)
                .body(Body::empty())
                .expect("request");
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(ip("10.0.0.1"), 40_000)));
            request.extensions_mut().insert(ClientAddr(client));
            if path == "/upgrade" {
                request.headers_mut().insert(
                    axum::http::header::UPGRADE,
                    axum::http::HeaderValue::from_static("websocket"),
                );
            }
            app.clone().oneshot(request)
        };
        let client = ip("198.51.100.7");
        let held = ask(client, "/").await.expect("held");
        assert_eq!(held.status(), 200);
        let refused = ask(client, "/").await.expect("response");
        assert_eq!(refused.status(), 429);
        // Another client is answered, and an upgraded socket is left out of the count.
        let other = ask(ip("198.51.100.8"), "/").await.expect("response");
        assert_eq!(other.status(), 200);
        let mut claimed = Request::builder()
            .method("GET")
            .uri("/")
            .header(axum::http::header::UPGRADE, "websocket")
            .body(Body::empty())
            .expect("request");
        claimed
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip("10.0.0.1"), 40_000)));
        claimed.extensions_mut().insert(ClientAddr(client));
        let claimed = app.clone().oneshot(claimed).await.expect("response");
        assert_eq!(claimed.status(), 429);
        let upgrade = ask(client, "/upgrade").await.expect("response");
        assert_eq!(
            upgrade.status(),
            axum::http::StatusCode::SWITCHING_PROTOCOLS
        );
        drop(held);
        let after = ask(client, "/").await.expect("response");
        assert_eq!(after.status(), 200);
    }

    #[test]
    fn releasing_ip_slot_frees_per_address_cap_while_retaining_total_cap() {
        let tracker = Tracker::new(&ServeLimits {
            first_request_timeout: Duration::from_secs(1),
            header_read_timeout: Duration::from_secs(1),
            write_timeout: Duration::from_secs(1),
            max_connections: 2,
            max_connections_per_ip: 1,
            max_answers_per_ip: 0,
            exempt: Vec::new(),
        });
        let ip: IpAddr = "198.51.100.10".parse().expect("ip");
        let p1 = tracker.admit(ip).expect("first connection admitted");
        assert!(
            tracker.admit(ip).is_none(),
            "second connection from same IP blocked while per-IP permit held"
        );
        // Simulate authenticated `/kem/v1/live` WebSocket upgrade releasing only the per-IP count.
        p1.ip_slot.release();
        // Calling release a second time is idempotent.
        p1.ip_slot.release();
        let p2 = tracker
            .admit(ip)
            .expect("second connection from same IP allowed after per-IP release");
        // Global `total` cap (2) is still enforced because p1 has not dropped!
        assert!(tracker.full());
        drop(p2);
        assert!(!tracker.full());
        drop(p1);
        assert_eq!(tracker.lock().total, 0);
        assert!(tracker.lock().per_address.is_empty());
    }
}
