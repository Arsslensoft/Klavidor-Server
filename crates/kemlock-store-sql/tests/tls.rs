//! A database connection over TLS offers the post-quantum key exchange first. The driver doesn't
//! say which group it agreed on, so a stand-in server speaks what each database says before TLS
//! and looks. Nothing here installs a TLS provider: the driver brings its own.

use kemlock_store_sql::SqlStore;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{NamedGroup, ServerConfig};

/// The TLS handshake on `stream`, as a database server with the post-quantum hybrid and the older
/// groups; the key exchange the two agreed on.
async fn agreed_group(stream: TcpStream) -> NamedGroup {
    // The connection asks for encryption without verification, so any certificate does.
    let certificate: &[u8] =
        include_bytes!("../../kemlock-identity/tests/private_ca/localhost.der");
    let key: &[u8] = include_bytes!("../../kemlock-identity/tests/private_ca/localhost.key.der");
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate)],
            PrivateKeyDer::Pkcs8(key.into()),
        )
        .expect("a server configuration");
    let stream = TlsAcceptor::from(Arc::new(config))
        .accept(stream)
        .await
        .expect("a TLS handshake");
    stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("a key exchange")
        .name()
}

/// A port for a stand-in database.
async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let port = listener.local_addr().expect("an address").port();
    (listener, port)
}

/// Connects the store to `url` and returns what the stand-in `database` saw. The connection never
/// succeeds: the stand-in hangs up once TLS is agreed.
async fn connect_to(url: &str, database: impl Future<Output = NamedGroup>) -> NamedGroup {
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::select! {
            group = database => group,
            outcome = SqlStore::connect(url) => {
                panic!("the store gave up before the handshake: {:?}", outcome.err())
            }
        }
    })
    .await
    .expect("the store connects to the stand-in")
}

#[tokio::test]
async fn the_postgres_connection_prefers_post_quantum() {
    let (listener, port) = listen().await;
    let database = async move {
        let (mut stream, _) = listener.accept().await.expect("a connection");
        // SSLRequest: its length, 8, and the code 80877103. `S` says TLS may start.
        let mut request = [0u8; 8];
        stream.read_exact(&mut request).await.expect("a request");
        assert_eq!(request, [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]);
        stream.write_all(b"S").await.expect("answered");
        agreed_group(stream).await
    };
    let url = format!("postgres://kemlock:kemlock@127.0.0.1:{port}/kemlock?sslmode=require");
    assert_eq!(connect_to(&url, database).await, NamedGroup::X25519MLKEM768);
}

/// The greeting of a MySQL server that offers TLS, as one packet.
fn mysql_greeting() -> Vec<u8> {
    let mut body = vec![10]; // The protocol version.
    body.extend_from_slice(b"8.4.0\0");
    body.extend_from_slice(&1u32.to_le_bytes()); // The connection id.
    body.extend_from_slice(b"12345678\0"); // The first part of the nonce, and a zero.
    // MySQL, protocol 4.1, TLS and secure connection.
    body.extend_from_slice(&0x8a01u16.to_le_bytes());
    body.push(255); // The collation.
    body.extend_from_slice(&0u16.to_le_bytes()); // The status.
    body.extend_from_slice(&0x0008u16.to_le_bytes()); // Plugin authentication.
    body.push(21); // The nonce's length.
    body.extend_from_slice(&[0; 10]); // Reserved.
    body.extend_from_slice(b"123456789012\0"); // The rest of the nonce.
    body.extend_from_slice(b"caching_sha2_password\0");
    let length = u32::try_from(body.len()).expect("short").to_le_bytes();
    let mut packet = vec![length[0], length[1], length[2], 0]; // The sequence number.
    packet.extend(body);
    packet
}

#[tokio::test]
async fn the_mysql_connection_prefers_post_quantum() {
    let (listener, port) = listen().await;
    let database = async move {
        let (mut stream, _) = listener.accept().await.expect("a connection");
        stream.write_all(&mysql_greeting()).await.expect("greeted");
        // The client's SSLRequest packet, after which TLS starts.
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await.expect("a header");
        let length = u32::from_le_bytes([header[0], header[1], header[2], 0]);
        let mut request = vec![0; usize::try_from(length).expect("short")];
        stream.read_exact(&mut request).await.expect("a request");
        agreed_group(stream).await
    };
    let url = format!("mysql://kemlock:kemlock@127.0.0.1:{port}/kemlock?ssl-mode=required");
    assert_eq!(connect_to(&url, database).await, NamedGroup::X25519MLKEM768);
}
