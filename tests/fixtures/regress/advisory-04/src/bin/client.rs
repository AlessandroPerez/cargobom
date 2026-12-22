//! A TLS client with ECH, whose session store prints what it is given.

use std::io::Write;
use std::sync::Arc;

use rustls::client::{
    ClientSessionStore, EchConfig, EchMode, Resumption, Tls12ClientSessionValue,
    Tls13ClientSessionValue,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{EchConfigListBytes, ServerName};
use rustls::{NamedGroup, RootCertStore};

#[derive(Debug)]
struct Prints;

impl ClientSessionStore for Prints {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}
    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }
    fn set_tls12_session(&self, _: ServerName<'static>, v: Tls12ClientSessionValue) {
        println!("{v:?}");
    }
    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _: &ServerName<'static>) {}
    fn insert_tls13_ticket(&self, _: ServerName<'static>, v: Tls13ClientSessionValue) {
        println!("{v:?}");
    }
    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        None
    }
}

fn main() {
    let list = EchConfigListBytes::from(std::fs::read("ech").unwrap());
    let ech = EchConfig::new(list, aws_lc_rs::hpke::ALL_SUPPORTED_SUITES).unwrap();
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_ech(EchMode::Enable(ech))
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.resumption = Resumption::store(Arc::new(Prints));
    let name = "example.org".try_into().unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut sock = std::net::TcpStream::connect("example.org:443").unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"hello").unwrap();
}
