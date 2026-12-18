//! FAIM: resumption through a hello template, tickets issued after the handshake, and
//! early data held open past the server's `Finished` (faim-http#199), early data read
//! one record at a time (faim-http#498), and what the server sends behind its `Finished`
//! read while early data is held (faim-http#564), and a handshake held at the server's
//! `Finished` with no early data, sending nothing past its hello until it is released,
//! across a `HelloRetryRequest` too, with a ticket or a `KeyUpdate` the server sends
//! meanwhile taken (faim-http#1623), and the server's `ServerHello` kept for a stock
//! hello as for a template's, with nothing the client sends changed by keeping it
//! (faim-http#1425).

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use std::io::{BufRead, Read, Write};
use std::sync::Mutex;

use faim_template::{ClientHello, ClientTemplate};
use rustls::client::{ClientSessionMemoryCache, Resumption};
use rustls::crypto::cipher::{OutboundChunks, OutboundPlainMessage};
use rustls::crypto::tls13::OkmBlock;
use rustls::internal::{derive_traffic_iv, derive_traffic_key};
use rustls::server::ServerSessionMemoryCache;
use rustls::{
    ClientConfig, ClientConnection, ContentType, Error, HandshakeKind, KeyLog, ProtocolVersion,
    ServerConfig, ServerConnection, SupportedCipherSuite,
};

use super::*;

mod common;
use common::*;

/// A TLS 1.3 client that keeps its sessions and can send early data, and a server that
/// issues two tickets a connection and accepts 1234 bytes of early data.
fn configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let kt = KeyType::Rsa2048;
    let provider = provider::default_provider();
    let mut client = make_client_config_with_versions(kt, &[&rustls::version::TLS13], &provider);
    client.enable_early_data = true;
    client.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(8)));
    let mut server = make_server_config(kt, &provider);
    server.session_storage = ServerSessionMemoryCache::new(32);
    server.max_early_data_size = 1234;
    (Arc::new(client), Arc::new(server))
}

/// The template of the hello a returning client sends: one more ticket stays in the store.
fn returning_template(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> Arc<ClientTemplate> {
    let (mut first, mut answering) = make_pair_for_arc_configs(client, server);
    do_handshake(&mut first, &mut answering);
    let (mut returning, _) = make_pair_for_arc_configs(client, server);
    let mut records = Vec::new();
    returning
        .write_tls(&mut records)
        .unwrap();
    Arc::new(
        ClientHello::from_records(&records)
            .unwrap()
            .template,
    )
}

fn with_template(client: &Arc<ClientConfig>, template: Arc<ClientTemplate>) -> ClientConfig {
    let mut config = (**client).clone();
    config.hello_template = Some(template);
    config
}

#[test]
fn a_template_hello_resumes_the_session_in_its_store() {
    let (client, server) = configs();
    let template = returning_template(&client, &server);
    let config = Arc::new(with_template(&client, template));

    let (mut client, mut server) = make_pair_for_arc_configs(&config, &server);
    do_handshake(&mut client, &mut server);

    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn a_template_hello_with_an_empty_store_offers_no_psk_and_handshakes_in_full() {
    let (client, server) = configs();
    let template = returning_template(&client, &server);
    let mut config = with_template(&client, template);
    config.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(8)));

    let (mut client, mut server) = make_pair_for_arc_configs(&Arc::new(config), &server);
    do_handshake(&mut client, &mut server);

    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
}

/// A template config with a verifier of its own, sharing `client`'s session store: what a
/// strict connection looks like beside a session made under another verifier.
fn under_another_verifier(
    client: &Arc<ClientConfig>,
    template: Arc<ClientTemplate>,
) -> ClientConfig {
    let provider = provider::default_provider();
    let mut config =
        make_client_config_with_versions(KeyType::Rsa2048, &[&rustls::version::TLS13], &provider);
    config.resumption = client.resumption.clone();
    config.hello_template = Some(template);
    config
}

#[test]
fn a_template_hello_wont_resume_a_session_made_under_another_verifier() {
    let (client, server) = configs();
    let template = returning_template(&client, &server);
    let config = under_another_verifier(&client, template);

    let (mut client, mut server) = make_pair_for_arc_configs(&Arc::new(config), &server);
    do_handshake(&mut client, &mut server);

    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
}

#[test]
fn a_config_that_vouches_for_its_store_resumes_what_the_store_hands_it() {
    let (client, server) = configs();
    let template = returning_template(&client, &server);
    let mut config = under_another_verifier(&client, template);
    config.resumes_session_as_given = true;

    let (mut client, mut server) = make_pair_for_arc_configs(&Arc::new(config), &server);
    do_handshake(&mut client, &mut server);

    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
}

/// Runs `client` and `server` to the point the client holds its `Finished`.
fn hold(
    config: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> (ClientConnection, ServerConnection) {
    let (mut client, mut server) = make_pair_for_arc_configs(config, server);
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    (client, server)
}

fn holding_config(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) -> Arc<ClientConfig> {
    let template = returning_template(client, server);
    let mut config = with_template(client, template);
    config.hold_finished = true;
    Arc::new(config)
}

#[test]
fn a_held_handshake_sends_what_is_written_as_early_data_until_it_is_ended() {
    let (client, server) = configs();
    let config = holding_config(&client, &server);
    let (mut client, mut server) = hold(&config, &server);

    assert!(client.finished_held());
    assert!(!client.is_handshaking());
    assert!(client.is_early_data_accepted());
    client
        .writer()
        .write_all(b"hello")
        .unwrap();
    client.send_finished().unwrap();
    assert!(!client.finished_held());
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();

    assert!(!server.is_handshaking());
    let mut received = Vec::new();
    server
        .early_data()
        .expect("early data was accepted")
        .read_to_end(&mut received)
        .unwrap();
    assert_eq!(received, b"hello");
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn what_doesnt_fit_a_held_handshakes_early_data_goes_out_after_it_ends() {
    let (client, server) = configs();
    let config = holding_config(&client, &server);
    let (mut client, mut server) = hold(&config, &server);
    let plaintext = vec![7; 1300];

    let mut written = 0;
    while written < plaintext.len() {
        written += client
            .writer()
            .write(&plaintext[written..])
            .unwrap();
    }
    client.send_finished().unwrap();
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();

    let mut early = Vec::new();
    server
        .early_data()
        .unwrap()
        .read_to_end(&mut early)
        .unwrap();
    assert_eq!(early.len(), 1234);
    let mut rest = vec![0; 66];
    server
        .reader()
        .read_exact(&mut rest)
        .unwrap();
    assert_eq!(rest, vec![7; 66]);
}

/// A client and a server that sends half-RTT data, run to the point the client holds its
/// early data open, with the server's `half rtt` behind its `Finished`.
fn hold_behind_half_rtt_data() -> (ClientConnection, ServerConnection) {
    let (client, server) = configs();
    let config = holding_config(&client, &server);
    let mut halfway = (*server).clone();
    halfway.send_half_rtt_data = true;
    let (mut client, mut server) = make_pair_for_arc_configs(&config, &Arc::new(halfway));
    server
        .writer()
        .write_all(b"half rtt")
        .unwrap();
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    (client, server)
}

#[test]
fn what_a_server_writes_behind_its_finished_is_read_while_early_data_is_held() {
    let (mut client, _server) = hold_behind_half_rtt_data();

    assert!(client.finished_held());
    let mut read = vec![0; 8];
    client
        .reader()
        .read_exact(&mut read)
        .unwrap();
    assert_eq!(read, b"half rtt");
    assert!(client.finished_held());
}

#[test]
fn after_reading_half_rtt_data_while_held_traffic_flows_both_ways() {
    let (mut client, mut server) = hold_behind_half_rtt_data();
    let mut read = vec![0; 8];
    client
        .reader()
        .read_exact(&mut read)
        .unwrap();

    client
        .writer()
        .write_all(b"early")
        .unwrap();
    client.send_finished().unwrap();
    client
        .writer()
        .write_all(b"late")
        .unwrap();
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    server
        .writer()
        .write_all(b"answer")
        .unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();

    let mut early = Vec::new();
    server
        .early_data()
        .unwrap()
        .read_to_end(&mut early)
        .unwrap();
    assert_eq!(early, b"early");
    let mut late = vec![0; 4];
    server
        .reader()
        .read_exact(&mut late)
        .unwrap();
    assert_eq!(late, b"late");
    let mut answer = vec![0; 6];
    client
        .reader()
        .read_exact(&mut answer)
        .unwrap();
    assert_eq!(answer, b"answer");
    // The server's tickets, sent after the client's `Finished`, are good ones.
    assert_eq!(client.tls13_tickets_received(), 2);
}

#[test]
fn what_was_written_before_the_hold_stays_ahead_of_what_is_written_during_it() {
    let (client, server) = configs();
    let config = holding_config(&client, &server);
    let (mut client, mut server) = make_pair_for_arc_configs(&config, &server);
    client
        .writer()
        .write_all(b"first")
        .unwrap();
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    assert!(client.finished_held());

    client
        .writer()
        .write_all(b"second")
        .unwrap();
    client.send_finished().unwrap();
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();

    let mut early = Vec::new();
    server
        .early_data()
        .unwrap()
        .read_to_end(&mut early)
        .unwrap();
    assert_eq!(early, b"");
    let mut read = vec![0; 11];
    server
        .reader()
        .read_exact(&mut read)
        .unwrap();
    assert_eq!(read, b"firstsecond");
}

/// Keeps the server's first application traffic secret.
#[derive(Debug, Default)]
struct ServerTrafficSecret(Mutex<Vec<u8>>);

impl KeyLog for ServerTrafficSecret {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if label == "SERVER_TRAFFIC_SECRET_0" {
            *self.0.lock().unwrap() = secret.to_vec();
        }
    }
}

/// `client`'s TLS 1.3 suite.
fn tls13_suite(client: &ClientConnection) -> &'static rustls::Tls13CipherSuite {
    let Some(SupportedCipherSuite::Tls13(suite)) = client.negotiated_cipher_suite() else {
        panic!("TLS 1.3");
    };
    suite
}

/// A record of `typ` carrying `message`, sealed under the server's traffic `secret` in
/// `client`'s suite at sequence number `seq`.
fn sealed(
    client: &ClientConnection,
    secret: &[u8],
    seq: u64,
    typ: ContentType,
    message: &[u8],
) -> Vec<u8> {
    let suite = tls13_suite(client);
    let expander = suite
        .hkdf_provider
        .expander_for_okm(&OkmBlock::new(secret));
    let key = derive_traffic_key(expander.as_ref(), suite.aead_alg);
    let iv = derive_traffic_iv(expander.as_ref());
    let chunks = [message];
    let plain = OutboundPlainMessage {
        typ,
        version: ProtocolVersion::TLSv1_2,
        payload: OutboundChunks::new(&chunks),
    };
    suite
        .aead_alg
        .encrypter(key, iv)
        .encrypt(plain, seq)
        .unwrap()
        .encode()
}

/// The traffic secret after `secret`, once a `KeyUpdate` moves it on (RFC 8446 §7.2).
fn next_secret(client: &ClientConnection, secret: &[u8]) -> Vec<u8> {
    let suite = tls13_suite(client);
    let expander = suite
        .hkdf_provider
        .expander_for_okm(&OkmBlock::new(secret));
    let len = u16::try_from(expander.hash_len())
        .unwrap()
        .to_be_bytes();
    let label = b"tls13 traffic upd";
    let label_len = [u8::try_from(label.len()).unwrap()];
    expander
        .expand_block(&[&len, &label_len, label, &[0]])
        .as_ref()
        .to_vec()
}

/// A `KeyUpdate` record sealed as [`sealed`] seals, asking for the client's keys to move
/// too where `requested`.
fn key_update_record(
    client: &ClientConnection,
    secret: &[u8],
    seq: u64,
    requested: bool,
) -> Vec<u8> {
    let message = [24, 0, 0, 1, u8::from(requested)];
    sealed(client, secret, seq, ContentType::Handshake, &message)
}

/// A `NewSessionTicket` record sealed under `secret` in `client`'s suite at sequence number
/// `seq`: what BoringSSL sends behind its `Finished` when it accepts early data, which a
/// rustls server never does.
fn ticket_record(client: &ClientConnection, secret: &[u8], seq: u64) -> Vec<u8> {
    let mut body = 7200_u32.to_be_bytes().to_vec(); // ticket_lifetime
    body.extend_from_slice(&[0; 4]); // ticket_age_add
    body.extend_from_slice(&[1, 0]); // ticket_nonce
    body.extend_from_slice(&[0, 4]);
    body.extend_from_slice(b"tckt");
    body.extend_from_slice(&[0, 0]); // no extensions
    let mut message = vec![4]; // new_session_ticket
    message.extend_from_slice(
        &u32::try_from(body.len())
            .unwrap()
            .to_be_bytes()[1..],
    );
    message.extend_from_slice(&body);
    sealed(client, secret, seq, ContentType::Handshake, &message)
}

#[test]
fn a_ticket_sent_before_a_held_clients_finished_is_taken_once_early_data_ends() {
    let (client, server) = configs();
    let config = holding_config(&client, &server);
    let secret = Arc::new(ServerTrafficSecret::default());
    let mut halfway = (*server).clone();
    halfway.send_half_rtt_data = true;
    halfway.key_log = secret.clone();
    let (mut client, mut server) = make_pair_for_arc_configs(&config, &Arc::new(halfway));
    server
        .writer()
        .write_all(b"half rtt")
        .unwrap();
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    // The half-RTT data took sequence number 0.
    let record = ticket_record(&client, &secret.0.lock().unwrap(), 1);
    client
        .read_tls(&mut record.as_slice())
        .unwrap();
    client.process_new_packets().unwrap();

    assert!(client.finished_held());
    assert_eq!(client.tls13_tickets_received(), 0);
    client.send_finished().unwrap();

    assert_eq!(client.tls13_tickets_received(), 1);
    let mut read = vec![0; 8];
    client
        .reader()
        .read_exact(&mut read)
        .unwrap();
    assert_eq!(read, b"half rtt");
}

#[test]
fn a_ticket_issued_after_the_handshake_carries_the_terms_asked_for_and_resumes() {
    let (client_config, server_config) = configs();
    let mut server_config = (*server_config).clone();
    server_config.send_tls13_tickets = 0;
    let server_config = Arc::new(server_config);
    let (mut client, mut server) = make_pair_for_arc_configs(&client_config, &server_config);
    do_handshake(&mut client, &mut server);
    assert_eq!(client.tls13_tickets_received(), 0);

    server
        .issue_tls13_ticket(7200, 321)
        .unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();

    assert_eq!(client.tls13_tickets_received(), 1);
    let (mut client, mut server) = make_pair_for_arc_configs(&client_config, &server_config);
    assert_eq!(
        client
            .early_data()
            .unwrap()
            .bytes_left(),
        321
    );
    do_handshake(&mut client, &mut server);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn issuing_a_ticket_before_the_handshake_completes_is_refused() {
    let (client_config, server_config) = configs();
    let (_client, mut server) = make_pair_for_arc_configs(&client_config, &server_config);

    assert_eq!(
        server.issue_tls13_ticket(7200, 0),
        Err(Error::HandshakeNotComplete)
    );
}

#[test]
fn sending_finished_on_a_connection_not_holding_it_is_refused() {
    let (client_config, server_config) = configs();
    let (mut client, _) = make_pair_for_arc_configs(&client_config, &server_config);

    assert_eq!(client.send_finished(), Err(Error::HandshakeNotComplete));

    // A refused call leaves the connection as it was.
    let mut server = ServerConnection::new(server_config).unwrap();
    do_handshake(&mut client, &mut server);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
}

#[test]
fn early_data_is_read_one_record_at_a_time() {
    let (client_config, server_config) = configs();
    let (mut client, mut server) = make_pair_for_arc_configs(&client_config, &server_config);
    do_handshake(&mut client, &mut server);
    let (mut client, mut server) = make_pair_for_arc_configs(&client_config, &server_config);
    // Each write is a record of its own.
    for record in [&b"abc"[..], b"defgh"] {
        client
            .early_data()
            .expect("the session allows early data")
            .write_all(record)
            .unwrap();
    }
    do_handshake(&mut client, &mut server);
    assert!(client.is_early_data_accepted());

    let mut early = server
        .early_data()
        .expect("early data was accepted");
    assert_eq!(early.fill_buf().unwrap(), b"abc");
    early.consume(1);
    // A partial consume keeps the rest of the record.
    assert_eq!(early.fill_buf().unwrap(), b"bc");
    early.consume(2);
    assert_eq!(early.fill_buf().unwrap(), b"defgh");
    early.consume(5);
    assert_eq!(early.fill_buf().unwrap(), b"");
}

/// The content type of each TLS record in `wire`, in order.
fn record_types(mut wire: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    while let [kind, _, _, high, low, rest @ ..] = wire {
        types.push(*kind);
        wire = &rest[usize::from(u16::from_be_bytes([*high, *low]))..];
    }
    types
}

/// Every TLS record `client` has to send, as bytes.
fn written(client: &mut ClientConnection) -> Vec<u8> {
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).unwrap();
    }
    wire
}

const CHANGE_CIPHER_SPEC: u8 = 20;
const APPLICATION_DATA: u8 = 23;

/// `client`'s config, holding its `Finished`, with or without its session store.
fn holding_without_early_data(client: &Arc<ClientConfig>, resuming: bool) -> Arc<ClientConfig> {
    let mut config = (**client).clone();
    config.enable_early_data = false;
    config.hold_finished = true;
    if !resuming {
        config.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(8)));
    }
    Arc::new(config)
}

/// Runs a handshake held with no early data, resuming or not, to the server's `Finished`,
/// checks the client has sent nothing past its hello, then releases it and checks its
/// `ChangeCipherSpec` and `Finished` go out together and the handshake completes.
fn held_without_early_data(resuming: bool) -> HandshakeKind {
    let (client, server) = configs();
    let (mut first, mut answering) = make_pair_for_arc_configs(&client, &server);
    do_handshake(&mut first, &mut answering);
    let config = holding_without_early_data(&client, resuming);
    let (mut client, mut server) = make_pair_for_arc_configs(&config, &server);
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();

    assert!(client.finished_held());
    assert!(!client.is_handshaking());
    assert!(!client.is_early_data_accepted());
    // Neither its `ChangeCipherSpec` nor its `Finished`: a client dropped now leaves the
    // server a handshake that never finished.
    assert_eq!(written(&mut client), b"");
    assert!(server.is_handshaking());

    client.send_finished().unwrap();
    assert!(!client.finished_held());
    let wire = written(&mut client);
    let types = record_types(&wire);
    assert_eq!(types.first(), Some(&CHANGE_CIPHER_SPEC), "{types:?}");
    assert!(
        types[1..]
            .iter()
            .all(|kind| *kind == APPLICATION_DATA),
        "{types:?}"
    );
    server
        .read_tls(&mut wire.as_slice())
        .unwrap();
    server.process_new_packets().unwrap();
    assert!(!server.is_handshaking());
    assert_eq!(server.handshake_kind(), client.handshake_kind());
    client.handshake_kind().unwrap()
}

#[test]
fn a_full_handshake_held_sends_nothing_past_its_hello_until_its_finished_goes() {
    assert_eq!(held_without_early_data(false), HandshakeKind::Full);
}

#[test]
fn a_resumed_handshake_held_without_early_data_sends_nothing_past_its_hello_until_its_finished_goes()
 {
    assert_eq!(held_without_early_data(true), HandshakeKind::Resumed);
}

/// A held `Finished` goes only through the buffered `ClientConnection::send_finished`,
/// so the QUIC and unbuffered connections, which have none, refuse to hold one rather
/// than stall at the server's `Finished`; the buffered one, given the same config, holds.
#[test]
fn only_a_buffered_connection_takes_a_config_that_holds_its_finished() {
    let (client, server) = configs();
    let config = holding_without_early_data(&client, false);

    let quic = rustls::quic::ClientConnection::new(
        config.clone(),
        rustls::quic::Version::V1,
        server_name("localhost"),
        b"transport params".to_vec(),
    );
    assert_eq!(
        quic.err(),
        Some(Error::General(
            "hold_finished is not supported for QUIC".into()
        ))
    );
    let unbuffered =
        rustls::client::UnbufferedClientConnection::new(config.clone(), server_name("localhost"));
    assert_eq!(
        unbuffered.err(),
        Some(Error::General(
            "hold_finished is not supported for unbuffered connections".into()
        ))
    );

    let (mut client, mut server) = make_pair_for_arc_configs(&config, &server);
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    assert!(client.finished_held());
    client.send_finished().unwrap();
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    assert!(!server.is_handshaking());
}

#[test]
fn a_held_handshakes_compatibility_change_cipher_spec_goes_once_before_its_early_data() {
    let (client, server) = configs();
    let config = holding_config(&client, &server);
    let (mut client, mut server) = make_pair_for_arc_configs(&config, &server);
    let hello = written(&mut client);
    // The hello, then the `ChangeCipherSpec` that goes ahead of early data.
    assert_eq!(record_types(&hello), [22, CHANGE_CIPHER_SPEC]);
    server
        .read_tls(&mut hello.as_slice())
        .unwrap();
    server.process_new_packets().unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    assert!(client.finished_held());
    assert!(client.is_early_data_accepted());

    client.send_finished().unwrap();
    // `EndOfEarlyData` and `Finished`, with no second `ChangeCipherSpec`.
    let types = record_types(&written(&mut client));
    assert!(!types.contains(&CHANGE_CIPHER_SPEC), "{types:?}");
}

#[test]
fn what_is_written_while_held_without_early_data_waits_for_the_finished() {
    let (client, server) = configs();
    let config = holding_without_early_data(&client, false);
    let (mut client, mut server) = hold(&config, &server);

    client
        .writer()
        .write_all(b"hello")
        .unwrap();
    assert_eq!(written(&mut client), b"");
    client.send_finished().unwrap();
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();

    let mut read = vec![0; 5];
    server
        .reader()
        .read_exact(&mut read)
        .unwrap();
    assert_eq!(read, b"hello");
}

#[test]
fn a_server_ticket_behind_a_finished_held_without_early_data_is_read_once_it_goes() {
    let (client, server) = configs();
    let config = holding_without_early_data(&client, false);
    let secret = Arc::new(ServerTrafficSecret::default());
    let mut logging = (*server).clone();
    logging.key_log = secret.clone();
    let (mut client, _server) = hold(&config, &Arc::new(logging));

    // A server that sends a ticket behind its `Finished` before the client's arrives, as
    // BoringSSL does: the client holds it, unread, until its `Finished` goes.
    let record = ticket_record(&client, &secret.0.lock().unwrap(), 0);
    client
        .read_tls(&mut record.as_slice())
        .unwrap();
    client.process_new_packets().unwrap();
    assert!(client.finished_held());
    assert_eq!(client.tls13_tickets_received(), 0);
    assert_eq!(written(&mut client), b"");

    client.send_finished().unwrap();
    assert_eq!(client.tls13_tickets_received(), 1);
}

#[test]
fn a_handshake_held_after_a_hello_retry_request_sends_its_change_cipher_spec_once() {
    let kx = provider::default_provider().kx_groups;
    let group = |id: u16| {
        kx.iter()
            .find(|group| u16::from(group.name()) == id)
            .copied()
            .unwrap()
    };
    let (x25519, secp256r1) = (group(0x1d), group(0x17));
    // The client sends a key share for X25519 alone, which the server can't use.
    let mut config = make_client_config_with_kx_groups(
        KeyType::Rsa2048,
        vec![x25519, secp256r1],
        &provider::default_provider(),
    );
    config.hold_finished = true;
    let server = make_server_config_with_kx_groups(
        KeyType::Rsa2048,
        vec![secp256r1],
        &provider::default_provider(),
    );
    let (mut client, mut server) = make_pair_for_arc_configs(&Arc::new(config), &Arc::new(server));

    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    // The `ChangeCipherSpec` goes with the second hello, as stock rustls sends it.
    let retry = written(&mut client);
    assert_eq!(record_types(&retry), [CHANGE_CIPHER_SPEC, 22]);
    server
        .read_tls(&mut retry.as_slice())
        .unwrap();
    server.process_new_packets().unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    assert!(client.finished_held());
    assert_eq!(written(&mut client), b"");

    client.send_finished().unwrap();
    // The `Finished` alone, with no second `ChangeCipherSpec`.
    let finished = written(&mut client);
    assert_eq!(record_types(&finished), [APPLICATION_DATA]);
    server
        .read_tls(&mut finished.as_slice())
        .unwrap();
    server.process_new_packets().unwrap();
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
}

#[test]
fn a_server_key_update_behind_a_finished_held_is_taken_and_answered_once_it_goes() {
    let (client, server) = configs();
    let config = holding_without_early_data(&client, false);
    let secret = Arc::new(ServerTrafficSecret::default());
    let mut logging = (*server).clone();
    logging.key_log = secret.clone();
    // The server sends its tickets only once the client's `Finished` arrives, under keys
    // this test doesn't follow.
    logging.send_tls13_tickets = 0;
    let (mut client, mut server) = hold(&config, &Arc::new(logging));
    let first = secret.0.lock().unwrap().clone();
    let second = next_secret(&client, &first);
    let third = next_secret(&client, &second);

    // RFC 8446 §4.6.3: a server may update its keys right after its own `Finished`, and
    // ask the client to update its own.
    let mut wire = key_update_record(&client, &first, 0, true);
    wire.extend(sealed(
        &client,
        &second,
        0,
        ContentType::ApplicationData,
        b"updated",
    ));
    client
        .read_tls(&mut wire.as_slice())
        .unwrap();
    client.process_new_packets().unwrap();
    assert!(client.finished_held());
    // Its answer waits for its `Finished`.
    assert_eq!(written(&mut client), b"");

    client.send_finished().unwrap();
    client
        .writer()
        .write_all(b"answered")
        .unwrap();
    // `Finished`, then its own `KeyUpdate`, then what it wrote under its next keys,
    // which the server reads only having taken that `KeyUpdate`.
    let sent = written(&mut client);
    assert_eq!(
        record_types(&sent),
        [
            CHANGE_CIPHER_SPEC,
            APPLICATION_DATA,
            APPLICATION_DATA,
            APPLICATION_DATA
        ]
    );
    server
        .read_tls(&mut sent.as_slice())
        .unwrap();
    server.process_new_packets().unwrap();
    let mut read = vec![0; 8];
    server
        .reader()
        .read_exact(&mut read)
        .unwrap();
    assert_eq!(read, b"answered");

    // The traffic key schedule took the update too: the next one moves on from it.
    let mut wire = key_update_record(&client, &second, 1, false);
    wire.extend(sealed(
        &client,
        &third,
        0,
        ContentType::ApplicationData,
        b" twice",
    ));
    client
        .read_tls(&mut wire.as_slice())
        .unwrap();
    client.process_new_packets().unwrap();
    let mut read = vec![0; 13];
    client
        .reader()
        .read_exact(&mut read)
        .unwrap();
    assert_eq!(read, b"updated twice");
}

/// A stock client config, and the same keeping the server's `ServerHello`; neither
/// resumes, so every handshake under them is a full one.
fn keeping(mut client: ClientConfig) -> (Arc<ClientConfig>, Arc<ClientConfig>) {
    client.resumption = Resumption::disabled();
    let mut keeping = client.clone();
    keeping.keep_server_hello = true;
    (Arc::new(client), Arc::new(keeping))
}

/// The template of the hello a fresh client under `client` sends.
fn template_of(client: &Arc<ClientConfig>) -> Arc<ClientTemplate> {
    let mut connection =
        ClientConnection::new(Arc::clone(client), server_name("localhost")).unwrap();
    Arc::new(
        ClientHello::from_records(&written(&mut connection))
            .unwrap()
            .template,
    )
}

/// What a handshake between `client` and `server` sent: each flight the client wrote, as
/// its records' types and lengths, the client's hello read as a template, and the
/// server's `ServerHello` as a record of its own.
struct Handshake {
    client_flights: Vec<Vec<(u8, usize)>>,
    hello: ClientTemplate,
    server_hello: Vec<u8>,
}

/// Each record's type and length on `wire`.
fn record_shapes(mut wire: &[u8]) -> Vec<(u8, usize)> {
    let mut shapes = Vec::new();
    while let [kind, _, _, high, low, rest @ ..] = wire {
        let len = usize::from(u16::from_be_bytes([*high, *low]));
        shapes.push((*kind, len));
        wire = &rest[len..];
    }
    shapes
}

/// Hands `wire` to `connection` whole: `read_tls` takes at most a buffer's worth a call.
fn deliver(
    connection: &mut impl std::ops::DerefMut<Target = rustls::ConnectionCommon<impl rustls::SideData>>,
    wire: &[u8],
) {
    let mut rest = wire;
    while !rest.is_empty() {
        connection.read_tls(&mut rest).unwrap();
        connection
            .process_new_packets()
            .unwrap();
    }
}

/// Drives `client` and `server` through their handshake, keeping what each wrote.
fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Handshake {
    let mut client_wire = Vec::new();
    let mut server_wire = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        let wire = written(client);
        if !wire.is_empty() {
            deliver(server, &wire);
            client_wire.push(wire);
        }
        let mut answer = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut answer).unwrap();
        }
        if !answer.is_empty() {
            deliver(client, &answer);
            server_wire.push(answer);
        }
    }
    // The `ServerHello` opens the server's first record, which may carry the messages
    // after it too: it alone, as a record of its own in that record's version.
    let [kind, major, minor, _, _, _, high, mid, low, ..] = server_wire[0][..] else {
        panic!("the server wrote no handshake message");
    };
    let message_len = 4 + usize::from_be_bytes([0, 0, 0, 0, 0, high, mid, low]);
    let mut server_hello = vec![kind, major, minor];
    server_hello.extend_from_slice(&(message_len as u16).to_be_bytes());
    server_hello.extend_from_slice(&server_wire[0][5..5 + message_len]);
    Handshake {
        client_flights: client_wire
            .iter()
            .map(|flight| record_shapes(flight))
            .collect(),
        hello: ClientHello::from_records(&client_wire[0])
            .unwrap()
            .template,
        server_hello,
    }
}

/// A handshake under `client` against `server`, with the client connection it left.
fn handshake_under(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> (Handshake, ClientConnection) {
    let (mut client, mut server) = make_pair_for_arc_configs(client, server);
    let sent = handshake(&mut client, &mut server);
    (sent, client)
}

/// How a hello is ordered: stock rustls shuffles its extensions for each hello, and a
/// template keeps its client's order.
#[derive(Clone, Copy)]
enum Order {
    Shuffled,
    Kept,
}

/// `hello` as two hellos of one client compare: its extensions in order where `order`
/// keeps it, otherwise sorted.
fn compared(hello: &ClientTemplate, order: Order) -> (faim_template::ProtocolVersion, Vec<String>) {
    let mut extensions: Vec<String> = hello
        .extensions()
        .iter()
        .map(|extension| format!("{extension:?}"))
        .collect();
    if let Order::Shuffled = order {
        extensions.sort();
    }
    (hello.record_version(), extensions)
}

/// Keeping the `ServerHello` changes nothing the client sends: its hello has the same
/// version, suites and extensions, every flight the same records at the same lengths,
/// and the handshake ends the same.
fn assert_keeping_sends_the_same(
    plain: &Arc<ClientConfig>,
    keeping: &Arc<ClientConfig>,
    order: Order,
) {
    let server = Arc::new(make_server_config(
        KeyType::Rsa2048,
        &provider::default_provider(),
    ));
    let (without, plain) = handshake_under(plain, &server);
    let (with, keeping) = handshake_under(keeping, &server);
    assert_eq!(with.hello.identity(), without.hello.identity());
    assert_eq!(with.hello.cipher_suites(), without.hello.cipher_suites());
    assert_eq!(with.hello.session_id_len(), without.hello.session_id_len());
    assert_eq!(
        compared(&with.hello, order),
        compared(&without.hello, order)
    );
    assert_eq!(with.client_flights, without.client_flights);
    assert_eq!(keeping.handshake_kind(), plain.handshake_kind());
    assert_eq!(keeping.protocol_version(), plain.protocol_version());
    assert_eq!(
        keeping
            .negotiated_cipher_suite()
            .map(|suite| suite.suite()),
        plain
            .negotiated_cipher_suite()
            .map(|suite| suite.suite())
    );
    assert_eq!(keeping.alpn_protocol(), plain.alpn_protocol());
}

#[test]
fn keeping_the_server_hello_leaves_a_stock_hello_and_its_handshake_unchanged() {
    let provider = provider::default_provider();
    for versions in [
        &[&rustls::version::TLS13][..],
        &[&rustls::version::TLS12][..],
    ] {
        let (plain, keeping) = keeping(make_client_config_with_versions(
            KeyType::Rsa2048,
            versions,
            &provider,
        ));
        assert_keeping_sends_the_same(&plain, &keeping, Order::Shuffled);
    }
}

#[test]
fn keeping_the_server_hello_leaves_a_template_hello_and_its_handshake_unchanged() {
    let provider = provider::default_provider();
    for versions in [
        &[&rustls::version::TLS13][..],
        &[&rustls::version::TLS12][..],
    ] {
        let stock = Arc::new(make_client_config_with_versions(
            KeyType::Rsa2048,
            versions,
            &provider,
        ));
        let template = template_of(&stock);
        let (plain, keeping) = keeping(with_template(&stock, template));
        assert_keeping_sends_the_same(&plain, &keeping, Order::Kept);
    }
}

#[test]
fn a_stock_hello_keeps_the_server_hello_as_it_came_only_when_asked() {
    let provider = provider::default_provider();
    let server = Arc::new(make_server_config(KeyType::Rsa2048, &provider));
    for versions in [
        &[&rustls::version::TLS13][..],
        &[&rustls::version::TLS12][..],
    ] {
        let (plain, keeping) = keeping(make_client_config_with_versions(
            KeyType::Rsa2048,
            versions,
            &provider,
        ));

        let (_, plain) = handshake_under(&plain, &server);
        assert_eq!(plain.server_hello(), None);
        assert!(plain.server_flight().is_none());

        let (sent, keeping) = handshake_under(&keeping, &server);
        assert_eq!(keeping.server_hello(), Some(&sent.server_hello[..]));
        // A stock hello keeps no flight: only the `ServerHello`.
        assert!(keeping.server_flight().is_none());
    }
}

#[test]
fn a_template_hello_keeps_the_server_hello_and_its_flight_with_or_without_the_flag() {
    let provider = provider::default_provider();
    let server = Arc::new(make_server_config(KeyType::Rsa2048, &provider));
    let stock = Arc::new(make_client_config(KeyType::Rsa2048, &provider));
    let (plain, keeping) = keeping(with_template(&stock, template_of(&stock)));
    for config in [plain, keeping] {
        let (sent, client) = handshake_under(&config, &server);
        assert_eq!(client.server_hello(), Some(&sent.server_hello[..]));
        let flight = client.server_flight().unwrap();
        assert_eq!(flight.server_hello, &sent.server_hello[..]);
        assert!(!flight.certificate.is_empty());
    }
}
