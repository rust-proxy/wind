use std::{
	pin::Pin,
	sync::Arc,
	task::{Context, Poll},
	time::Duration,
};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf, duplex};

use super::*;

async fn sniff<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, timeout: Duration) -> (Option<ClientHello>, Replay<S>) {
	let (hello, prefix, read_error) = sniff_reader(&mut stream, timeout).await;
	(hello, Replay::from_parts(stream, prefix, read_error))
}
// A TLS 1.2 hello without signature_algorithms is legal in legacy clients.
fn client_hello(host: &str, ech: bool) -> Vec<u8> {
	fn vector(bytes: &[u8]) -> Vec<u8> {
		[(bytes.len() as u16).to_be_bytes().as_slice(), bytes].concat()
	}
	let name = [vec![0], vector(host.as_bytes())].concat();
	let mut ext = [vec![0, 0], vector(&vector(&name))].concat();
	if ech {
		ext.extend([0xfe, 0x0d, 0, 1, 1]);
	}
	let body = [[3, 3].as_slice(), &[0; 32], &[0, 0, 2, 0xc0, 0x2f, 1, 0], &vector(&ext)].concat();
	[vec![1], (body.len() as u32).to_be_bytes()[1..].to_vec(), body].concat()
}

fn records(message: &[u8], fragment_size: usize) -> Vec<u8> {
	let mut wire = Vec::new();
	for fragment in message.chunks(fragment_size) {
		wire.extend([22, 3, 1]);
		wire.extend((fragment.len() as u16).to_be_bytes());
		wire.extend(fragment);
	}
	wire
}

fn ip_target() -> Destination<'static> {
	Destination::Ip("203.0.113.10".parse().unwrap())
}
fn source() -> Option<std::net::IpAddr> {
	Some("::ffff:192.0.2.1".parse().unwrap())
}

fn policy(value: Value) -> Arc<TlsSniffer> {
	serde_json::from_value::<TlsSnifferConfig>(value)
		.unwrap()
		.build()
		.unwrap()
		.unwrap()
}

#[test]
fn defaults_require_opt_in_and_leave_the_destination_intact() {
	let config: TlsSnifferConfig = serde_json::from_value(json!({})).unwrap();
	assert!(config.build().unwrap().is_none());

	let sniffer = policy(json!({"enabled": true}));
	assert_eq!(sniffer.timeout(), Duration::from_millis(300));
	assert!(sniffer.should_inspect("test", None, ip_target(), 443));
	assert!(!sniffer.should_inspect("test", None, ip_target(), 8443));
	assert!(!sniffer.should_inspect("test", None, Destination::Domain("example.org"), 443));
	let hello = ClientHello {
		domain: "example.org".into(),
		ech: false,
	};
	assert_eq!(
		sniffer.outcome(Some(hello)),
		SniffOutcome::RouteByDomain("example.org".into())
	);
}

#[test]
fn selects_ports_sources_domains_and_dns_mappings() {
	let p = policy(json!({
		"enabled": true, "ports": ["443,8000-8010", 9443], "parse_pure_ip": false,
		"force_dns_mapping": true, "dns_mapping": {"203.0.113.10": "mapped.test"},
		"force_domain": ["rule-set:forced"], "rule_sets": {"forced": ["+.one.test", "*.two.test"]},
		"inbounds": ["test"]
	}));
	assert!(p.should_inspect("test", source(), ip_target(), 443));
	let eligible = |s: &str, port| p.should_inspect("test", source(), Destination::Domain(s), port);
	assert!(eligible("ONE.test", 8000));
	assert!(eligible("x.one.test", 8010));
	assert!(eligible("one.two.test", 9443));
	assert!(!eligible("a.b.two.test", 443));
	assert!(!eligible("a.one.test", 8011));
	assert!(!eligible("other.test", 443));
	assert!(!p.should_inspect("other", source(), ip_target(), 443));
	for settings in [
		json!({"enabled":true, "skip_src_address":["192.0.2.0/24"]}),
		json!({"enabled":true, "skip_dst_address":["rule-set:local"], "rule_sets":{"local":["203.0.113.10"]}}),
		json!({"enabled":true, "dns_mapping":{"203.0.113.10":"mapped.test"}}),
	] {
		assert!(!policy(settings).should_inspect("test", source(), ip_target(), 443));
	}
}

#[test]
fn geodata_selectors_bind_alternatives_and_preserve_missing_tags() {
	use geosite_rs::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, domain::Attribute, encode_geoip, encode_geosite};

	let sites = encode_geosite(GeoSiteList {
		entry: vec![GeoSite {
			country_code: "MEDIA".into(),
			domain: vec![Domain {
				r#type: 2,
				value: "media.test".into(),
				attribute: vec![Attribute {
					key: "ads".into(),
					typed_value: None,
				}],
			}],
		}],
	});
	let ips = encode_geoip(GeoIpList {
		entry: vec![GeoIp {
			country_code: "LAN".into(),
			cidr: vec![Cidr {
				ip: vec![192, 0, 2, 0],
				prefix: 24,
			}],
			..Default::default()
		}],
	});
	let db = wind_geodata::GeoData::from_bytes(&sites, &ips).unwrap();
	let cfg = TlsSnifferConfig {
		enabled: true,
		force_domain: vec!["geosite:missing,media@ads".into()],
		skip_domain: vec!["geosite:media@unknown".into()],
		ech_public_names: vec!["geosite:media".into()],
		skip_src_address: vec!["geoip:missing,lan".into()],
		..Default::default()
	};
	let sniffer = cfg.build_with_geodata(Some(Arc::new(db))).unwrap().unwrap();
	let dst = Destination::Domain("Sub.Media.Test.");
	assert!(sniffer.should_inspect("test", None, dst, 443));
	assert!(!sniffer.should_inspect("test", source(), dst, 443));
	assert!(!sniffer.should_inspect("test", None, Destination::Domain("other.test"), 443));
	for ech in [false, true] {
		assert_eq!(
			sniffer.accepts(&ClientHello {
				domain: "sub.media.test".into(),
				ech
			}),
			!ech
		);
	}
}

#[test]
fn validates_configuration_and_outer_ech_names() {
	for value in [
		json!({"ports":"443-abc"}),
		json!({"skip_src_address":["bad"]}),
		json!({"force_domain":["rule-set:missing"]}),
		json!({"skip_domain":["geosite:test"]}),
		json!({"unknown":true}),
	] {
		assert!(
			serde_json::from_value::<TlsSnifferConfig>(value)
				.map_err(eyre::Report::from)
				.and_then(TlsSnifferConfig::build)
				.is_err()
		);
	}
	assert!(TlsSnifferConfig::default().build().unwrap().is_none());
	let p = policy(json!({"enabled":true, "skip_domain":["+.skip.test"], "ech_public_names":["public.test"]}));
	for (host, ech, expected) in [
		("skip.test", false, false),
		("a.skip.test", true, false),
		("public.test", true, false),
		("public.test", false, true),
	] {
		let message = client_hello(host, ech);
		let hello = parse_hello(&message[4..]).unwrap();
		assert_eq!(p.accepts(&hello), expected);
	}
}

#[tokio::test]
async fn fragmented_hello_and_following_data_survive_replay() {
	let mut wire = records(&client_hello("Mixed.Example", false), 3);
	wire.extend(b"following bytes");
	let (mut peer, stream) = duplex(7);
	let (writer, reader) = tokio::join!(
		async {
			peer.write_all(&wire).await.unwrap();
			peer.shutdown().await.unwrap();
			let mut reply = Vec::new();
			peer.read_to_end(&mut reply).await.unwrap();
			reply
		},
		async {
			let (hello, mut replay) = sniff(stream, Duration::from_secs(2)).await;
			assert_eq!(hello.unwrap().domain, "mixed.example");
			let mut data = Vec::new();
			replay.read_to_end(&mut data).await.unwrap();
			replay.write_all(b"reply").await.unwrap();
			replay.shutdown().await.unwrap();
			data
		}
	);
	assert_eq!(writer, b"reply");
	assert_eq!(reader, wire);
}

#[tokio::test(start_paused = true)]
async fn timeout_after_partial_header_replays_and_accepts_later_data() {
	let (mut peer, stream) = duplex(64);
	peer.write_all(&[22, 3, 1]).await.unwrap();
	let (hello, mut stream) = sniff(stream, Duration::from_millis(30)).await;
	assert!(hello.is_none());
	peer.write_all(b"later").await.unwrap();
	peer.shutdown().await.unwrap();
	let mut data = Vec::new();
	stream.read_to_end(&mut data).await.unwrap();
	assert_eq!(data, b"\x16\x03\x01later");
}

#[tokio::test]
async fn invalid_missing_and_oversized_hellos_pass_through_unchanged() {
	let mut too_large = records(&[1, 0, 0xff, 0xe0], 4);
	too_large.extend(records(&vec![0; MAX_PREFIX], 512));
	let mut no_sni = client_hello("test.example", false);
	no_sni.truncate(4 + 41);
	no_sni[3] = 41; // Legacy hello ending after the compression methods.
	for wire in [
		b"plain".to_vec(),
		vec![22, 3, 3, 0xff, 0xff],
		vec![22, 3],
		records(&no_sni, 50),
		records(&client_hello("127.0.0.1", false), 100),
		too_large,
	] {
		let (mut peer, stream) = duplex(wire.len() + 1);
		peer.write_all(&wire).await.unwrap();
		peer.shutdown().await.unwrap();
		let (hello, mut replay) = sniff(stream, Duration::from_secs(1)).await;
		assert!(hello.is_none());
		let mut data = Vec::new();
		replay.read_to_end(&mut data).await.unwrap();
		assert_eq!(data, wire);
	}
}

#[tokio::test]
async fn read_error_is_replayed_after_consumed_prefix() {
	struct ResetAfterHeader(bool);
	impl AsyncRead for ResetAfterHeader {
		fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
			if self.0 {
				buf.put_slice(&[22, 3]);
				self.0 = false;
				Poll::Ready(Ok(()))
			} else {
				Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
			}
		}
	}
	let stream = tokio::io::join(ResetAfterHeader(true), tokio::io::sink());
	let (hello, mut stream) = sniff(stream, Duration::from_secs(1)).await;
	assert!(hello.is_none());
	let mut read = Vec::new();
	assert_eq!(
		stream.read_to_end(&mut read).await.unwrap_err().kind(),
		io::ErrorKind::ConnectionReset
	);
	assert_eq!(read, [22, 3]);
}
