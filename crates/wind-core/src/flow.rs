//! Flow metadata for routing and forwarding.
//!
//! [`FlowContext`] carries the inputs to a routing decision. [`RoutedFlow`]
//! preserves these inputs alongside the destination selected for the outbound.
//!
//! * the destination [`target`](FlowContext::target) and
//!   [`network`](FlowContext::network) type,
//! * the client [`source`](FlowContext::source) address (for `SRC-IP-CIDR` /
//!   `SRC-PORT` rules),
//! * the [`inbound_tag`](FlowContext::inbound_tag) and
//!   [`inbound_port`](FlowContext::inbound_port) (for `IN-NAME` / `IN-PORT`),
//! * the authenticated [`user`](FlowContext::user) (for `IN-USER`),
//! * the wire [`protocol`](FlowContext::protocol) and
//!   [`inbound_type`](FlowContext::inbound_type) (for `IN-TYPE`).
//!
//! [`FlowContext::apply_to_match_context`] lowers it into a
//! [`MatchContext`] for rule evaluation, so the target→context reconstruction
//! that used to be duplicated in every router disappears.

use std::{net::SocketAddr, sync::Arc};

use wind_sniff::SniffOutcome;

use crate::{
	hooks::{Protocol, UserId},
	rule::{InboundType, MatchContext, NetworkType},
	types::TargetAddr,
};

/// Everything the routing layer needs to know about one connection.
///
/// Identity strings are shared through `Arc`. Cloning a domain target copies
/// its name.
#[derive(Clone, Debug)]
pub struct FlowContext {
	/// The inbound supplies the requested destination. The router sees the
	/// request after any explicit TLS destination override. A match-only
	/// domain never changes this address. For UDP, the inbound may supply a
	/// placeholder. Each routing operation sees the actual packet target.
	pub target: TargetAddr,
	/// Transport type.
	pub network: NetworkType,
	/// Client (peer) address, when the inbound knows it.
	pub source: Option<SocketAddr>,
	/// Stable per-inbound identifier used by `IN-NAME` rules. Every inbound
	/// must supply one (protocol-name fallback if not configured).
	pub inbound_tag: Arc<str>,
	/// Wire protocol the connection arrived on.
	pub protocol: Protocol,
	/// Authenticated identity, if the inbound authenticated the client.
	pub user: Option<UserId>,
	/// The inbound's listening port, used by `IN-PORT` rules.
	pub inbound_port: Option<u16>,
	/// Protocol flavour for `IN-TYPE` rules (SOCKS / HTTP); `None` for
	/// protocols that are neither.
	pub inbound_type: Option<InboundType>,
}

/// Store the original separately only when the router sees an override.
#[derive(Clone, Debug)]
enum Inspection {
	None,
	MatchOnly(String),
	Overridden { original: TargetAddr },
}

#[derive(Clone, Debug)]
pub(crate) struct InspectedFlow {
	pub(crate) context: FlowContext,
	inspection: Inspection,
}

impl InspectedFlow {
	pub(crate) fn new(context: FlowContext) -> Self {
		Self {
			context,
			inspection: Inspection::None,
		}
	}

	pub(crate) fn inspected(context: FlowContext, outcome: SniffOutcome, port: u16) -> Self {
		match outcome {
			SniffOutcome::PassThrough => Self::new(context),
			SniffOutcome::RouteByDomain(domain) => Self {
				context,
				inspection: Inspection::MatchOnly(domain),
			},
			SniffOutcome::OverrideDestination(domain) => Self {
				inspection: Inspection::Overridden {
					original: context.target,
				},
				context: FlowContext {
					target: TargetAddr::Domain(domain, port),
					..context
				},
			},
		}
	}

	pub(crate) fn match_domain(&self) -> Option<&str> {
		match &self.inspection {
			Inspection::MatchOnly(domain) => Some(domain),
			_ => None,
		}
	}

	pub(crate) fn forward(self, checked_target: Option<TargetAddr>) -> RoutedFlow {
		RoutedFlow {
			request: self,
			checked_target,
		}
	}
}

/// An outbound's view of a TCP connection or the first packet of a UDP session.
/// Later UDP packets carry their own forwarding addresses in
/// [`crate::udp::UdpPacket::target`].
#[derive(Clone, Debug)]
pub struct RoutedFlow {
	request: InspectedFlow,
	checked_target: Option<TargetAddr>,
}

impl RoutedFlow {
	/// Hand a preselected destination directly to an outbound. This skips
	/// inspection and routing. Use a dispatcher for inbound traffic.
	pub fn direct(context: FlowContext) -> Self {
		InspectedFlow::new(context).forward(None)
	}

	/// Destination requested before inspection or routing.
	pub fn original_target(&self) -> &TargetAddr {
		match &self.request.inspection {
			Inspection::Overridden { original } => original,
			_ => &self.request.context.target,
		}
	}

	/// Additional domain used only for rule matching. An explicit destination
	/// override is part of [`Self::routing_context`] instead.
	pub fn match_domain(&self) -> Option<&str> {
		self.request.match_domain()
	}

	/// Connection metadata and the destination presented to the router.
	pub fn routing_context(&self) -> &FlowContext {
		&self.request.context
	}

	/// Address to dial or use for session selection. A router-supplied
	/// address takes precedence over the inspection result.
	pub fn forward_target(&self) -> &TargetAddr {
		self.checked_target.as_ref().unwrap_or(&self.request.context.target)
	}

	/// Consume the flow to take ownership of [`Self::forward_target`].
	pub fn into_forward_target(self) -> TargetAddr {
		self.checked_target.unwrap_or(self.request.context.target)
	}
}

impl FlowContext {
	/// `true` for TCP connections.
	pub fn is_tcp(&self) -> bool {
		self.network == NetworkType::Tcp
	}

	/// Lower this context into the rule-evaluation [`MatchContext`].
	///
	/// Replaces all connection-derived fields, including any previous domain
	/// or destination IP. Preserves lookup callbacks and caller-supplied
	/// process and DSCP metadata.
	///
	/// `inbound_user` is only populated when the [`UserId`] is valid UTF-8,
	/// since `IN-USER` rules match against rule text; binary identities simply
	/// never match `IN-USER`.
	pub fn apply_to_match_context<'a>(&'a self, ctx: &mut MatchContext<'a>) {
		ctx.src_ip = self.source.map(|s| s.ip());
		ctx.src_port = self.source.map(|s| s.port());
		ctx.network = Some(self.network);
		ctx.inbound_port = self.inbound_port;
		ctx.inbound_type = self.inbound_type;
		ctx.inbound_name = Some(&self.inbound_tag);
		ctx.inbound_user = self.user.as_ref().and_then(|u| std::str::from_utf8(u.as_bytes()).ok());

		(ctx.domain, ctx.dst_ip, ctx.dst_port) = match &self.target {
			TargetAddr::Domain(domain, port) => (Some(domain.as_str()), None, Some(*port)),
			TargetAddr::IPv4(ip, port) => (None, Some((*ip).into()), Some(*port)),
			TargetAddr::IPv6(ip, port) => (None, Some((*ip).into()), Some(*port)),
		};
	}
}

#[cfg(test)]
mod tests {
	use std::net::{IpAddr, Ipv4Addr, SocketAddr};

	use super::*;
	use crate::hooks::Protocol;

	fn ctx() -> FlowContext {
		FlowContext {
			target: TargetAddr::Domain("example.com".into(), 443),
			network: NetworkType::Tcp,
			source: Some("192.168.1.5:12345".parse::<SocketAddr>().unwrap()),
			inbound_tag: Arc::from("socks-main"),
			protocol: Protocol::Socks5,
			user: Some(UserId::from("alice")),
			inbound_port: Some(1080),
			inbound_type: Some(InboundType::Socks),
		}
	}

	#[test]
	fn lowers_all_connection_fields() {
		let mut mc = MatchContext::default();
		let c = ctx();
		c.apply_to_match_context(&mut mc);

		assert_eq!(mc.src_ip, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))));
		assert_eq!(mc.src_port, Some(12345));
		assert_eq!(mc.dst_ip, None);
		assert_eq!(mc.dst_port, Some(443));
		assert_eq!(mc.domain, Some("example.com"));
		assert_eq!(mc.network, Some(NetworkType::Tcp));
		assert_eq!(mc.inbound_name, Some("socks-main"));
		assert_eq!(mc.inbound_port, Some(1080));
		assert_eq!(mc.inbound_type, Some(InboundType::Socks));
		assert_eq!(mc.inbound_user, Some("alice"));
	}

	#[test]
	fn reusing_match_context_replaces_the_destination_without_losing_external_fields() {
		let domain = ctx();
		for addr in ["203.0.113.1:80", "[2001:db8::1]:80"] {
			let addr = addr.parse::<SocketAddr>().unwrap();
			let ip = FlowContext {
				target: addr.into(),
				..ctx()
			};
			let mut mc = MatchContext {
				dscp: Some(42),
				..Default::default()
			};
			domain.apply_to_match_context(&mut mc);
			ip.apply_to_match_context(&mut mc);
			assert_eq!((mc.domain, mc.dst_ip, mc.dst_port), (None, Some(addr.ip()), Some(80)));
			domain.apply_to_match_context(&mut mc);
			assert_eq!((mc.domain, mc.dst_ip, mc.dst_port), (Some("example.com"), None, Some(443)));
			assert_eq!(mc.dscp, Some(42));
		}
	}

	#[test]
	fn binary_user_never_matches_in_user() {
		// Non-UTF-8 identities must not leak into `inbound_user` (IN-USER
		// rules compare against rule text).
		let mut c = ctx();
		c.user = Some(UserId::from(vec![0xff, 0xfe, 0x80]));
		let mut mc = MatchContext::default();
		c.apply_to_match_context(&mut mc);
		assert_eq!(mc.inbound_user, None);
	}

	#[test]
	fn direct_flow_uses_the_requested_destination_without_inspection() {
		for network in [NetworkType::Tcp, NetworkType::Udp] {
			let target = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 53);
			let flow = RoutedFlow::direct(FlowContext {
				target: target.clone(),
				network,
				..ctx()
			});
			assert_eq!(flow.routing_context().is_tcp(), network == NetworkType::Tcp);
			assert_eq!(flow.original_target(), &target);
			assert_eq!(flow.match_domain(), None);
			assert_eq!(flow.into_forward_target(), target);
		}
	}
}
