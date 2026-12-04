verus! {

pub open spec fn valid_host(host: Host) -> bool {
	match host {
		Host::Domain(name) => name.len() <= u8::MAX,
		_ => true,
	}
}

pub open spec fn packet_host(host: Host) -> PacketHeaderHostSpec {
	match host {
		Host::V4(ip) => PacketHeaderHostSpec::V4(ip@),
		Host::V6(ip) => PacketHeaderHostSpec::V6(ip@),
		Host::Domain(name) => PacketHeaderHostSpec::Domain(DomainSpec { length: name.len() as u8, name: name@ }),
	}
}

pub open spec fn request_host(host: Host) -> RequestHostSpec {
	match host {
		Host::V4(ip) => RequestHostSpec::V4(ip@),
		Host::V6(ip) => RequestHostSpec::V6(ip@),
		Host::Domain(name) => RequestHostSpec::Domain(DomainSpec { length: name.len() as u8, name: name@ }),
	}
}

pub open spec fn header_size(tag: PacketTagSpec, domain_len: u8) -> int {
	match tag {
		PacketTagSpec::V4 => 9,
		PacketTagSpec::V6 => 21,
		PacketTagSpec::Domain => 6 + domain_len as int,
	}
}

pub open spec fn decode(stream: Seq<u8>) -> Option<(int, PacketHeaderSpec, Seq<u8>)> {
	match PacketHeaderFmt.spec_parse(stream) {
		Some((n, header)) => match PayloadFmt::spec(header.length).spec_parse(stream.skip(n)) {
			Some((k, data)) => Some((n + k, header, data)),
			None => None,
		},
		None => None,
	}
}

// The reader asks for one type byte, the optional domain length, and exactly
// the rest of the header before allocating the payload.
pub open spec fn staged_decode(stream: Seq<u8>) -> Option<(int, PacketHeaderSpec, Seq<u8>)> {
	match PacketTagFmt.spec_parse(stream.take(1)) {
		Some((tag_len, tag)) if tag_len == 1 && stream.len() >= 2 => {
			let size = header_size(tag, stream[1]);
			if size > stream.len() {
				None
			} else {
				match PacketHeaderFmt.spec_parse(stream.take(size)) {
					Some((n, header)) if n == size => {
						let end = size + header.length as int;
						if end > stream.len() {
							None
						} else {
							match PayloadFmt::spec(header.length).spec_parse(stream.subrange(size, end)) {
								Some((k, data)) if k == header.length => Some((end, header, data)),
								_ => None,
							}
						}
					}
					_ => None,
				}
			}
		}
		_ => None,
	}
}

proof fn header_prefix(h: PacketHeaderSpec, tail: Seq<u8>)
	requires PacketHeaderFmt.consistent(h),
	ensures ({
		let head = PacketHeaderFmt.spec_serialize(h);
		let stream = head + tail;
		&&& PacketTagFmt.spec_parse(stream.take(1)) == Some((1, h.tag))
		&&& header_size(h.tag, stream[1]) == head.len()
	}),
{
	let head = PacketHeaderFmt.spec_serialize(h);
	let stream = head + tail;
	reveal(<PacketHeaderFmt as SpecSerializer>::spec_serialize);
	reveal(PacketHeaderSpec::into_structural);
	reveal(<PacketHeaderHostFmt as SpecSerializer>::spec_serialize);
	reveal(PacketHeaderHostSpec::into_structural);
	reveal(<DomainFmt as SpecSerializer>::spec_serialize);
	reveal(DomainSpec::into_structural);
	reveal(<PacketTagFmt as SpecByteLen>::byte_len);
	reveal(PacketTag::into_structural);
	PacketTagFmt.lemma_serialize_len(h.tag);
	PacketTagFmt.theorem_serialize_parse_roundtrip(h.tag);
	assert(stream.take(1) =~= PacketTagFmt.spec_serialize(h.tag));
	PacketHeaderFmt.lemma_serialize_len(h);
	reveal(<PacketHeaderFmt as SpecByteLen>::byte_len);
	reveal(<PacketHeaderHostFmt as SpecByteLen>::byte_len);
	reveal(<Ipv4Fmt as SpecByteLen>::byte_len);
	reveal(<Ipv6Fmt as SpecByteLen>::byte_len);
	reveal(<DomainFmt as SpecByteLen>::byte_len);
	match h.host {
		PacketHeaderHostSpec::V4(_) => {},
		PacketHeaderHostSpec::V6(_) => {},
		PacketHeaderHostSpec::Domain(d) => {
			assert(stream[1] == d.length);
		},
	}
}

proof fn packet_prefix(header: PacketHeaderSpec, data: Seq<u8>, tail: Seq<u8>)
	requires PacketHeaderFmt.consistent(header), header.length == data.len(),
	ensures ({
		let frame = PacketHeaderFmt.spec_serialize(header) + data;
		&&& decode(frame + tail) == Some((frame.len() as int, header, data))
		&&& staged_decode(frame + tail) == Some((frame.len() as int, header, data))
	}),
{
	let prefix = PacketHeaderFmt.spec_serialize(header);
	let stream = (prefix + data) + tail;
	PacketHeaderFmt.theorem_serialize_dps_parse_roundtrip(header, data + tail);
	PacketHeaderFmt.lemma_serialize_equiv(header, data + tail);
	PacketHeaderFmt.lemma_serialize_len(header);
	assert(stream =~= prefix + (data + tail));
	assert(stream.skip(prefix.len() as int) =~= data + tail);
	assert((data + tail).take(data.len() as int) =~= data);
	header_prefix(header, data + tail);
	assert(stream.take(prefix.len() as int) =~= prefix);
	assert(stream.subrange(prefix.len() as int, prefix.len() as int + data.len()) =~= data);
	assert(data.take(data.len() as int) =~= data);
	PacketHeaderFmt.theorem_serialize_parse_roundtrip(header);
	reveal(<PayloadFmt as SpecParser>::spec_parse);
}

} // verus!
