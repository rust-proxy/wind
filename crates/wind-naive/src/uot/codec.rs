// Production framing functions and their contracts for the generated formats.
#[cfg(verus_only)]
include!("codec_spec.rs");

#[rustfmt::skip]
verus! {

pub enum Host<'a> {
    V4(&'a [u8; 4]),
    V6(&'a [u8; 16]),
    Domain(&'a [u8]),
}

fn domain(name: &[u8]) -> (res: Option<Domain<'_>>)
    ensures res.is_some() == (name.len() <= u8::MAX),
        res matches Some(d) ==> d.length == name.len() && d.name == name,
{
    if name.len() > u8::MAX as usize {
        None
    } else {
        Some(Domain { length: name.len() as u8, name })
    }
}

pub fn request(host: Host, port: u16) -> (res: Option<Vec<u8>>)
    ensures res.is_some() == valid_host(host),
        res matches Some(bytes) ==> (RequestFmt.spec_parse(bytes@) matches Some((n, r)) &&
            n == bytes.len() && r.connect == 0 && r.host == request_host(host) && r.port == port),
{
    let (tag, body) = match host {
        Host::V4(ip) => (RequestTag::V4, RequestHost::V4(&ip[..])),
        Host::V6(ip) => (RequestTag::V6, RequestHost::V6(&ip[..])),
        Host::Domain(name) => (RequestTag::Domain, RequestHost::Domain(domain(name)?)),
    };
    let req = Request { connect: 0, tag, host: body, port };
    proof {
        reveal(<Request as DeepView>::deep_view);
        reveal(<RequestHost as DeepView>::deep_view);
        reveal(<Domain as DeepView>::deep_view);
        reveal(<RequestTag as DeepView>::deep_view);
        reveal(<RequestFmt as SpecByteLen>::byte_len);
        reveal(<RequestTagFmt as SpecByteLen>::byte_len);
        reveal(<RequestHostFmt as SpecByteLen>::byte_len);
        reveal(<DomainFmt as SpecByteLen>::byte_len);
        reveal(<Ipv4Fmt as SpecByteLen>::byte_len);
        reveal(<Ipv6Fmt as SpecByteLen>::byte_len);
        reveal(RequestTag::into_structural);
        match host { Host::V4(_) => {}, Host::V6(_) => {}, Host::Domain(_) => {} }
        assert(RequestFmt.consistent(req.deep_view()));
        assert(RequestFmt.byte_len(req.deep_view()) <= MAX_HEADER);
    }
    let mut bytes = Vec::with_capacity(21);
    RequestFmt.serialize_with_vec(&req, &mut bytes);
    proof { RequestFmt.theorem_serialize_parse_roundtrip(req.deep_view()); }
    Some(bytes)
}

pub const MAX_HEADER: usize = 1 + 1 + u8::MAX as usize + 2 + 2;

pub enum EncodeError {
    Domain,
    Payload,
    Capacity,
}

/// Append the header and payload only after every fallible size check.
pub fn append(out: &mut Vec<u8>, host: Host, port: u16, data: &[u8]) -> (res: Result<(), EncodeError>)
    ensures
        res.is_err() ==> final(out)@ == old(out)@,
        valid_host(host) && data.len() <= u16::MAX
            && old(out).len() + MAX_HEADER + data.len() <= usize::MAX ==> res.is_ok(),
        res.is_ok() ==> {
            let n = old(out).len() as int;
            let frame = final(out)@.skip(n);
            &&& final(out)@.take(n) == old(out)@
            &&& forall|tail: Seq<u8>| #[trigger] staged_decode(frame + tail) == decode(frame + tail)
            &&& forall|tail: Seq<u8>| #[trigger] decode(frame + tail) matches Some((used, h, p))
                && used == frame.len() && h.host == packet_host(host) && h.port == port && p == data@
        },
{
    if data.len() > u16::MAX as usize {
        return Err(EncodeError::Payload);
    }
    let (tag, body) = match host {
        Host::V4(ip) => (PacketTag::V4, PacketHeaderHost::V4(&ip[..])),
        Host::V6(ip) => (PacketTag::V6, PacketHeaderHost::V6(&ip[..])),
        Host::Domain(name) => {
            let Some(d) = domain(name) else { return Err(EncodeError::Domain); };
            (PacketTag::Domain, PacketHeaderHost::Domain(d))
        },
    };
    let header = PacketHeader { tag, host: body, port, length: data.len() as u16 };
    proof {
        reveal(<PacketHeader as DeepView>::deep_view);
        reveal(<PacketHeaderHost as DeepView>::deep_view);
        reveal(<PacketTag as DeepView>::deep_view);
        reveal(<Domain as DeepView>::deep_view);
        reveal(<PacketHeaderFmt as SpecByteLen>::byte_len);
        reveal(<PacketTagFmt as SpecByteLen>::byte_len);
        reveal(<PacketHeaderHostFmt as SpecByteLen>::byte_len);
        reveal(<DomainFmt as SpecByteLen>::byte_len);
        reveal(<Ipv4Fmt as SpecByteLen>::byte_len);
        reveal(<Ipv6Fmt as SpecByteLen>::byte_len);
        reveal(PacketTag::into_structural);
        match host { Host::V4(_) => {}, Host::V6(_) => {}, Host::Domain(_) => {} }
        assert(PacketHeaderFmt.consistent(header.deep_view()));
        assert(PacketHeaderFmt.byte_len(header.deep_view()) <= MAX_HEADER);
    }
    let name_len = match &header.host { PacketHeaderHost::Domain(d) => d.length, _ => 0 };
    let header_bytes = header_len(header.tag, name_len);
    proof { assert(header_bytes == PacketHeaderFmt.byte_len(header.deep_view())); }
    let frame_bytes = header_bytes + data.len();
    if out.len() > usize::MAX - frame_bytes {
        return Err(EncodeError::Capacity);
    }
    out.reserve(frame_bytes);
    PacketHeaderFmt.serialize_with_vec(&header, out);
    out.extend_from_slice(data);
    proof {
        let n = old(out).len() as int;
        let frame = PacketHeaderFmt.spec_serialize(header.deep_view()) + data@;
        assert(out@.take(n) =~= old(out)@);
        assert(out@.skip(n) =~= frame);
        assert forall|tail: Seq<u8>| #[trigger] staged_decode(frame + tail) == decode(frame + tail) by {
            packet_prefix(header.deep_view(), data@, tail);
        }
        assert forall|tail: Seq<u8>| #[trigger] decode(frame + tail) matches Some((used, h, p))
            && used == frame.len() && h.host == packet_host(host) && h.port == port && p == data@ by {
            packet_prefix(header.deep_view(), data@, tail);
        }
    }
    Ok(())
}

pub fn header_len(tag: PacketTag, domain_len: u8) -> (n: usize)
    ensures n == header_size(tag.deep_view(), domain_len), 6 <= n <= MAX_HEADER,
{
    proof { reveal(<PacketTag as DeepView>::deep_view); }
    match tag {
        PacketTag::V4 => 9,
        PacketTag::V6 => 21,
        PacketTag::Domain => 6 + domain_len as usize,
    }
}

pub fn parse_tag(input: &[u8]) -> (r: PResult<PacketTag>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, PacketTagFmt.spec_parse(input@)),
{
    PacketTagFmt.parse(&input)
}

pub fn parse_header(input: &[u8]) -> (r: PResult<PacketHeader<'_>>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, PacketHeaderFmt.spec_parse(input@)),
{
    PacketHeaderFmt.parse(&input)
}

pub fn parse_data(size: u16, input: &[u8]) -> (r: PResult<&[u8]>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, PayloadFmt::spec(size).spec_parse(input@)),
        r matches Ok((n, p)) ==> n == size && p@ == input@.take(n as int),
{
    proof { reveal(<PayloadFmt as SpecParser>::spec_parse); }
    PayloadFmt { length: size }.parse(&input)
}

} // verus!
