// Entry points for callers that do not carry Verus preconditions.
#[rustfmt::skip]
verus! {

pub fn parse_header(input: &[u8]) -> (r: PResult<Header>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, HeaderFmt.spec_parse(input@)),
{
    HeaderFmt.parse(&input)
}

pub const PACKET_LEN: usize = 8;

pub fn parse_auth(input: &[u8]) -> (r: PResult<Auth<'_>>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, AuthFmt.spec_parse(input@)),
        r matches Ok((n, _)) ==> n == 48,
{
    proof {
        AuthFmt.lemma_parse_sound_value(input@);
        AuthFmt.lemma_parse_strict_consumption(input@);
        reveal(<AuthFmt as SpecByteLen>::byte_len);
    }
    AuthFmt.parse(&input)
}

pub fn parse_packet(input: &[u8]) -> (r: PResult<Packet>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, PacketFmt.spec_parse(input@)),
        r matches Ok((n, _)) ==> n == PACKET_LEN,
{
    proof {
        PacketFmt.lemma_parse_strict_consumption(input@);
        reveal(<PacketFmt as SpecByteLen>::byte_len);
    }
    PacketFmt.parse(&input)
}

pub fn parse_dissociate(input: &[u8]) -> (r: PResult<u16>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, DissociateFmt.spec_parse(input@)),
        r matches Ok((n, _)) ==> n == 2,
{
    proof {
        DissociateFmt.lemma_parse_strict_consumption(input@);
        reveal(<DissociateFmt as SpecByteLen>::byte_len);
    }
    DissociateFmt.parse(&input)
}

pub fn parse_address_tag(input: &[u8]) -> (r: PResult<AddressTag>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, AddressTagFmt.spec_parse(input@)),
{
    AddressTagFmt.parse(&input)
}

pub const MAX_ADDRESS_LEN: usize = 1 + 1 + u8::MAX as usize + 2;

pub open spec fn address_len(body: AddressBodySpec) -> int {
    match body {
        AddressBodySpec::None(_) => 1,
        AddressBodySpec::Ipv4(_) => 7,
        AddressBodySpec::Ipv6(_) => 19,
        AddressBodySpec::Domain(domain) => 4 + domain.length as int,
    }
}

pub fn parse_address(input: &[u8]) -> (r: PResult<Address<'_>>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, AddressFmt.spec_parse(input@)),
        r matches Ok((n, value)) ==> 1 <= n <= MAX_ADDRESS_LEN && n == address_len(
            value.deep_view().body,
        ),
{
    let r = AddressFmt.parse(&input);
    proof {
        AddressFmt.lemma_parse_sound_value(input@);
        AddressFmt.lemma_parse_strict_consumption(input@);
        reveal(<AddressFmt as SpecByteLen>::byte_len);
        reveal(<AddressTagFmt as SpecByteLen>::byte_len);
        reveal(<AddressBodyFmt as SpecByteLen>::byte_len);
        reveal(<Ipv4Fmt as SpecByteLen>::byte_len);
        reveal(<Ipv6Fmt as SpecByteLen>::byte_len);
        reveal(<DomainFmt as SpecByteLen>::byte_len);
        if let Ok((_, value)) = r {
            match value.deep_view().body {
                AddressBodySpec::None(_)
                | AddressBodySpec::Ipv4(_)
                | AddressBodySpec::Ipv6(_)
                | AddressBodySpec::Domain(_) => {},
            }
        }
    }
    r
}

pub fn parse_payload(size: u16, input: &[u8]) -> (r: PResult<&[u8]>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(
            r,
            PayloadFmt::spec(size).spec_parse(input@),
        ),
        r matches Ok((n, data)) ==> n == size && data@ == input@.take(n as int),
{
    let fmt = PayloadFmt { size };
    proof {
        reveal(<PayloadFmt as SpecParser>::spec_parse);
    }
    fmt.parse(&input)
}

/// UDP payloads serialize verbatim, so writers can pass their existing slice to QUIC.
pub fn payload_size(input: &[u8]) -> (size: Option<u16>)
    ensures
        size is Some <==> input.len() <= u16::MAX,
        size matches Some(n) ==> n == input.len() && PayloadFmt::spec(n).spec_serialize(input@)
            == input@,
{
    if input.len() > u16::MAX as usize {
        return None;
    }
    let size = input.len() as u16;
    proof {
        reveal(<PayloadFmt as SpecSerializer>::spec_serialize);
    }
    Some(size)
}

pub fn address_size(value: &Address<'_>) -> (r: Result<usize, PreSerializeError>)
    ensures
        r matches Ok(n) ==> n == AddressFmt.byte_len(value.deep_view()),
{
    AddressFmt.prepare(value)
}

/// The tag and TUIC version are derived here for every outgoing command.
pub fn encode_frame(body: FrameBody<'_>, out: &mut [u8]) -> (r: Result<usize, PreSerializeError>)
    ensures
        r matches Ok(n) ==> n <= final(out).len() && (FrameFmt.spec_parse(
            final(out)@.take(n as int),
        ) matches Some((used, frame)) && used == n && frame.version == 5 && frame.body
            == body.deep_view()),
{
    let command = match &body {
        FrameBody::Auth(_) => CommandTag::Auth,
        FrameBody::Connect(_) => CommandTag::Connect,
        FrameBody::Packet(_) => CommandTag::Packet,
        FrameBody::Dissociate(_) => CommandTag::Dissociate,
        FrameBody::Heartbeat(_) => CommandTag::Heartbeat,
    };
    let frame = Frame { version: 5, command, body };
    let len = FrameFmt.prepare(&frame)?;
    if len > out.len() {
        return Err(PreSerializeError::length_too_large());
    }
    let (bytes, _) = out.split_at_mut(len);
    FrameFmt.serialize(&frame, bytes);
    proof {
        reveal(<Frame as DeepView>::deep_view);
        FrameFmt.theorem_serialize_parse_roundtrip(frame.deep_view());
        assert(out@.take(len as int) =~= FrameFmt.spec_serialize(frame.deep_view()));
    }
    Ok(len)
}

} // verus!
