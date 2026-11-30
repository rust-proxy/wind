// Entry points for callers that do not carry Verus preconditions.
#[rustfmt::skip]
verus! {

pub fn parse_header(input: &[u8]) -> (r: PResult<Header>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(r, HeaderFmt.spec_parse(input@)),
{
    HeaderFmt.parse(&input)
}

pub fn encode_header(header: &Header) -> (out: [u8; 2])
    ensures
        HeaderFmt.spec_parse(out@) == Some((2, header.deep_view())),
{
    proof {
        reveal(<HeaderFmt as SpecByteLen>::byte_len);
    }
    let mut out = [0u8;2];
    HeaderFmt.serialize(header, &mut out);
    proof {
        HeaderFmt.theorem_serialize_parse_roundtrip(header.deep_view());
    }
    out
}

proof fn command_tag_is_valid(tag: CommandTag)
    ensures
        CommandTagFmt.consistent(tag),
{
    reveal(CommandTag::into_structural);
    match tag {
        CommandTag::Auth
        | CommandTag::Connect
        | CommandTag::Packet
        | CommandTag::Dissociate
        | CommandTag::Heartbeat => {},
    }
}

pub const PACKET_LEN: usize = 8;

pub const MAX_COMMAND_BODY_LEN: usize = 48;

pub open spec fn command_len(tag: CommandTag) -> int {
    match tag {
        CommandTag::Auth => MAX_COMMAND_BODY_LEN as int,
        CommandTag::Connect | CommandTag::Heartbeat => 0,
        CommandTag::Packet => PACKET_LEN as int,
        CommandTag::Dissociate => 2,
    }
}

pub fn parse_command<'a>(tag: CommandTag, input: &'a [u8]) -> (r: PResult<CommandBody<'a>>)
    ensures
        vest_lib::core::exec::parser::parse_matches_spec(
            r,
            CommandBodyFmt::spec(tag).spec_parse(input@),
        ),
        r matches Ok((n, _)) ==> n == command_len(tag),
{
    proof {
        command_tag_is_valid(tag);
    }
    let fmt = CommandBodyFmt { tag };
    let r = fmt.parse(&input);
    proof {
        fmt.lemma_parse_strict_consumption(input@);
        fmt.lemma_parse_sound_value(input@);
        reveal(<CommandBodyFmt as SpecByteLen>::byte_len);
        reveal(<AuthFmt as SpecByteLen>::byte_len);
        reveal(<PacketFmt as SpecByteLen>::byte_len);
        if let Ok((_, value)) = r {
            match value.deep_view() {
                CommandBodySpec::Auth(_)
                | CommandBodySpec::Connect(_)
                | CommandBodySpec::Packet(_)
                | CommandBodySpec::Dissociate(_)
                | CommandBodySpec::Heartbeat(_) => {},
            }
        }
    }
    r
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

pub fn encode_command(tag: CommandTag, value: &CommandBody<'_>, out: &mut [u8]) -> (r: Result<
    usize,
    PreSerializeError,
>)
    ensures
        r matches Ok(n) ==> n <= final(out).len() && CommandBodyFmt::spec(tag).spec_parse(
            final(out)@.take(n as int),
        ) == Some((n as int, value.deep_view())),
{
    proof {
        command_tag_is_valid(tag);
    }
    let fmt = CommandBodyFmt { tag };
    let len = fmt.prepare(value)?;
    if len > out.len() {
        return Err(PreSerializeError::length_too_large());
    }
    let (bytes, _) = out.split_at_mut(len);
    fmt.serialize(value, bytes);
    proof {
        fmt.theorem_serialize_parse_roundtrip(value.deep_view());
        assert(out@.take(len as int) =~= fmt.spec_serialize(value.deep_view()));
    }
    Ok(len)
}

pub fn encode_address(value: &Address<'_>, out: &mut [u8]) -> (r: Result<usize, PreSerializeError>)
    ensures
        r matches Ok(n) ==> n <= final(out).len() && AddressFmt.spec_parse(
            final(out)@.take(n as int),
        ) == Some((n as int, value.deep_view())),
{
    let len = AddressFmt.prepare(value)?;
    if len > out.len() {
        return Err(PreSerializeError::length_too_large());
    }
    let (bytes, _) = out.split_at_mut(len);
    AddressFmt.serialize(value, bytes);
    proof {
        AddressFmt.theorem_serialize_parse_roundtrip(value.deep_view());
        assert(out@.take(len as int) =~= AddressFmt.spec_serialize(value.deep_view()));
    }
    Ok(len)
}

} // verus!
