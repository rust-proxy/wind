# TLS sniffer

Wind, TUIC (client and server), and Breeze (Naive and TUIC servers) accept the same top-level table. To route HTTPS requests addressed to an IP using the TLS server name, enable inspection on the relevant destination ports.

```toml
[sniffer]
enabled = true
ports = [443, "8443-8445"]
timeout = "300ms"
override_destination = false
```

A domain rule such as `DOMAIN-SUFFIX,example.org,proxy` can then match the SNI while IP rules and the outbound still see the requested address. Set `override_destination = true` to send the name and the original port through normal routing and destination guards. This option also works with fixed outbounds and clients that have no domain rules.

Only the TLS ClientHello in a proxied TCP stream is inspected. The sniffer collects fragments across TCP reads and TLS records up to 64 KiB in total. Timeout, EOF, unrecognised traffic, malformed messages, and handshakes without a usable SNI fall back to ordinary forwarding. Each byte read during inspection is delivered to the selected outbound exactly once.

## Options

| Option | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Enables sniffing. |
| `ports` | `[443]` | Accepts a single port, array, inclusive range string, comma list, `"*"`, or `"all"`. |
| `timeout` | `"300ms"` | Maximum wait for the whole ClientHello. |
| `parse_pure_ip` | `true` | Sniffs pure-IP targets. |
| `rewrite_domain` | `false` | Controls whether targets already carrying a domain are sniffed. |
| `force_domain` | `[]` | Selectively forces sniffing for existing domains. |
| `override_destination` | `false` | Rewrites destination host to SNI while keeping the original port. |
| `inbounds` | `[]` | Limits sniffing to listed inbound tags. |
| `skip_src_address` | `[]` | Excludes matching source IP/CIDR before reading. |
| `skip_dst_address` | `[]` | Excludes matching destination IP/CIDR before reading. |
| `skip_domain` | `[]` | Ignores matching SNI after reading. |
| `ech_public_names` | `[]` | Ignores matching outer ECH public names without decrypting. |
| `dns_mapping` | `{}` | Local IP-to-domain map for sniffing eligibility, with no reverse DNS. |
| `force_dns_mapping` | `false` | Controls sniffing for traffic matched in `dns_mapping`. |
| `rule_sets` | `{}` | Inline named lists for `rule-set:name` domain or address filters. |
| `geodata` | unset | Path to a [Wind v2 snapshot](../README.md#loading-geodata) for `geosite:tag`, `geosite:tag@key`, and `geoip:tag`. Defaults to the router’s snapshot when available. |

## Matchers

Address exclusions run before reading. Among the remaining connections, `parse_pure_ip` selects IP requests, `force_dns_mapping` selects requests with DNS mappings, and `rewrite_domain` or a matching `force_domain` selects named requests. The static `dns_mapping` table supplies address provenance for these checks. It does not change the dial address. After reading, `skip_domain` excludes matching names. With ECH, only the outer ClientHello is visible. Use `ech_public_names` to ignore a cover name when the ECH extension is present.

Domain filters are case-insensitive. `*.example.org` matches one label, `+.example.org` includes the base and all its descendants, and `.example.org` includes descendants only. Address filters accept IPs and CIDRs. Named lists can be referenced with `rule-set:name`. Use domain entries in lists referenced from domain filters and address entries in lists referenced from address filters.

```toml
[sniffer]
enabled = true
skip_domain = ["+.internal.example"]
skip_dst_address = ["rule-set:local"]
force_dns_mapping = true

[sniffer.dns_mapping]
"192.0.2.5" = "mapped.example"

[sniffer.rule_sets]
local = ["198.51.100.0/24", "2001:db8::/32"]
```
