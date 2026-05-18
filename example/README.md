# Examples

Two runnable demos that exercise the public API:

| File | What it shows |
| --- | --- |
| [zone_server.dart](zone_server.dart) | Authoritative server for `example.com.` on `127.0.0.1:5354` (UDP+TCP), with on-the-fly DNSSEC signing (ECDSA P-256, alg 13) and a built-in RRSIG cache. |
| [client.dart](client.dart) | Minimal stub resolver client; builds an EDNS0 query (DO=1) using `encodeMessage`, sends it over UDP, and pretty-prints the decoded response. |

## Quick start

In one shell:

```powershell
dart run example/zone_server.dart
```

In another shell:

```powershell
dart run example/client.dart www.example.com A    127.0.0.1 5354
dart run example/client.dart example.com  DNSKEY 127.0.0.1 5354
dart run example/client.dart api.example.com CNAME 127.0.0.1 5354
dart run example/client.dart nope.example.com A   127.0.0.1 5354   # NXDOMAIN
dart run example/client.dart any.dev.example.com A 127.0.0.1 5354  # wildcard
```

You can also use `dig`:

```powershell
dig @127.0.0.1 -p 5354 www.example.com A     +dnssec
dig @127.0.0.1 -p 5354 example.com     DNSKEY +dnssec
```

## What you should see

- `A` / `AAAA` answers come back signed (an extra `RRSIG` RR is appended when
  the client sets the DNSSEC OK bit).
- A `DNSKEY` query is auto-answered with the KSK (flags 257) and ZSK
  (flags 256) without your handler ever being invoked.
- Non-existent names return `NXDOMAIN` with the zone's `SOA` in the AUTHORITY
  section.
- `*.dev.example.com.` matches the wildcard `*.dev` record.
