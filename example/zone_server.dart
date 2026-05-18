// Example: a zone-backed DNS server with DNSSEC signing on UDP/TCP 5354.
//
// Run with:   dart run example/zone_server.dart
// Then test:  dig @127.0.0.1 -p 5354 www.example.com A +dnssec
//             dig @127.0.0.1 -p 5354 example.com  DNSKEY +dnssec
//             dig @127.0.0.1 -p 5354 nope.example.com A
//
// (Or use example/client.dart from this same package.)

import 'dart:io';

import 'package:dart_dnssec_server/dart_dnssec_server.dart';

const _zoneText = r'''
$ORIGIN example.com.
$TTL    3600

@   IN  SOA  ns1.example.com. hostmaster.example.com. (
                 2026010101 ; serial
                 7200       ; refresh
                 3600       ; retry
                 1209600    ; expire
                 3600 )     ; minimum

@         IN  NS    ns1.example.com.
@         IN  NS    ns2.example.com.
@         IN  MX 10 mail.example.com.
@         IN  A     192.0.2.1
@         IN  AAAA  2001:db8::1

ns1       IN  A     192.0.2.53
ns2       IN  A     192.0.2.54
mail      IN  A     192.0.2.25
www       IN  A     192.0.2.80
www       IN  AAAA  2001:db8::80
api       IN  CNAME www
*.dev     IN  A     192.0.2.99
''';

Future<void> main() async {
  // 1. Parse the zone once at startup.
  final zone = parseZone(_zoneText, origin: 'example.com.', defaultTtl: 3600);

  // 2. Generate (or load) a KSK + ZSK pair for the zone. In production you
  //    would persist these and re-use them across restarts.
  final material = buildDnssecMaterial(signersName: 'example.com.');

  // ignore: avoid_print
  print('=== DNSSEC material for example.com. ===');
  // ignore: avoid_print
  print('KSK keyTag : ${material.ksk.keyTag}   alg=${material.ksk.algorithm}');
  // ignore: avoid_print
  print('ZSK keyTag : ${material.zsk.keyTag}   alg=${material.zsk.algorithm}');
  // ignore: avoid_print
  print(
    'DS digest  : ${material.ksk.digest}  (digestType=${material.ksk.digestType})',
  );
  // ignore: avoid_print
  print('Publish at parent zone:');
  // ignore: avoid_print
  print(
    '  example.com. IN DS ${material.ksk.keyTag} ${material.ksk.algorithm} '
    '${material.ksk.digestType} ${material.ksk.digest}',
  );
  // ignore: avoid_print
  print('========================================\n');

  // 3. Build the server. The keyCallback is called by the framework whenever
  //    a query needs to be signed (DO bit set in EDNS) or when a DNSKEY query
  //    arrives (auto-answered).
  final server = createServer(
    DnsServerOptions(
      udp4: (host: '127.0.0.1', port: 5354),
      udp6: null,
      tcp: (host: '127.0.0.1', port: 5354, idleMs: 30000),
      tls: null,
      alwaysAa: true,
      onError: (e, transport) {
        // ignore: avoid_print
        print('[$transport] error: $e');
      },
      dnssec: DnssecOptions(
        keyCallback: (name, cb) => cb(null, material),
        cache: true, // built-in in-memory RRSIG cache
      ),
    ),
    (req, res) {
      // 4. Answer from the parsed zone.
      final ans = answerFromZone(
        zone,
        req.name,
        req.type.toString(),
        (req.class_ ?? 'IN').toString(),
      );
      res.header['rcode'] = ans.rcode;
      res.answers.addAll(ans.answers);
      res.authority.addAll(ans.authority);
      res.additionals.addAll(ans.additionals);
      // ignore: avoid_print
      print(
        '${req.transport}  ${req.remoteAddress}  '
        '${req.name}/${req.type}  -> rcode=${ans.rcode} '
        '(${ans.reason}, ${ans.answers.length} ans)',
      );
      res.send();
    },
  );

  // ignore: avoid_print
  print(
    'Authoritative server for example.com. listening on 127.0.0.1:5354 (UDP+TCP)',
  );
  // ignore: avoid_print
  print('Press Ctrl+C to quit.');

  ProcessSignal.sigint.watch().listen((_) async {
    await server.close();
    // ignore: avoid_print
    print('shutdown.');
    exit(0);
  });
}
