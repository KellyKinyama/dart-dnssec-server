import 'dart:io';

import 'package:dart_dnssec_server/dart_dnssec_server.dart';

/// Minimal demo: starts a DNS server on UDP/53 (IPv4) that answers all
/// queries with NXDOMAIN. Run with elevated privileges or change the port.
void main(List<String> arguments) {
  final server = createServer(
    DnsServerOptions(
      udp4: (host: '127.0.0.1', port: 5353),
      udp6: null,
      tcp: null,
      tls: null,
      onError: (e, transport) =>
          // ignore: avoid_print
          print('[${transport}] error: $e'),
    ),
    (req, res) {
      res.header['rcode'] = 3; // NXDOMAIN
      res.send();
    },
  );
  // ignore: avoid_print
  print('dart-dnssec-server demo listening on 127.0.0.1:5353 (UDP).');
  // Keep the process alive.
  ProcessSignal.sigint.watch().listen((_) async {
    await server.close();
    // ignore: avoid_print
    print('shutdown.');
  });
}
