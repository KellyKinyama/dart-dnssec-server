// Example: a tiny DNS client built on top of dart_dnssec_server's wire codec.
//
// Sends a UDP query (with EDNS0, DO bit set) to a resolver and prints the
// decoded response.
//
// Run:    dart run example/client.dart www.example.com A 127.0.0.1 5354
//   or:   dart run example/client.dart example.com DNSKEY 1.1.1.1 53
//   or:   dart run example/client.dart example.com A

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:dart_dnssec_server/dart_dnssec_server.dart';

Future<void> main(List<String> args) async {
  final qname = args.isNotEmpty ? args[0] : 'example.com';
  final qtype = args.length > 1 ? args[1].toUpperCase() : 'A';
  final server = args.length > 2 ? args[2] : '1.1.1.1';
  final port = args.length > 3 ? int.parse(args[3]) : 53;

  final id = Random.secure().nextInt(0xFFFF);

  // Build a recursive query, with EDNS0 (DO=true so the responder will sign).
  final query = encodeMessage({
    'header': {
      'id': id,
      'qr': false,
      'opcode': 0,
      'rd': true,
      'qdcount': 1,
      'arcount': 1,
    },
    'questions': [
      {'name': qname, 'type': qtype, 'class': 'IN'},
    ],
    'edns': {
      'udpSize': 4096,
      'extRcode': 0,
      'version': 0,
      'do': true,
      'options': <Map<String, dynamic>>[],
    },
  });

  final sock = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
  final dest = (await InternetAddress.lookup(
    server,
  )).firstWhere((a) => a.type == InternetAddressType.IPv4);
  sock.send(query, dest, port);

  // ignore: avoid_print
  print(
    '-> $qname  $qtype  (id=$id)  to $server:$port  (${query.length} bytes)\n',
  );

  final completer = Completer<void>();
  Timer(const Duration(seconds: 5), () {
    if (!completer.isCompleted) {
      // ignore: avoid_print
      print('timeout.');
      sock.close();
      completer.complete();
    }
  });

  sock.listen((event) {
    if (event != RawSocketEvent.read) return;
    final dg = sock.receive();
    if (dg == null) return;
    final reply = decodeMessage(dg.data);
    _printMessage(reply, dg.data);
    sock.close();
    if (!completer.isCompleted) completer.complete();
  });

  await completer.future;
}

void _printMessage(DnsMessage m, Uint8List raw) {
  final h = m.header;
  // ignore: avoid_print
  print(
    '<- ${raw.length} bytes  '
    'id=${h['id']}  rcode=${h['rcode']}  '
    'qd=${h['qdcount']} an=${h['ancount']} ns=${h['nscount']} ar=${h['arcount']}  '
    'flags=${[if (h['qr'] == true) 'qr', if (h['aa'] == true) 'aa', if (h['tc'] == true) 'tc', if (h['rd'] == true) 'rd', if (h['ra'] == true) 'ra', if (h['ad'] == true) 'ad', if (h['cd'] == true) 'cd'].join(',')}\n',
  );

  if (m.edns != null) {
    // ignore: avoid_print
    print(
      ';; EDNS: udpSize=${m.edns!['udpSize']}  do=${m.edns!['do']}  '
      'extRcode=${m.edns!['extRcode']}  version=${m.edns!['version']}\n',
    );
  }

  void section(String label, List<Map<String, dynamic>> rrs) {
    if (rrs.isEmpty) return;
    // ignore: avoid_print
    print(';; $label SECTION:');
    for (final rr in rrs) {
      // ignore: avoid_print
      print(
        '${rr['name']}\t${rr['ttl']}\t${rr['class']}\t${rr['type']}\t'
        '${_renderRdata(rr)}',
      );
    }
    // ignore: avoid_print
    print('');
  }

  section('QUESTION', m.questions);
  section('ANSWER', m.answers);
  section('AUTHORITY', m.authority);
  section(
    'ADDITIONAL',
    m.additionals.where((rr) => rr['type'] != 'OPT').toList(),
  );
}

String _renderRdata(Map<String, dynamic> rr) {
  final d = rr['data'];
  if (d == null) return '';
  if (d is Map) {
    return d.entries
        .map((e) {
          final v = e.value;
          if (v is Uint8List) {
            return '${e.key}=<${v.length} bytes>';
          }
          return '${e.key}=$v';
        })
        .join(' ');
  }
  return d.toString();
}
