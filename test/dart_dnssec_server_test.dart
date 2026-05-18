import 'package:dart_dnssec_server/dart_dnssec_server.dart';
import 'package:test/test.dart';

void main() {
  test('encode/decode roundtrip of a simple A query', () {
    final wire = encodeMessage({
      'header': {'id': 0x1234, 'rd': true, 'qdcount': 1},
      'questions': [
        {'name': 'example.com.', 'type': 'A', 'class': 'IN'},
      ],
    });
    final back = decodeMessage(wire);
    expect(back.header['id'], 0x1234);
    expect(back.questions.first['name'], 'example.com.');
    expect(back.questions.first['type'], 'A');
  });

  test('DNSSEC material generation', () {
    final m = buildDnssecMaterial(signersName: 'example.com.');
    expect(m.signersName, 'example.com.');
    expect(m.ksk.algorithm, 13);
    expect(m.zsk.algorithm, 13);
    expect(m.ksk.keyTag >= 0 && m.ksk.keyTag <= 0xFFFF, isTrue);
  });
}
