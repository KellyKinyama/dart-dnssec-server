/*
 * dnssec-server: DNS server (Dart port)
 */
import 'dart:convert';
import 'dart:typed_data';

// --- Binary helpers ---
int readU16(ByteData dv, int o) => dv.getUint16(o, Endian.big);
int writeU16(ByteData dv, int o, int v) {
  dv.setUint16(o, v & 0xFFFF, Endian.big);
  return o + 2;
}

int readU32(ByteData dv, int o) => dv.getUint32(o, Endian.big);
int writeU32(ByteData dv, int o, int v) {
  dv.setUint32(o, v & 0xFFFFFFFF, Endian.big);
  return o + 4;
}

ByteData dvFrom(Uint8List u8) =>
    ByteData.view(u8.buffer, u8.offsetInBytes, u8.lengthInBytes);

// --- UTF-8 helpers ---
final Utf8Encoder utf8Enc = const Utf8Encoder();
final Utf8Decoder utf8Dec = const Utf8Decoder(allowMalformed: true);

Uint8List encText(Object? s) =>
    Uint8List.fromList(utf8Enc.convert(s == null ? '' : s.toString()));

String decText(Uint8List bytes, int a, int b) =>
    utf8Dec.convert(bytes.sublist(a, b));

// Sublist that returns a Uint8List view-like copy (Dart's sublist returns a
// new Uint8List for typed lists already).
Uint8List sliceU8(Uint8List u, int start, [int? end]) {
  end ??= u.length;
  return Uint8List.fromList(u.sublist(start, end));
}

// --- IPv6 helpers ---
final RegExp _hextetRe = RegExp(r'^[0-9a-fA-F]{1,4}$');

Uint8List ipv6ToBytes(String s) {
  final zone = s.indexOf('%');
  if (zone != -1) s = s.substring(0, zone).trim();

  String? ipv4;
  final lastColon = s.lastIndexOf(':');
  if (s.contains('.')) {
    ipv4 = s.substring(lastColon + 1);
    s = s.substring(0, lastColon);
  }

  final parts = s.split('::');
  if (parts.length > 2)
    throw FormatException('AAAA: invalid IPv6 (multiple ::)');

  final head = parts[0].isEmpty
      ? <String>[]
      : parts[0].split(':').where((e) => e.isNotEmpty).toList();
  final tail = (parts.length == 2 && parts[1].isNotEmpty)
      ? parts[1].split(':').where((e) => e.isNotEmpty).toList()
      : <String>[];

  final hextets = <int>[];
  void pushHex(List<String> arr) {
    for (final h in arr) {
      if (h.isEmpty || h.length > 4 || !_hextetRe.hasMatch(h)) {
        throw FormatException('AAAA: invalid hextet "$h"');
      }
      hextets.add(int.parse(h, radix: 16));
    }
  }

  pushHex(head);
  final need =
      8 -
      hextets.length -
      (parts.length == 2 ? tail.length : 0) -
      (ipv4 != null ? 2 : 0);
  if (parts.length == 2) {
    for (var z = 0; z < need; z++) hextets.add(0);
    pushHex(tail);
  } else {
    if (ipv4 != null && hextets.length != 6)
      throw FormatException('AAAA: invalid IPv6');
    if (ipv4 == null && hextets.length != 8)
      throw FormatException('AAAA: invalid IPv6');
  }

  if (ipv4 != null) {
    final oct = ipv4.split('.');
    if (oct.length != 4) throw FormatException('AAAA: invalid IPv4 tail');
    for (var j = 0; j < 4; j += 2) {
      final a = int.parse(oct[j]);
      final b = int.parse(oct[j + 1]);
      if (a < 0 || a > 255 || b < 0 || b > 255)
        throw FormatException('AAAA: bad IPv4 octet');
      hextets.add((a << 8) | b);
    }
  }

  if (hextets.length != 8) throw FormatException('AAAA: normalization failed');
  final out = Uint8List(16);
  for (var k = 0; k < 8; k++) {
    out[k * 2] = (hextets[k] >> 8) & 0xff;
    out[k * 2 + 1] = hextets[k] & 0xff;
  }
  return out;
}

String bytesToIpv6(Uint8List bytes) {
  if (bytes.length != 16) throw FormatException('AAAA: need 16 bytes');
  final hextets = List<String>.filled(8, '0');
  for (var i = 0; i < 8; i++) {
    hextets[i] = ((bytes[i * 2] << 8) | bytes[i * 2 + 1]).toRadixString(16);
  }
  var bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (var h = 0; h < 8; h++) {
    if (hextets[h] == '0') {
      if (curStart == -1) {
        curStart = h;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestLen = curLen;
        bestStart = curStart;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen > 1) {
    final rep = <String>[
      ...hextets.sublist(0, bestStart),
      '',
      ...hextets.sublist(bestStart + bestLen),
    ];
    var s = rep.join(':');
    if (s.startsWith(':')) s = ':$s';
    if (s.endsWith(':')) s = '$s:';
    return s.replaceAll(':::', '::');
  }
  return hextets.join(':');
}

// --- DNS name helpers ---
String ensureDot(String? n) {
  if (n == null || n.isEmpty) return '.';
  return n.endsWith('.') ? n : '$n.';
}

String ensureNoDot(String? n) {
  if (n == null || n.isEmpty) return '';
  return n.endsWith('.') ? n.substring(0, n.length - 1) : n;
}

String? absName(String? name, String? origin) {
  if (name == '@') return ensureDot(origin);
  if (name == '.') return '.';
  if (name == null || name.isEmpty) return null;
  if (name.endsWith('.')) return name;
  if (origin == null || origin.isEmpty) return '$name.';
  return '$name.${ensureNoDot(origin)}.';
}

String fqdn(String? name) {
  if (name == null || name.isEmpty) return '.';
  var n = name.trim();
  if (!n.endsWith('.')) n += '.';
  return n.toLowerCase();
}

String ensureFqdnLower(Object? s) {
  var str = (s ?? '').toString().trim();
  return (str.endsWith('.') ? str : '$str.').toLowerCase();
}
