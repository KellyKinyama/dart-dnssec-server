/*
 * dnssec-server: DNS server (Dart port)
 * Wire-format encode/decode + zone file parser.
 */
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'constants.dart';
import 'edns.dart';
import 'types.dart';
import 'utils.dart';

// Re-export some helpers for convenience.
export 'constants.dart';
export 'types.dart' show encodeName, decodeName, makeNameRdataEncoder, types;

final Random _rng = Random.secure();

class _DecodedHeader {
  final Map<String, dynamic> header;
  final int bytes;
  _DecodedHeader(this.header, this.bytes);
}

_DecodedHeader decodeHeader(Uint8List buf) {
  final dv = dvFrom(buf);
  final id = dv.getUint16(0, Endian.big);
  final flags = dv.getUint16(2, Endian.big);
  final qd = dv.getUint16(4, Endian.big);
  final an = dv.getUint16(6, Endian.big);
  final ns = dv.getUint16(8, Endian.big);
  final ar = dv.getUint16(10, Endian.big);
  return _DecodedHeader({
    'id': id,
    'qr': (flags & 0x8000) != 0,
    'opcode': (flags >> 11) & 0xF,
    'aa': (flags & 0x0400) != 0,
    'tc': (flags & 0x0200) != 0,
    'rd': (flags & 0x0100) != 0,
    'ra': (flags & 0x0080) != 0,
    'z': (flags & 0x0040) != 0,
    'ad': (flags & 0x0020) != 0,
    'cd': (flags & 0x0010) != 0,
    'rcode': flags & 0x000F,
    'qdcount': qd,
    'ancount': an,
    'nscount': ns,
    'arcount': ar,
  }, 12);
}

Uint8List encodeHeader(Map<String, dynamic> h) {
  final out = Uint8List(12);
  final dv = ByteData.view(out.buffer);
  var f = 0;
  if (h['qr'] == true) f |= 0x8000;
  f |= ((h['opcode'] ?? 0) as int) << 11;
  if (h['aa'] == true) f |= 0x0400;
  if (h['tc'] == true) f |= 0x0200;
  if (h['rd'] == true) f |= 0x0100;
  if (h['ra'] == true) f |= 0x0080;
  if (h['z'] == true) f |= 0x0040;
  if (h['ad'] == true) f |= 0x0020;
  if (h['cd'] == true) f |= 0x0010;
  f |= ((h['rcode'] ?? 0) as int) & 0xF;
  dv.setUint16(0, ((h['id'] ?? 0) as int) & 0xFFFF, Endian.big);
  dv.setUint16(2, f, Endian.big);
  dv.setUint16(4, ((h['qdcount'] ?? 0) as int) & 0xFFFF, Endian.big);
  dv.setUint16(6, ((h['ancount'] ?? 0) as int) & 0xFFFF, Endian.big);
  dv.setUint16(8, ((h['nscount'] ?? 0) as int) & 0xFFFF, Endian.big);
  dv.setUint16(10, ((h['arcount'] ?? 0) as int) & 0xFFFF, Endian.big);
  return out;
}

// ===== Name compression for message-encode =====
int encodeNameCompressed(
  Uint8List out,
  int off,
  String? name,
  Map<String, int> dict,
) {
  var n = name ?? '.';
  if (n == '.') {
    out[off++] = 0;
    return off;
  }
  if (!n.endsWith('.')) n += '.';
  final labels = n.substring(0, n.length - 1).split('.');
  for (var i = 0; i < labels.length; i++) {
    final suffix = '${labels.sublist(i).join('.')}.';
    final key = suffix.toLowerCase();
    final ptr = dict[key];
    if (ptr != null) {
      if (ptr >= 0x4000) throw FormatException('bad name ptr');
      out[off++] = 0xC0 | ((ptr >> 8) & 0x3F);
      out[off++] = ptr & 0xFF;
      return off;
    }
    dict[key] = off;
    final lab = labels[i];
    final lb = utf8.encode(lab);
    if (lb.isEmpty || lb.length > 63) throw FormatException('label len');
    out[off++] = lb.length;
    out.setRange(off, off + lb.length, lb);
    off += lb.length;
  }
  out[off++] = 0;
  return off;
}

class _DecodedQuestion {
  final Map<String, dynamic> value;
  final int off;
  _DecodedQuestion(this.value, this.off);
}

_DecodedQuestion decodeQuestion(Uint8List buf, int off) {
  final n = decodeName(buf, off);
  off = n.off;
  final dv = dvFrom(buf);
  final qtype = dv.getUint16(off, Endian.big);
  off += 2;
  final qclass = dv.getUint16(off, Endian.big);
  off += 2;
  return _DecodedQuestion({
    'name': n.name,
    'type': codeToType[qtype] ?? qtype,
    'class': codeToClass[qclass] ?? qclass,
  }, off);
}

int encodeQuestion(
  Uint8List out,
  int off,
  Map<String, dynamic> q,
  Map<String, int> dict,
) {
  off = encodeNameCompressed(out, off, q['name'] as String?, dict);
  final dv = ByteData.view(out.buffer);
  final tcode = q['type'] is String
      ? (typeToCode[q['type']] ?? 0)
      : (q['type'] as int);
  final ccode = q['class'] is String
      ? (classToCode[q['class']] ?? 1)
      : (q['class'] == null ? 1 : q['class'] as int);
  dv.setUint16(off, tcode & 0xFFFF, Endian.big);
  off += 2;
  dv.setUint16(off, ccode & 0xFFFF, Endian.big);
  off += 2;
  return off;
}

// ===== RR encode/decode (with EDNS awareness) =====
Map<String, dynamic> _unpackOptTtl(int ttl) {
  return {
    'extRcode': (ttl >> 24) & 0xFF,
    'version': (ttl >> 16) & 0xFF,
    'do': (ttl & 0x00008000) != 0,
    'z': ttl & 0x00007FFF,
  };
}

int _packOptTtl(Map<String, dynamic> edns) {
  var ttl = (((edns['extRcode'] ?? 0) as int) & 0xFF) << 24;
  ttl |= (((edns['version'] ?? 0) as int) & 0xFF) << 16;
  final flags =
      (edns['do'] == true ? 0x8000 : 0) | (((edns['z'] ?? 0) as int) & 0x7FFF);
  ttl |= flags;
  return ttl & 0xFFFFFFFF;
}

class _DecodedRr {
  final Map<String, dynamic> value;
  final int off;
  _DecodedRr(this.value, this.off);
}

_DecodedRr decodeRR(Uint8List buf, int off) {
  final n = decodeName(buf, off);
  off = n.off;
  final dv = dvFrom(buf);
  final typeCode = dv.getUint16(off, Endian.big);
  off += 2;
  final klass = dv.getUint16(off, Endian.big);
  off += 2;
  final ttl = dv.getUint32(off, Endian.big);
  off += 4;
  final rdlen = dv.getUint16(off, Endian.big);
  off += 2;

  if (typeCode == 41) {
    final udpSize = klass;
    final x = _unpackOptTtl(ttl);
    final optVal = types['OPT']!.decode!(buf, off, rdlen).value;
    final optsRaw = (optVal['options'] as List).cast<Map<String, dynamic>>();
    final optsStructured = parseEDNSOptions(optsRaw);
    final edns = {
      'udpSize': udpSize,
      'extRcode': x['extRcode'],
      'version': x['version'],
      'do': x['do'],
      'z': x['z'],
      'options': optsRaw,
      'optionsStructured': optsStructured,
    };
    off += rdlen;
    return _DecodedRr({
      'name': n.name,
      'type': 'OPT',
      'class': udpSize,
      'ttl': ttl,
      'data': optVal,
      '_edns': edns,
    }, off);
  }

  final typeName = codeToType[typeCode] ?? typeCode.toString();
  final impl = types[typeName];
  if (impl == null || impl.decode == null) {
    throw FormatException('no decoder for type $typeName');
  }
  final dec = impl.decode!(buf, off, rdlen);
  off += rdlen;

  return _DecodedRr({
    'name': n.name,
    'type': typeName,
    'class': codeToClass[klass] ?? klass,
    'ttl': ttl,
    'data': dec.value,
  }, off);
}

int encodeRR(
  Uint8List out,
  int off,
  Map<String, dynamic> rr,
  Map<String, int> dict,
) {
  final tcode = rr['type'] is String
      ? (typeToCode[rr['type']] ?? 0)
      : (rr['type'] as int);
  final dv = ByteData.view(out.buffer);

  if (tcode == 41) {
    final edns =
        (rr['edns'] is Map
                ? rr['edns']
                : (rr['data'] is Map ? rr['data'] : <String, dynamic>{}))
            as Map<String, dynamic>;
    List<Map<String, dynamic>> opts;
    if (edns['options'] is List) {
      opts = (edns['options'] as List).cast<Map<String, dynamic>>();
    } else if (edns['optionsStructured'] is Map) {
      opts = buildEDNSOptions(
        edns['optionsStructured'] as Map<String, dynamic>,
      );
    } else {
      opts = const [];
    }
    final optData = types['OPT']!.encode!({'options': opts});

    off = encodeNameCompressed(out, off, (rr['name'] ?? '.') as String, dict);
    dv.setUint16(off, 41, Endian.big);
    off += 2;
    dv.setUint16(off, ((edns['udpSize'] ?? 1232) as int) & 0xFFFF, Endian.big);
    off += 2;
    dv.setUint32(
      off,
      _packOptTtl({
        'extRcode': edns['extRcode'] ?? 0,
        'version': edns['version'] ?? 0,
        'do': edns['do'] == true,
        'z': edns['z'] ?? 0,
      }),
      Endian.big,
    );
    off += 4;
    dv.setUint16(off, optData.length & 0xFFFF, Endian.big);
    off += 2;
    out.setRange(off, off + optData.length, optData);
    off += optData.length;
    return off;
  }

  off = encodeNameCompressed(out, off, rr['name'] as String?, dict);
  dv.setUint16(off, tcode & 0xFFFF, Endian.big);
  off += 2;
  final ccode = rr['class'] is String
      ? (classToCode[rr['class']] ?? 1)
      : (rr['class'] == null ? 1 : (rr['class'] as int));
  dv.setUint16(off, ccode & 0xFFFF, Endian.big);
  off += 2;
  dv.setUint32(off, ((rr['ttl'] ?? 0) as int) & 0xFFFFFFFF, Endian.big);
  off += 4;

  final typeName = rr['type'] is String
      ? rr['type'] as String
      : codeToType[tcode] ?? '';
  final impl = types[typeName];
  if (impl == null || impl.encode == null) {
    throw FormatException('no encoder for type ${rr['type']}');
  }
  final data = (rr['data'] is Map ? rr['data'] : rr) as Map<String, dynamic>;
  final rdata = impl.encode!(data);
  dv.setUint16(off, rdata.length & 0xFFFF, Endian.big);
  off += 2;
  out.setRange(off, off + rdata.length, rdata);
  off += rdata.length;
  return off;
}

// ===== Message decode/encode =====
class DnsMessage {
  Map<String, dynamic> header;
  List<Map<String, dynamic>> questions;
  List<Map<String, dynamic>> answers;
  List<Map<String, dynamic>> authority;
  List<Map<String, dynamic>> additionals;
  Map<String, dynamic>? edns;

  DnsMessage({
    required this.header,
    required this.questions,
    required this.answers,
    required this.authority,
    required this.additionals,
    this.edns,
  });

  Map<String, dynamic> toMap() => {
    'header': header,
    'questions': questions,
    'answers': answers,
    'authority': authority,
    'additionals': additionals,
    'edns': edns,
  };
}

DnsMessage decodeMessage(Uint8List buf) {
  ensureTypesInitialized();
  final h = decodeHeader(buf);
  var off = h.bytes;
  final questions = <Map<String, dynamic>>[];
  final hdr = h.header;
  for (var i = 0; i < (hdr['qdcount'] as int); i++) {
    final q = decodeQuestion(buf, off);
    off = q.off;
    questions.add(q.value);
  }

  Map<String, dynamic>? edns;
  void readRRs(int n, List<Map<String, dynamic>> into) {
    for (var i = 0; i < n; i++) {
      final rr = decodeRR(buf, off);
      off = rr.off;
      if (rr.value['_edns'] != null)
        edns = rr.value['_edns'] as Map<String, dynamic>;
      into.add({
        'name': rr.value['name'],
        'type': rr.value['type'],
        'class': rr.value['class'],
        'ttl': rr.value['ttl'],
        'data': rr.value['data'],
      });
    }
  }

  final answers = <Map<String, dynamic>>[];
  final authority = <Map<String, dynamic>>[];
  final additionals = <Map<String, dynamic>>[];
  readRRs(hdr['ancount'] as int, answers);
  readRRs(hdr['nscount'] as int, authority);
  readRRs(hdr['arcount'] as int, additionals);

  return DnsMessage(
    header: hdr,
    questions: questions,
    answers: answers,
    authority: authority,
    additionals: additionals,
    edns: edns,
  );
}

// Shared encode buffer (synchronous use only).
final Uint8List _encodeBuf = Uint8List(65535);

Uint8List encodeMessage(dynamic msgIn) {
  ensureTypesInitialized();
  final Map<String, dynamic> msg = (msgIn is DnsMessage)
      ? msgIn.toMap()
      : msgIn as Map<String, dynamic>;

  final questions =
      (msg['questions'] as List?)?.cast<Map<String, dynamic>>() ?? const [];
  final answers =
      (msg['answers'] as List?)?.cast<Map<String, dynamic>>() ?? const [];
  final authority =
      (msg['authority'] as List?)?.cast<Map<String, dynamic>>() ?? const [];
  final additionals =
      (msg['additionals'] as List?)?.cast<Map<String, dynamic>>() ?? const [];

  final qd = questions.length;
  final an = answers.length;
  final ns = authority.length;
  var ar = additionals.length;
  final hasExplicitOpt = additionals.any(
    (r) => r['type'] == 'OPT' || r['type'] == 41,
  );
  if (msg['edns'] != null && !hasExplicitOpt) ar += 1;

  final hIn =
      (msg['header'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
  final h = <String, dynamic>{
    'id': _rng.nextInt(65536),
    'qr': false,
    'opcode': 0,
    'aa': false,
    'tc': false,
    'rd': true,
    'ra': false,
    'z': false,
    'ad': false,
    'cd': false,
    'rcode': 0,
    ...hIn,
    'qdcount': qd,
    'ancount': an,
    'nscount': ns,
    'arcount': ar,
  };

  final out = _encodeBuf;
  var off = 0;
  out.setRange(0, 12, encodeHeader(h));
  off += 12;

  final dict = <String, int>{};
  for (final q in questions) {
    off = encodeQuestion(out, off, q, dict);
  }
  for (final rr in answers) {
    off = encodeRR(out, off, rr, dict);
  }
  for (final rr in authority) {
    off = encodeRR(out, off, rr, dict);
  }
  final addList = List<Map<String, dynamic>>.from(additionals);
  if (msg['edns'] != null && !hasExplicitOpt) {
    addList.add({'name': '.', 'type': 'OPT', 'edns': msg['edns']});
  }
  for (final rr in addList) {
    off = encodeRR(out, off, rr, dict);
  }
  return Uint8List.fromList(out.sublist(0, off));
}

// ===== DNSSEC canonical encoding helpers =====
int encodeNameCanonical(Uint8List out, int off, String? name) =>
    encodeName(out, off, ensureFqdnLower(name));

Map<String, dynamic> _canonicalizeRdataNames(Map<String, dynamic> rr) {
  final t = rr['type'] is String
      ? rr['type'] as String
      : codeToType[rr['type'] as int] ?? '';
  final d = (rr['data'] is Map ? rr['data'] : rr) as Map<String, dynamic>;
  final x = Map<String, dynamic>.from(d);
  String f(Object? n) => ensureFqdnLower(n);

  switch (t) {
    case 'NS':
    case 'CNAME':
    case 'PTR':
    case 'DNAME':
      x['name'] = f(d['name']);
      break;
    case 'SOA':
      x['mname'] = f(d['mname']);
      x['rname'] = f(d['rname']);
      break;
    case 'MX':
      x['exchange'] = f(d['exchange']);
      break;
    case 'KX':
      x['exchanger'] = f(d['exchanger']);
      break;
    case 'AFSDB':
      x['hostname'] = f(d['hostname']);
      break;
    case 'LP':
      x['fqdn'] = f(d['fqdn']);
      break;
    case 'SRV':
      x['target'] = f(d['target']);
      break;
    case 'RP':
      x['mbox'] = f(d['mbox']);
      x['txt'] = f(d['txt']);
      break;
    case 'MINFO':
      x['rmailbx'] = f(d['rmailbx']);
      x['emailbx'] = f(d['emailbx']);
      break;
    case 'HIP':
      if (d['servers'] is List) {
        x['servers'] = (d['servers'] as List).map(f).toList();
      }
      break;
    case 'NXT':
      x['next'] = f(d['next']);
      break;
    case 'NSEC':
      x['nextDomainName'] = f(d['nextDomainName']);
      break;
    case 'TSIG':
    case 'TKEY':
      x['algorithm'] = f(d['algorithm']);
      break;
    case 'SVCB':
    case 'HTTPS':
      x['targetName'] = f(d['targetName']);
      break;
  }
  return x;
}

Uint8List _encodeRdataCanonical(Map<String, dynamic> rr) {
  final typeStr = rr['type'] is String
      ? rr['type'] as String
      : codeToType[rr['type'] as int] ?? '';
  final enc = types[typeStr]?.encode;
  if (enc == null) throw FormatException('no encoder for type $typeStr');
  return enc(_canonicalizeRdataNames(rr));
}

class _CanonicalRr {
  final Uint8List rdata;
  final Uint8List full;
  _CanonicalRr(this.rdata, this.full);
}

_CanonicalRr _encodeRrCanonical(Map<String, dynamic> rr, int originalTtl) {
  final typeStr = rr['type'] is String
      ? rr['type'] as String
      : codeToType[rr['type'] as int] ?? '';
  final tcode = rr['type'] is String
      ? (typeToCode[typeStr] ?? 0)
      : rr['type'] as int;
  final ccode = rr['class'] is String
      ? (classToCode[rr['class']] ?? 1)
      : (rr['class'] == null ? 1 : rr['class'] as int);
  final rdata = _encodeRdataCanonical(rr);

  final nameBuf = Uint8List(256);
  final noff = encodeNameCanonical(nameBuf, 0, rr['name'] as String?);

  final out = Uint8List(noff + 10 + rdata.length);
  out.setRange(0, noff, nameBuf);
  final dv = ByteData.view(out.buffer);
  var o = noff;
  dv.setUint16(o, tcode & 0xFFFF, Endian.big);
  o += 2;
  dv.setUint16(o, ccode & 0xFFFF, Endian.big);
  o += 2;
  dv.setUint32(o, originalTtl & 0xFFFFFFFF, Endian.big);
  o += 4;
  dv.setUint16(o, rdata.length & 0xFFFF, Endian.big);
  o += 2;
  out.setRange(o, o + rdata.length, rdata);
  return _CanonicalRr(rdata, out);
}

/// Build canonical RRset bytes for DNSSEC signing (RFC 4034 §6).
Uint8List buildRRsetBytesFromAnswers(List<Map<String, dynamic>> answers) {
  if (answers.isEmpty) return Uint8List(0);

  final owner = ensureFqdnLower(answers[0]['name']);
  final type0 = answers[0]['type'] is String
      ? (answers[0]['type'] as String).toUpperCase()
      : answers[0]['type'];
  final cls0 = answers[0]['class'] ?? 'IN';
  final ttl0 = (answers[0]['ttl'] ?? 0) as int;

  final items = answers.map((rr) {
    final rrn = Map<String, dynamic>.from(rr)
      ..['name'] = owner
      ..['type'] = type0
      ..['class'] = cls0;
    return _encodeRrCanonical(rrn, ttl0);
  }).toList();

  items.sort((a, b) {
    final n = min(a.rdata.length, b.rdata.length);
    for (var i = 0; i < n; i++) {
      final d = a.rdata[i] - b.rdata[i];
      if (d != 0) return d;
    }
    return a.rdata.length - b.rdata.length;
  });

  var total = 0;
  for (final it in items) total += it.full.length;
  final out = Uint8List(total);
  var off = 0;
  for (final it in items) {
    out.setRange(off, off + it.full.length, it.full);
    off += it.full.length;
  }
  return out;
}

// =============== Zone file parser ===============
class ParsedZone {
  String origin;
  int defaultTtl;
  List<Map<String, dynamic>> records;
  Map<String, List<Map<String, dynamic>>>? index; // populated lazily

  ParsedZone({
    required this.origin,
    required this.defaultTtl,
    required this.records,
  });
}

int? _toU32(String? x) {
  if (x == null) return null;
  final n = int.tryParse(x);
  if (n == null || n < 0) return null;
  return n & 0xFFFFFFFF;
}

int? _parseTtl(String? ttlStr) {
  if (ttlStr == null || ttlStr.isEmpty) return null;
  if (RegExp(r'^\d+$').hasMatch(ttlStr)) return _toU32(ttlStr);
  final m = RegExp(
    r'^(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$',
    caseSensitive: false,
  ).firstMatch(ttlStr);
  if (m == null) return null;
  int g(int i) => m.group(i) != null ? int.parse(m.group(i)!) : 0;
  final w = g(1), d = g(2), h = g(3), mi = g(4), s = g(5);
  final total = (((w * 7 + d) * 24 + h) * 60 + mi) * 60 + s;
  return total & 0xFFFFFFFF;
}

Uint8List _b64ToBytes(String s) {
  try {
    final cleaned = s
        .replaceAll(RegExp(r'\s+'), '')
        .replaceAll('-', '+')
        .replaceAll('_', '/');
    final padded = cleaned.padRight(((cleaned.length + 3) ~/ 4) * 4, '=');
    return Uint8List.fromList(base64.decode(padded));
  } catch (_) {
    return Uint8List(0);
  }
}

Uint8List _hexToBytes(String s) {
  final clean = s.replaceAll(RegExp(r'\s+'), '');
  if (clean.length.isOdd) return Uint8List(0);
  final out = Uint8List(clean.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(clean.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

Uint8List _textTokensToBytes(List<String> tokens) {
  final joined = tokens.join();
  if (RegExp(r'^[0-9A-Fa-f]+$').hasMatch(joined) && joined.length.isEven) {
    return _hexToBytes(joined);
  }
  return _b64ToBytes(joined);
}

String _unescapeText(String s) {
  final sb = StringBuffer();
  for (var i = 0; i < s.length; i++) {
    final c = s[i];
    if (c == r'\\' || c == '\\') {
      // backslash escape
      final j = i + 1;
      if (j + 2 < s.length &&
          _isDigit(s[j]) &&
          _isDigit(s[j + 1]) &&
          _isDigit(s[j + 2])) {
        final code = int.parse(s.substring(j, j + 3), radix: 8) & 0xFF;
        sb.writeCharCode(code);
        i += 3;
        continue;
      }
      if (j < s.length) {
        sb.write(s[j]);
        i++;
        continue;
      }
    }
    sb.write(c);
  }
  return sb.toString();
}

bool _isDigit(String c) => c.codeUnitAt(0) >= 48 && c.codeUnitAt(0) <= 57;

List<String> _splitLogicalLines(String txt) {
  final lines = txt.split(RegExp(r'\r?\n'));
  final out = <String>[];
  var cur = '';
  var depth = 0;
  for (final line in lines) {
    var q = false, esc = false;
    final cleaned = StringBuffer();
    for (var k = 0; k < line.length; k++) {
      final ch = line[k];
      if (!q && ch == ';') break;
      if (ch == '"' && !esc) q = !q;
      if (ch == '(' && !q) depth++;
      if (ch == ')' && !q && depth > 0) depth--;
      cleaned.write(ch);
      esc = (ch == '\\' && !esc);
    }
    cur += '${cleaned.toString()} ';
    if (depth == 0) {
      final trimmed = cur.replaceAll(RegExp(r'\s+'), ' ').trim();
      if (trimmed.isNotEmpty) out.add(trimmed);
      cur = '';
    }
  }
  if (cur.trim().isNotEmpty) out.add(cur.trim());
  return out;
}

List<String> _tokenize(String s) {
  final toks = <String>[];
  final buf = StringBuffer();
  var q = false, esc = false;
  for (var i = 0; i < s.length; i++) {
    final ch = s[i];
    if (q) {
      if (esc) {
        buf.write(ch);
        esc = false;
        continue;
      }
      if (ch == '\\') {
        esc = true;
        continue;
      }
      if (ch == '"') {
        q = false;
        toks.add(buf.toString());
        buf.clear();
        continue;
      }
      buf.write(ch);
    } else {
      if (ch == '"') {
        if (buf.isNotEmpty) {
          toks.add(buf.toString());
          buf.clear();
        }
        q = true;
        continue;
      }
      if (RegExp(r'\s').hasMatch(ch)) {
        if (buf.isNotEmpty) {
          toks.add(buf.toString());
          buf.clear();
        }
        continue;
      }
      buf.write(ch);
    }
  }
  if (buf.isNotEmpty) toks.add(buf.toString());
  return toks;
}

String _stableStringify(Object? obj) {
  if (obj == null || obj is num || obj is String || obj is bool) return '$obj';
  if (obj is Uint8List) {
    final sb = StringBuffer('[');
    for (var i = 0; i < obj.length; i++) {
      if (i > 0) sb.write(',');
      sb.write(obj[i]);
    }
    sb.write(']');
    return sb.toString();
  }
  if (obj is List) {
    return '[${obj.map(_stableStringify).join(',')}]';
  }
  if (obj is Map) {
    final keys = obj.keys.map((e) => e.toString()).toList()..sort();
    return '{${keys.map((k) => '$k:${_stableStringify(obj[k])}').join(',')}}';
  }
  return obj.toString();
}

String _rrKey(Map<String, dynamic> rr) {
  return '${rr['name']}|${rr['type']}|${rr['class']}|${(rr['ttl'] as int) & 0xFFFFFFFF}|${_stableStringify(rr['data'])}';
}

class _ZoneState {
  String origin;
  int? defaultTtl;
  String? lastOwner;
  _ZoneState({required this.origin, this.defaultTtl});
}

Map<String, dynamic>? _parseRR(List<String> tokens, _ZoneState state) {
  if (tokens.isEmpty) return null;
  var idx = 0;
  String? owner;
  int? ttl;
  String rrclass = 'IN';
  String? type;

  if (tokens[0].startsWith(r'$')) {
    final d = tokens[0].toUpperCase();
    if (d == r'$ORIGIN') {
      if (tokens.length < 2) return null;
      state.origin = ensureDot(tokens[1]);
      return null;
    }
    if (d == r'$TTL') {
      if (tokens.length < 2) return null;
      state.defaultTtl = _parseTtl(tokens[1]);
      return null;
    }
    return null; // $INCLUDE etc unsupported
  }

  if (idx < tokens.length) {
    final t0 = tokens[idx];
    final maybeType = t0.toUpperCase();
    final maybeTtl = _parseTtl(t0);
    final isClass = classToCode.containsKey(maybeType);
    final isType = typeToCode.containsKey(maybeType);
    if (!isType && !isClass && maybeTtl == null) {
      owner = t0;
      idx++;
    }
  }
  if (idx < tokens.length) {
    final t = _parseTtl(tokens[idx]);
    if (t != null) {
      ttl = t;
      idx++;
    }
  }
  if (idx < tokens.length) {
    final c = tokens[idx].toUpperCase();
    if (classToCode.containsKey(c)) {
      rrclass = c;
      idx++;
    }
  }
  if (idx >= tokens.length) return null;
  type = tokens[idx].toUpperCase();
  idx++;
  if (!typeToCode.containsKey(type)) return null;
  owner ??= state.lastOwner ?? '@';
  final fq = absName(owner, state.origin);
  ttl ??= state.defaultTtl ?? 3600;
  final rdtoks = tokens.sublist(idx);

  final rr = <String, dynamic>{
    'name': fq,
    'type': type,
    'class': rrclass,
    'ttl': ttl & 0xFFFFFFFF,
    'data': null,
  };

  String? nameArg(int i) => absName(rdtoks[i], state.origin);
  int? intArg(int i) => _toU32(rdtoks[i]);

  switch (type) {
    case 'SOA':
      final toks = rdtoks.where((t) => t != '(' && t != ')').toList();
      rr['data'] = {
        'mname': absName(toks[0], state.origin),
        'rname': absName(toks[1], state.origin),
        'serial': int.parse(toks[2]) & 0xFFFFFFFF,
        'refresh': _parseTtl(toks[3]) ?? _toU32(toks[3]),
        'retry': _parseTtl(toks[4]) ?? _toU32(toks[4]),
        'expire': _parseTtl(toks[5]) ?? _toU32(toks[5]),
        'minimum': _parseTtl(toks[6]) ?? _toU32(toks[6]),
      };
      break;
    case 'A':
      rr['data'] = {'address': rdtoks[0]};
      break;
    case 'AAAA':
      rr['data'] = {'address': ipv6ToBytes(rdtoks[0])};
      break;
    case 'NS':
    case 'CNAME':
    case 'PTR':
    case 'DNAME':
      rr['data'] = {'name': nameArg(0)};
      break;
    case 'MX':
      rr['data'] = {'preference': intArg(0), 'exchange': nameArg(1)};
      break;
    case 'TXT':
      rr['data'] = {'texts': rdtoks.map(_unescapeText).toList()};
      break;
    case 'HINFO':
      rr['data'] = {'cpu': rdtoks[0], 'os': rdtoks[1]};
      break;
    case 'MINFO':
      rr['data'] = {'rmailbx': nameArg(0), 'emailbx': nameArg(1)};
      break;
    case 'RP':
      rr['data'] = {'mbox': nameArg(0), 'txt': nameArg(1)};
      break;
    case 'AFSDB':
      rr['data'] = {'subtype': intArg(0), 'hostname': nameArg(1)};
      break;
    case 'X25':
      rr['data'] = {'address': rdtoks[0]};
      break;
    case 'ISDN':
      rr['data'] = {
        'address': rdtoks[0],
        'sa': rdtoks.length > 1 ? rdtoks[1] : null,
      };
      break;
    case 'RT':
      rr['data'] = {'preference': intArg(0), 'host': nameArg(1)};
      break;
    case 'NSAP':
      rr['data'] = {'address': _hexToBytes(rdtoks[0])};
      break;
    case 'PX':
      rr['data'] = {
        'preference': intArg(0),
        'MAP822': nameArg(1),
        'MAPX400': nameArg(2),
      };
      break;
    case 'GPOS':
      rr['data'] = {
        'latitude': rdtoks[0],
        'longitude': rdtoks[1],
        'altitude': rdtoks[2],
      };
      break;
    case 'WKS':
      rr['data'] = {
        'address': rdtoks[0],
        'protocol': intArg(1),
        'bitmap': _textTokensToBytes(rdtoks.sublist(2)),
      };
      break;
    case 'NULL':
      rr['data'] = {'raw': _textTokensToBytes(rdtoks)};
      break;
    case 'SRV':
      rr['data'] = {
        'priority': intArg(0),
        'weight': intArg(1),
        'port': intArg(2),
        'target': nameArg(3),
      };
      break;
    case 'NAPTR':
      rr['data'] = {
        'order': intArg(0),
        'preference': intArg(1),
        'flags': rdtoks[2],
        'services': rdtoks[3],
        'regexp': rdtoks[4],
        'replacement': nameArg(5),
      };
      break;
    case 'URI':
      rr['data'] = {
        'priority': intArg(0),
        'weight': intArg(1),
        'target': _unescapeText(rdtoks.sublist(2).join(' ')),
      };
      break;
    case 'DNSKEY':
    case 'CDNSKEY':
    case 'KEY':
      rr['data'] = {
        'flags': intArg(0),
        'protocol': intArg(1),
        'algorithm': intArg(2),
        'key': _b64ToBytes(rdtoks.sublist(3).join()),
      };
      break;
    case 'DS':
    case 'CDS':
    case 'DLV':
    case 'TA':
      rr['data'] = {
        'keyTag': intArg(0),
        'algorithm': intArg(1),
        'digestType': intArg(2),
        'digest': _hexToBytes(rdtoks.sublist(3).join()),
      };
      break;
    case 'RRSIG':
    case 'SIG':
      rr['data'] = {
        'typeCovered': rdtoks[0],
        'algorithm': intArg(1),
        'labels': intArg(2),
        'originalTTL': intArg(3),
        'expiration': _toU32(rdtoks[4]),
        'inception': _toU32(rdtoks[5]),
        'keyTag': intArg(6),
        'signersName': absName(rdtoks[7], state.origin),
        'signature': _b64ToBytes(rdtoks.sublist(8).join()),
      };
      break;
    case 'NSEC':
      rr['data'] = {
        'nextDomainName': nameArg(0),
        'types': rdtoks.sublist(1).map((x) => x.toUpperCase()).toList(),
      };
      break;
    case 'NSEC3':
      rr['data'] = {
        'hashAlgorithm': intArg(0),
        'flags': intArg(1),
        'iterations': intArg(2),
        'salt': rdtoks[3] == '-' ? Uint8List(0) : _hexToBytes(rdtoks[3]),
        'nextHashedOwnerName': _b64ToBytes(rdtoks[4]),
        'types': rdtoks.sublist(5).map((x) => x.toUpperCase()).toList(),
      };
      break;
    case 'NSEC3PARAM':
      rr['data'] = {
        'hashAlgorithm': intArg(0),
        'flags': intArg(1),
        'iterations': intArg(2),
        'salt': rdtoks[3] == '-' ? Uint8List(0) : _hexToBytes(rdtoks[3]),
      };
      break;
    case 'DHCID':
      rr['data'] = {'data': _b64ToBytes(rdtoks.join())};
      break;
    case 'TLSA':
    case 'SMIMEA':
      rr['data'] = {
        'usage': intArg(0),
        'selector': intArg(1),
        'matchingType': intArg(2),
        'certificate': _hexToBytes(rdtoks[3]),
      };
      break;
    case 'CERT':
      rr['data'] = {
        'certType': intArg(0),
        'keyTag': intArg(1),
        'algorithm': intArg(2),
        'certificate': _b64ToBytes(rdtoks.sublist(3).join()),
      };
      break;
    case 'SSHFP':
      rr['data'] = {
        'algorithm': intArg(0),
        'hash': intArg(1),
        'fingerprint': _hexToBytes(rdtoks[2]),
      };
      break;
    case 'IPSECKEY':
      rr['data'] = {
        'precedence': intArg(0),
        'gatewayType': intArg(1),
        'algorithm': intArg(2),
        'gateway': rdtoks[3] == '.' ? '.' : nameArg(3),
        'publicKey': _b64ToBytes(rdtoks.sublist(4).join()),
      };
      break;
    case 'SVCB':
    case 'HTTPS':
      final priority = intArg(0);
      final target = nameArg(1);
      final paramsStructured = <String, dynamic>{};
      for (var pi = 2; pi < rdtoks.length; pi++) {
        var p = rdtoks[pi];
        final eq = p.indexOf('=');
        final k = (eq >= 0 ? p.substring(0, eq) : p).toLowerCase();
        var v = eq >= 0 ? p.substring(eq + 1) : null;
        if (v != null && v.startsWith('"') && v.endsWith('"')) {
          v = v.substring(1, v.length - 1);
        }
        if (v == null) {
          if (k == 'no-default-alpn') {
            paramsStructured['noDefaultAlpn'] = true;
          } else {
            paramsStructured[k] = true;
          }
          continue;
        }
        switch (k) {
          case 'alpn':
            paramsStructured['alpn'] = v.split(',');
            break;
          case 'port':
            paramsStructured['port'] = int.parse(v) & 0xFFFFFFFF;
            break;
          case 'ipv4hint':
            paramsStructured['ipv4hint'] = v.split(',');
            break;
          case 'ipv6hint':
            paramsStructured['ipv6hint'] = v.split(',');
            break;
          case 'ech':
            paramsStructured['ech'] = _b64ToBytes(v);
            break;
          case 'dohpath':
            paramsStructured['dohpath'] = v;
            break;
          case 'tls-supported-groups':
            paramsStructured['tlsSupportedGroups'] = v
                .split(',')
                .map((x) => int.parse(x) & 0xFFFFFFFF)
                .toList();
            break;
          default:
            paramsStructured[k] = v;
        }
      }
      rr['data'] = {
        'priority': priority,
        'targetName': target,
        'paramsStructured': paramsStructured,
      };
      break;
    case 'HIP':
      rr['data'] = {
        'algorithm': intArg(0),
        'hit': _b64ToBytes(rdtoks[1]),
        'publicKey': _b64ToBytes(rdtoks[2]),
        'servers': rdtoks
            .sublist(3)
            .map((x) => absName(x, state.origin))
            .toList(),
      };
      break;
    case 'NID':
      rr['data'] = {
        'preference': intArg(0),
        'nodeIdHigh': _toU32(rdtoks[1]),
        'nodeIdLow': _toU32(rdtoks[2]),
      };
      break;
    case 'L32':
      rr['data'] = {'preference': intArg(0), 'locator32': rdtoks[1]};
      break;
    case 'L64':
      rr['data'] = {
        'preference': intArg(0),
        'locator64High': _toU32(rdtoks[1]),
        'locator64Low': _toU32(rdtoks[2]),
      };
      break;
    case 'LP':
      rr['data'] = {'preference': intArg(0), 'fqdn': nameArg(1)};
      break;
    case 'EUI48':
    case 'EUI64':
      rr['data'] = {'address': _hexToBytes(rdtoks[0])};
      break;
    case 'OPENPGPKEY':
      rr['data'] = {'key': _b64ToBytes(rdtoks.join())};
      break;
    case 'ZONEMD':
      rr['data'] = {
        'scheme': intArg(0),
        'hashAlgorithm': intArg(1),
        'digest': _hexToBytes(rdtoks[2]),
      };
      break;
    case 'TKEY':
      rr['data'] = {
        'algorithm': nameArg(0),
        'inception': _toU32(rdtoks[1]),
        'expiration': _toU32(rdtoks[2]),
        'mode': intArg(3),
        'error': intArg(4),
        'key': _b64ToBytes(rdtoks.length > 5 ? rdtoks[5] : ''),
        'other': _b64ToBytes(rdtoks.length > 6 ? rdtoks[6] : ''),
      };
      break;
    case 'TSIG':
      rr['data'] = {
        'algorithm': nameArg(0),
        'timeSignedHigh': intArg(1),
        'timeSignedLow': intArg(2),
        'fudge': intArg(3),
        'mac': _b64ToBytes(rdtoks[4]),
        'originalId': _toU32(rdtoks[5]),
        'error': intArg(6),
        'otherData': _b64ToBytes(rdtoks.length > 7 ? rdtoks[7] : ''),
      };
      break;
    default:
      rr['data'] = {'raw': _textTokensToBytes(rdtoks)};
  }
  state.lastOwner = owner;
  return rr;
}

ParsedZone parseZone(String zoneText, {String? origin, int? defaultTtl}) {
  final state = _ZoneState(origin: ensureDot(origin), defaultTtl: defaultTtl);
  final logical = _splitLogicalLines(zoneText);
  final zone = ParsedZone(
    origin: state.origin.isEmpty ? '.' : state.origin,
    defaultTtl: state.defaultTtl ?? 3600,
    records: <Map<String, dynamic>>[],
  );
  final seen = <String, bool>{};
  for (final line in logical) {
    final rr = _parseRR(_tokenize(line), state);
    if (rr == null) continue;
    final key = _rrKey(rr);
    if (seen[key] == true) continue;
    seen[key] = true;
    zone.records.add(rr);
  }
  zone.origin = state.origin.isEmpty ? '.' : state.origin;
  zone.defaultTtl = state.defaultTtl ?? zone.defaultTtl;
  return zone;
}
