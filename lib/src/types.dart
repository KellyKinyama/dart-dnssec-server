/*
 * dnssec-server: DNS server (Dart port)
 * RR type codecs.
 */
import 'dart:typed_data';

import 'constants.dart';
import 'utils.dart';

/// Result of an RR decode call.
class DecodedRdata {
  final Map<String, dynamic> value;
  final int bytes;
  DecodedRdata(this.value, this.bytes);
}

class NameDecodeResult {
  final String name;
  final int off;
  NameDecodeResult(this.name, this.off);
}

typedef RdataDecoder = DecodedRdata Function(Uint8List buf, int off, int rdlen);
typedef RdataEncoder = Uint8List Function(Map<String, dynamic> v);

class RrCodec {
  RdataDecoder? decode;
  RdataEncoder? encode;
  RrCodec({this.decode, this.encode});
}

/// Per-type codec registry.
final Map<String, RrCodec> types = () {
  final m = <String, RrCodec>{};
  for (final t in typeToCode.keys) {
    m[t] = RrCodec();
  }
  return m;
}();

// Shared scratch buffer for name encoding.
final Uint8List _nameBuf = Uint8List(512);
final ByteData _nameDv = ByteData.view(
  _nameBuf.buffer,
  _nameBuf.offsetInBytes,
  _nameBuf.lengthInBytes,
);

// ---------- name encode/decode (no compression) ----------
int encodeName(Uint8List out, int off, String? name) {
  var n = name ?? '.';
  if (n == '.') {
    out[off++] = 0;
    return off;
  }
  if (!n.endsWith('.')) n += '.';
  final labels = n.substring(0, n.length - 1).split('.');
  for (final lab in labels) {
    final b = utf8Enc.convert(lab);
    if (b.isEmpty || b.length > 63) throw FormatException('label len');
    out[off++] = b.length;
    out.setRange(off, off + b.length, b);
    off += b.length;
  }
  out[off++] = 0;
  return off;
}

NameDecodeResult decodeName(Uint8List buf, int off) {
  final max = buf.length;
  final labels = <String>[];
  var jumped = false;
  var retOff = off;
  var hops = 0;

  while (true) {
    if (off >= max) throw FormatException('decodeName overflow');
    final len = buf[off++];

    if (len == 0) break;

    if ((len & 0xC0) == 0xC0) {
      if (off >= max) throw FormatException('decodeName pointer overflow');
      final b2 = buf[off++];
      final ptr = ((len & 0x3F) << 8) | b2;
      if (ptr >= max) throw FormatException('decodeName bad ptr');
      if (!jumped) {
        retOff = off;
        jumped = true;
      }
      off = ptr;
      if (++hops > 128) throw FormatException('decodeName loop');
      continue;
    }

    if ((len & 0xC0) != 0) throw FormatException('decodeName label type');
    if (off + len > max) throw FormatException('decodeName label overflow');

    labels.add(utf8Dec.convert(buf.sublist(off, off + len)));
    off += len;
  }

  final name = labels.isNotEmpty ? '${labels.join('.')}.' : '.';
  return NameDecodeResult(name, jumped ? retOff : off);
}

// ---------- helpers for NAME-only RRs ----------
RdataDecoder _nameRdataDecoder() => (buf, off, rdlen) {
  final start = off;
  final n = decodeName(buf, off);
  off = n.off;
  if (off - start != rdlen) throw FormatException('NAME rdata length mismatch');
  return DecodedRdata({'name': n.name}, rdlen);
};

RdataEncoder makeNameRdataEncoder(String field) => (v) {
  String? s;
  final raw = v[field] ?? v['name'];
  if (raw is String) s = raw;
  s ??= '.';
  final off = encodeName(_nameBuf, 0, s);
  return Uint8List.fromList(_nameBuf.sublist(0, off));
};

// =================== TYPE IMPLEMENTATIONS ===================

void _initTypes() {
  // A
  types['A']!
    ..decode = (buf, off, rdlen) {
      if (rdlen != 4) throw FormatException('A: bad rdlen');
      return DecodedRdata({
        'address':
            '${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}',
      }, 4);
    }
    ..encode = (v) {
      final p = (v['address'] ?? '0.0.0.0').toString().split('.');
      final out = Uint8List(4);
      for (var i = 0; i < 4; i++) out[i] = int.parse(p[i]) & 0xff;
      return out;
    };

  // AAAA
  types['AAAA']!
    ..decode = (buf, off, rdlen) {
      if (rdlen != 16) throw FormatException('AAAA: bad rdlen');
      final slice = Uint8List.fromList(buf.sublist(off, off + 16));
      return DecodedRdata({'address': bytesToIpv6(slice)}, 16);
    }
    ..encode = (v) {
      var a = v['address'];
      Uint8List bytes;
      if (a is String) {
        bytes = ipv6ToBytes(a);
      } else if (a is Uint8List) {
        bytes = a;
      } else if (a is List<int>) {
        bytes = Uint8List.fromList(a);
      } else {
        throw FormatException('AAAA: address must be string or 16-byte array');
      }
      if (bytes.length != 16) throw FormatException('AAAA: need 16 bytes');
      return Uint8List.fromList(bytes);
    };

  // NAME-based: NS / CNAME / PTR / DNAME and obsoletes
  for (final t in ['NS', 'CNAME', 'PTR', 'DNAME']) {
    types[t]!
      ..decode = _nameRdataDecoder()
      ..encode = makeNameRdataEncoder('name');
  }
  for (final t in [
    'MD',
    'MF',
    'MB',
    'MG',
    'MR',
    'NSAP_PTR',
    'MAILA',
    'MAILB',
  ]) {
    types[t]!
      ..decode = _nameRdataDecoder()
      ..encode = makeNameRdataEncoder('name');
  }

  // NULL
  types['NULL']!.decode = (buf, off, rdlen) => DecodedRdata({
    'raw': Uint8List.fromList(buf.sublist(off, off + rdlen)),
  }, rdlen);
  types['NULL']!.encode = (v) {
    final d = v['raw'] is Uint8List ? v['raw'] as Uint8List : Uint8List(0);
    return Uint8List.fromList(d);
  };

  // WKS
  types['WKS']!
    ..decode = (buf, off, rdlen) {
      if (rdlen < 5) throw FormatException('WKS too short');
      final addr =
          '${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}';
      final proto = buf[off + 4];
      final bitmap = Uint8List.fromList(buf.sublist(off + 5, off + rdlen));
      return DecodedRdata({
        'address': addr,
        'protocol': proto,
        'bitmap': bitmap,
      }, rdlen);
    }
    ..encode = (v) {
      final p = (v['address'] ?? '0.0.0.0').toString().split('.');
      final bm = (v['bitmap'] is Uint8List)
          ? v['bitmap'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(4 + 1 + bm.length);
      for (var i = 0; i < 4; i++) out[i] = int.parse(p[i]) & 0xff;
      out[4] = (v['protocol'] ?? 0) & 0xff;
      out.setRange(5, 5 + bm.length, bm);
      return out;
    };

  // HINFO
  types['HINFO']!
    ..decode = (buf, off, rdlen) {
      final end = off + rdlen;
      if (off >= end) throw FormatException('HINFO short');
      final l1 = buf[off++];
      if (off + l1 > end) throw FormatException('HINFO overflow');
      final cpu = decText(buf, off, off + l1);
      off += l1;
      if (off >= end) throw FormatException('HINFO short2');
      final l2 = buf[off++];
      if (off + l2 > end) throw FormatException('HINFO overflow2');
      final os = decText(buf, off, off + l2);
      return DecodedRdata({'cpu': cpu, 'os': os}, rdlen);
    }
    ..encode = (v) {
      final c = encText(v['cpu']);
      final o = encText(v['os']);
      final out = Uint8List(2 + c.length + o.length);
      var i = 0;
      out[i++] = c.length & 0xff;
      out.setRange(i, i + c.length, c);
      i += c.length;
      out[i++] = o.length & 0xff;
      out.setRange(i, i + o.length, o);
      return out;
    };

  // MINFO
  types['MINFO']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final a = decodeName(buf, off);
      off = a.off;
      final b = decodeName(buf, off);
      off = b.off;
      if (off - s != rdlen) throw FormatException('MINFO len');
      return DecodedRdata({'rmailbx': a.name, 'emailbx': b.name}, rdlen);
    }
    ..encode = (v) {
      var off = 0;
      off = encodeName(_nameBuf, off, (v['rmailbx'] ?? '.').toString());
      off = encodeName(_nameBuf, off, (v['emailbx'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, off));
    };

  // TXT
  types['TXT']!
    ..decode = (buf, off, rdlen) {
      final end = off + rdlen;
      final out = <String>[];
      while (off < end) {
        final l = buf[off++];
        if (off + l > end) throw FormatException('TXT overflow');
        out.add(decText(buf, off, off + l));
        off += l;
      }
      return DecodedRdata({'texts': out}, rdlen);
    }
    ..encode = (v) {
      final raw = v['texts'];
      final List arr = raw is List ? raw : (raw == null ? [] : [raw]);
      final parts = arr.map((e) => encText(e)).toList();
      var total = 0;
      for (final p in parts) total += 1 + p.length;
      final out = Uint8List(total);
      var o = 0;
      for (final b in parts) {
        out[o++] = b.length & 0xff;
        out.setRange(o, o + b.length, b);
        o += b.length;
      }
      return out;
    };

  // RP
  types['RP']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final m = decodeName(buf, off);
      off = m.off;
      final t = decodeName(buf, off);
      off = t.off;
      if (off - s != rdlen) throw FormatException('RP len');
      return DecodedRdata({'mbox': m.name, 'txt': t.name}, rdlen);
    }
    ..encode = (v) {
      var off = 0;
      off = encodeName(_nameBuf, off, (v['mbox'] ?? '.').toString());
      off = encodeName(_nameBuf, off, (v['txt'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, off));
    };

  // AFSDB
  types['AFSDB']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final subtype = readU16(dv, off);
      off += 2;
      final n = decodeName(buf, off);
      off = n.off;
      if (off - s != rdlen) throw FormatException('AFSDB len');
      return DecodedRdata({'subtype': subtype, 'hostname': n.name}, rdlen);
    }
    ..encode = (v) {
      var off = 0;
      off = writeU16(_nameDv, off, (v['subtype'] ?? 0) as int);
      off = encodeName(_nameBuf, off, (v['hostname'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, off));
    };

  // X25
  types['X25']!
    ..decode = (buf, off, rdlen) {
      final end = off + rdlen;
      final l = buf[off++];
      if (off + l > end) throw FormatException('X25 overflow');
      final addr = decText(buf, off, off + l);
      return DecodedRdata({'address': addr}, rdlen);
    }
    ..encode = (v) {
      final a = encText(v['address']);
      final out = Uint8List(1 + a.length);
      out[0] = a.length & 0xff;
      out.setRange(1, 1 + a.length, a);
      return out;
    };

  // ISDN
  types['ISDN']!
    ..decode = (buf, off, rdlen) {
      final end = off + rdlen;
      final l1 = buf[off++];
      if (off + l1 > end) throw FormatException('ISDN');
      final addr = decText(buf, off, off + l1);
      off += l1;
      String? sa;
      if (off < end) {
        final l2 = buf[off++];
        if (off + l2 > end) throw FormatException('ISDN2');
        sa = decText(buf, off, off + l2);
        off += l2;
      }
      if (off != end) throw FormatException('ISDN trailing');
      return DecodedRdata({'address': addr, 'sa': sa}, rdlen);
    }
    ..encode = (v) {
      final a = encText(v['address']);
      final sa = v['sa'] != null ? encText(v['sa']) : null;
      final out = Uint8List(1 + a.length + (sa != null ? 1 + sa.length : 0));
      var i = 0;
      out[i++] = a.length & 0xff;
      out.setRange(i, i + a.length, a);
      i += a.length;
      if (sa != null) {
        out[i++] = sa.length & 0xff;
        out.setRange(i, i + sa.length, sa);
      }
      return out;
    };

  // RT
  types['RT']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final pref = readU16(dv, off);
      off += 2;
      final n = decodeName(buf, off);
      off = n.off;
      if (off - s != rdlen) throw FormatException('RT len');
      return DecodedRdata({'preference': pref, 'host': n.name}, rdlen);
    }
    ..encode = (v) {
      var off = 0;
      off = writeU16(_nameDv, off, (v['preference'] ?? 0) as int);
      off = encodeName(_nameBuf, off, (v['host'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, off));
    };

  // NSAP
  types['NSAP']!.decode = (buf, off, rdlen) => DecodedRdata({
    'address': Uint8List.fromList(buf.sublist(off, off + rdlen)),
  }, rdlen);
  types['NSAP']!.encode = (v) {
    final a = (v['address'] is Uint8List)
        ? v['address'] as Uint8List
        : Uint8List(0);
    return Uint8List.fromList(a);
  };

  // PX
  types['PX']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final pref = readU16(dv, off);
      off += 2;
      final m822 = decodeName(buf, off);
      off = m822.off;
      final mx400 = decodeName(buf, off);
      off = mx400.off;
      if (off - s != rdlen) throw FormatException('PX len');
      return DecodedRdata({
        'preference': pref,
        'MAP822': m822.name,
        'MAPX400': mx400.name,
      }, rdlen);
    }
    ..encode = (v) {
      var off = 0;
      off = writeU16(_nameDv, off, (v['preference'] ?? 0) as int);
      off = encodeName(_nameBuf, off, (v['MAP822'] ?? '.').toString());
      off = encodeName(_nameBuf, off, (v['MAPX400'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, off));
    };

  // GPOS
  types['GPOS']!
    ..decode = (buf, off, rdlen) {
      final end = off + rdlen;
      String rd() {
        final l = buf[off++];
        if (off + l > end) throw FormatException('GPOS');
        final s = decText(buf, off, off + l);
        off += l;
        return s;
      }

      final lat = rd(), lon = rd(), alt = rd();
      return DecodedRdata({
        'latitude': lat,
        'longitude': lon,
        'altitude': alt,
      }, rdlen);
    }
    ..encode = (v) {
      final a = encText(v['latitude']);
      final b = encText(v['longitude']);
      final c = encText(v['altitude']);
      final out = Uint8List(3 + a.length + b.length + c.length);
      var i = 0;
      out[i++] = a.length;
      out.setRange(i, i + a.length, a);
      i += a.length;
      out[i++] = b.length;
      out.setRange(i, i + b.length, b);
      i += b.length;
      out[i++] = c.length;
      out.setRange(i, i + c.length, c);
      return out;
    };

  // MX
  types['MX']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final pref = readU16(dv, off);
      off += 2;
      final n = decodeName(buf, off);
      off = n.off;
      if (off - s != rdlen) throw FormatException('MX len');
      return DecodedRdata({'preference': pref, 'exchange': n.name}, rdlen);
    }
    ..encode = (v) {
      var off = 0;
      off = writeU16(_nameDv, off, (v['preference'] ?? 0) as int);
      off = encodeName(_nameBuf, off, (v['exchange'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, off));
    };

  // SOA
  types['SOA']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final m = decodeName(buf, off);
      off = m.off;
      final r = decodeName(buf, off);
      off = r.off;
      if (buf.length - off < 20) throw FormatException('SOA short');
      final serial = readU32(dv, off);
      off += 4;
      final refresh = readU32(dv, off);
      off += 4;
      final retry = readU32(dv, off);
      off += 4;
      final expire = readU32(dv, off);
      off += 4;
      final minimum = readU32(dv, off);
      off += 4;
      if (off - s != rdlen) throw FormatException('SOA len');
      return DecodedRdata({
        'mname': m.name,
        'rname': r.name,
        'serial': serial,
        'refresh': refresh,
        'retry': retry,
        'expire': expire,
        'minimum': minimum,
      }, rdlen);
    }
    ..encode = (v) {
      var off = 0;
      off = encodeName(_nameBuf, off, (v['mname'] ?? '.').toString());
      off = encodeName(_nameBuf, off, (v['rname'] ?? '.').toString());
      off = writeU32(_nameDv, off, (v['serial'] ?? 0) as int);
      off = writeU32(_nameDv, off, (v['refresh'] ?? 0) as int);
      off = writeU32(_nameDv, off, (v['retry'] ?? 0) as int);
      off = writeU32(_nameDv, off, (v['expire'] ?? 0) as int);
      off = writeU32(_nameDv, off, (v['minimum'] ?? 0) as int);
      return Uint8List.fromList(_nameBuf.sublist(0, off));
    };

  // SRV
  types['SRV']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final pr = readU16(dv, off);
      off += 2;
      final wt = readU16(dv, off);
      off += 2;
      final pt = readU16(dv, off);
      off += 2;
      final n = decodeName(buf, off);
      off = n.off;
      if (off - s != rdlen) throw FormatException('SRV len');
      return DecodedRdata({
        'priority': pr,
        'weight': wt,
        'port': pt,
        'target': n.name,
      }, rdlen);
    }
    ..encode = (v) {
      var off = 0;
      off = writeU16(_nameDv, off, (v['priority'] ?? 0) as int);
      off = writeU16(_nameDv, off, (v['weight'] ?? 0) as int);
      off = writeU16(_nameDv, off, (v['port'] ?? 0) as int);
      off = encodeName(_nameBuf, off, (v['target'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, off));
    };

  // TLSA / SMIMEA
  final tlsa = RrCodec(
    decode: (buf, off, rdlen) {
      if (rdlen < 3) throw FormatException('TLSA short');
      final usage = buf[off], selector = buf[off + 1], mt = buf[off + 2];
      final data = Uint8List.fromList(buf.sublist(off + 3, off + rdlen));
      return DecodedRdata({
        'usage': usage,
        'selector': selector,
        'matchingType': mt,
        'certificate': data,
      }, rdlen);
    },
    encode: (v) {
      final cert = (v['certificate'] is Uint8List)
          ? v['certificate'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(3 + cert.length);
      out[0] = (v['usage'] ?? 0) & 0xff;
      out[1] = (v['selector'] ?? 0) & 0xff;
      out[2] = (v['matchingType'] ?? 0) & 0xff;
      out.setRange(3, 3 + cert.length, cert);
      return out;
    },
  );
  types['TLSA']!.decode = tlsa.decode;
  types['TLSA']!.encode = tlsa.encode;
  types['SMIMEA']!.decode = tlsa.decode;
  types['SMIMEA']!.encode = tlsa.encode;

  // DNSKEY / CDNSKEY / KEY
  RrCodec dnskeyCodec({bool useProtoField = false}) => RrCodec(
    decode: (buf, off, rdlen) {
      if (rdlen < 4) throw FormatException('DNSKEY short');
      final dv = dvFrom(buf);
      final flags = readU16(dv, off);
      off += 2;
      final proto = buf[off++];
      final alg = buf[off++];
      final key = Uint8List.fromList(buf.sublist(off, off + rdlen - 4));
      return DecodedRdata({
        'flags': flags,
        'protocol': proto,
        'algorithm': alg,
        'key': key,
      }, rdlen);
    },
    encode: (v) {
      final key = (v['key'] is Uint8List)
          ? v['key'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(4 + key.length);
      final dv = ByteData.view(out.buffer);
      writeU16(dv, 0, (v['flags'] ?? 0) as int);
      out[2] = useProtoField && v['protocol'] != null
          ? (v['protocol'] as int) & 0xff
          : 3;
      out[3] = (v['algorithm'] ?? 0) & 0xff;
      out.setRange(4, 4 + key.length, key);
      return out;
    },
  );
  final dnskey = dnskeyCodec();
  types['DNSKEY']!.decode = dnskey.decode;
  types['DNSKEY']!.encode = dnskey.encode;
  types['CDNSKEY']!.decode = dnskey.decode;
  types['CDNSKEY']!.encode = dnskey.encode;
  final key = dnskeyCodec(useProtoField: true);
  types['KEY']!.decode = key.decode;
  types['KEY']!.encode = key.encode;

  // RRSIG / SIG
  final rrsig = RrCodec(
    decode: (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final tc = readU16(dv, off);
      off += 2;
      final alg = buf[off++];
      final labels = buf[off++];
      final ttl = readU32(dv, off);
      off += 4;
      final exp = readU32(dv, off);
      off += 4;
      final inc = readU32(dv, off);
      off += 4;
      final keyTag = readU16(dv, off);
      off += 2;
      final n = decodeName(buf, off);
      off = n.off;
      final sig = Uint8List.fromList(buf.sublist(off, s + rdlen));
      return DecodedRdata({
        'typeCovered': tc,
        'algorithm': alg,
        'labels': labels,
        'originalTTL': ttl,
        'expiration': exp,
        'inception': inc,
        'keyTag': keyTag,
        'signersName': n.name,
        'signature': sig,
      }, rdlen);
    },
    encode: (v) {
      final noff = encodeName(
        _nameBuf,
        0,
        (v['signersName'] ?? '.').toString(),
      );
      final sig = (v['signature'] is Uint8List)
          ? v['signature'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(2 + 1 + 1 + 4 + 4 + 4 + 2 + noff + sig.length);
      final dv = ByteData.view(out.buffer);
      var o = 0;
      o = writeU16(dv, o, (v['typeCovered'] ?? 0) as int);
      out[o++] = (v['algorithm'] ?? 0) & 0xff;
      out[o++] = (v['labels'] ?? 0) & 0xff;
      o = writeU32(dv, o, (v['originalTTL'] ?? 0) as int);
      o = writeU32(dv, o, (v['expiration'] ?? 0) as int);
      o = writeU32(dv, o, (v['inception'] ?? 0) as int);
      o = writeU16(dv, o, (v['keyTag'] ?? 0) as int);
      out.setRange(o, o + noff, _nameBuf);
      o += noff;
      out.setRange(o, o + sig.length, sig);
      return out;
    },
  );
  types['RRSIG']!.decode = rrsig.decode;
  types['RRSIG']!.encode = rrsig.encode;
  types['SIG']!.decode = rrsig.decode;
  types['SIG']!.encode = rrsig.encode;

  // DS / CDS / DLV / TA
  final ds = RrCodec(
    decode: (buf, off, rdlen) {
      if (rdlen < 4) throw FormatException('DS short');
      final dv = dvFrom(buf);
      final keyTag = readU16(dv, off);
      off += 2;
      final alg = buf[off++];
      final dt = buf[off++];
      final dig = Uint8List.fromList(buf.sublist(off, off + rdlen - 4));
      return DecodedRdata({
        'keyTag': keyTag,
        'algorithm': alg,
        'digestType': dt,
        'digest': dig,
      }, rdlen);
    },
    encode: (v) {
      final d = (v['digest'] is Uint8List)
          ? v['digest'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(4 + d.length);
      final dv = ByteData.view(out.buffer);
      writeU16(dv, 0, (v['keyTag'] ?? 0) as int);
      out[2] = (v['algorithm'] ?? 0) & 0xff;
      out[3] = (v['digestType'] ?? 0) & 0xff;
      out.setRange(4, 4 + d.length, d);
      return out;
    },
  );
  for (final t in ['DS', 'CDS', 'DLV', 'TA']) {
    types[t]!.decode = ds.decode;
    types[t]!.encode = ds.encode;
  }

  // SSHFP
  types['SSHFP']!
    ..decode = (buf, off, rdlen) {
      if (rdlen < 2) throw FormatException('SSHFP short');
      final alg = buf[off++];
      final hash = buf[off++];
      final fp = Uint8List.fromList(buf.sublist(off, off + rdlen - 2));
      return DecodedRdata({
        'algorithm': alg,
        'hash': hash,
        'fingerprint': fp,
      }, rdlen);
    }
    ..encode = (v) {
      final fp = (v['fingerprint'] is Uint8List)
          ? v['fingerprint'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(2 + fp.length);
      out[0] = (v['algorithm'] ?? 0) & 0xff;
      out[1] = (v['hash'] ?? 0) & 0xff;
      out.setRange(2, 2 + fp.length, fp);
      return out;
    };

  // NAPTR
  types['NAPTR']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final order = readU16(dv, off);
      off += 2;
      final pref = readU16(dv, off);
      off += 2;
      final fl = buf[off++];
      final flags = decText(buf, off, off + fl);
      off += fl;
      final sl = buf[off++];
      final services = decText(buf, off, off + sl);
      off += sl;
      final rl = buf[off++];
      final regexp = decText(buf, off, off + rl);
      off += rl;
      final n = decodeName(buf, off);
      off = n.off;
      if (off - s != rdlen) throw FormatException('NAPTR len');
      return DecodedRdata({
        'order': order,
        'preference': pref,
        'flags': flags,
        'services': services,
        'regexp': regexp,
        'replacement': n.name,
      }, rdlen);
    }
    ..encode = (v) {
      final f = encText(v['flags'] ?? '');
      final s = encText(v['services'] ?? '');
      final r = encText(v['regexp'] ?? '');
      final noff = encodeName(
        _nameBuf,
        0,
        (v['replacement'] ?? '.').toString(),
      );
      final out = Uint8List(
        2 + 2 + 1 + f.length + 1 + s.length + 1 + r.length + noff,
      );
      final dv = ByteData.view(out.buffer);
      var o = 0;
      o = writeU16(dv, o, (v['order'] ?? 0) as int);
      o = writeU16(dv, o, (v['preference'] ?? 0) as int);
      out[o++] = f.length & 0xff;
      out.setRange(o, o + f.length, f);
      o += f.length;
      out[o++] = s.length & 0xff;
      out.setRange(o, o + s.length, s);
      o += s.length;
      out[o++] = r.length & 0xff;
      out.setRange(o, o + r.length, r);
      o += r.length;
      out.setRange(o, o + noff, _nameBuf);
      return out;
    };

  // OPT
  types['OPT']!
    ..decode = (buf, off, rdlen) {
      final end = off + rdlen;
      final options = <Map<String, dynamic>>[];
      final dv = dvFrom(buf);
      while (off + 4 <= end) {
        final code = readU16(dv, off);
        off += 2;
        final len = readU16(dv, off);
        off += 2;
        if (off + len > end) throw FormatException('OPT overflow');
        final val = Uint8List.fromList(buf.sublist(off, off + len));
        options.add({'code': code, 'data': val});
        off += len;
      }
      if (off != end) throw FormatException('OPT trailing');
      return DecodedRdata({'options': options}, rdlen);
    }
    ..encode = (v) {
      final opts = (v['options'] is List) ? v['options'] as List : const [];
      var total = 0;
      for (final op in opts) {
        final d = (op['data'] is Uint8List)
            ? op['data'] as Uint8List
            : Uint8List(0);
        total += 4 + d.length;
      }
      final out = Uint8List(total);
      final dv = ByteData.view(out.buffer);
      var o = 0;
      for (final op in opts) {
        final d = (op['data'] is Uint8List)
            ? op['data'] as Uint8List
            : Uint8List(0);
        o = writeU16(dv, o, (op['code'] ?? 0) as int);
        o = writeU16(dv, o, d.length);
        out.setRange(o, o + d.length, d);
        o += d.length;
      }
      return out;
    };

  // SVCB / HTTPS
  DecodedRdata decodeSvcb(Uint8List buf, int off, int rdlen) {
    final start = off;
    final dv = dvFrom(buf);
    final priority = readU16(dv, off);
    off += 2;
    final t = decodeName(buf, off);
    off = t.off;

    final params = <Map<String, dynamic>>[];
    final end = start + rdlen;
    while (off + 4 <= end) {
      final k = readU16(dv, off);
      off += 2;
      final vlen = readU16(dv, off);
      off += 2;
      if (off + vlen > end) throw FormatException('SVCB param overflow');
      final val = Uint8List.fromList(buf.sublist(off, off + vlen));
      off += vlen;
      params.add({'key': k, 'value': val});
    }
    if (off != end) throw FormatException('SVCB trailing bytes');
    final parsed = parseSvcParams(params);
    return DecodedRdata({
      'priority': priority,
      'targetName': t.name,
      'params': params,
      'paramsStructured': parsed,
    }, rdlen);
  }

  Uint8List encodeSvcb(Map<String, dynamic> v) {
    final raw = <Map<String, dynamic>>[];
    if (v['params'] is List) {
      for (final p in (v['params'] as List)) {
        raw.add({
          'key': p['key'] as int,
          'value': (p['value'] is Uint8List)
              ? Uint8List.fromList(p['value'])
              : Uint8List(0),
        });
      }
    }
    final structured = (v['paramsStructured'] is Map)
        ? buildSvcParams(v['paramsStructured'] as Map<String, dynamic>)
        : <Map<String, dynamic>>[];

    final byKey = <int, Map<String, dynamic>>{};
    for (final p in raw) {
      byKey.putIfAbsent(p['key'] as int, () => p);
    }
    for (final p in structured) {
      byKey[p['key'] as int] = p;
    }
    final merged = byKey.values.toList()
      ..sort((a, b) => (a['key'] as int) - (b['key'] as int));

    final head = Uint8List(2);
    ByteData.view(
      head.buffer,
    ).setUint16(0, (v['priority'] ?? 0) as int, Endian.big);
    final noff = encodeName(_nameBuf, 0, (v['targetName'] ?? '.').toString());
    var plen = 0;
    for (final p in merged) {
      final val = (p['value'] is Uint8List)
          ? p['value'] as Uint8List
          : Uint8List(0);
      plen += 4 + val.length;
    }
    final pout = Uint8List(plen);
    final pdv = ByteData.view(pout.buffer);
    var po = 0;
    for (final p in merged) {
      final val = (p['value'] is Uint8List)
          ? p['value'] as Uint8List
          : Uint8List(0);
      pdv.setUint16(po, (p['key'] as int) & 0xFFFF, Endian.big);
      po += 2;
      pdv.setUint16(po, val.length & 0xFFFF, Endian.big);
      po += 2;
      pout.setRange(po, po + val.length, val);
      po += val.length;
    }
    final out = Uint8List(head.length + noff + pout.length);
    out.setRange(0, head.length, head);
    out.setRange(head.length, head.length + noff, _nameBuf);
    out.setRange(head.length + noff, out.length, pout);
    return out;
  }

  types['SVCB']!.decode = decodeSvcb;
  types['SVCB']!.encode = encodeSvcb;
  types['HTTPS']!.decode = decodeSvcb;
  types['HTTPS']!.encode = encodeSvcb;

  // CERT
  types['CERT']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final ctype = readU16(dv, off);
      off += 2;
      final keyTag = readU16(dv, off);
      off += 2;
      final alg = buf[off++];
      final cert = Uint8List.fromList(buf.sublist(off, s + rdlen));
      return DecodedRdata({
        'certType': ctype,
        'keyTag': keyTag,
        'algorithm': alg,
        'certificate': cert,
      }, rdlen);
    }
    ..encode = (v) {
      final cert = (v['certificate'] is Uint8List)
          ? v['certificate'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(2 + 2 + 1 + cert.length);
      final dv = ByteData.view(out.buffer);
      var o = 0;
      o = writeU16(dv, o, (v['certType'] ?? 0) as int);
      o = writeU16(dv, o, (v['keyTag'] ?? 0) as int);
      out[o++] = (v['algorithm'] ?? 0) & 0xff;
      out.setRange(o, o + cert.length, cert);
      return out;
    };

  // URI
  types['URI']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final pr = readU16(dv, off);
      off += 2;
      final wt = readU16(dv, off);
      off += 2;
      final data = Uint8List.fromList(buf.sublist(off, s + rdlen));
      final target = decText(data, 0, data.length);
      return DecodedRdata({
        'priority': pr,
        'weight': wt,
        'target': target,
      }, rdlen);
    }
    ..encode = (v) {
      final t = v['target'] is String
          ? encText(v['target'])
          : (v['target'] is Uint8List
                ? v['target'] as Uint8List
                : Uint8List(0));
      final out = Uint8List(4 + t.length);
      final dv = ByteData.view(out.buffer);
      writeU16(dv, 0, (v['priority'] ?? 0) as int);
      writeU16(dv, 2, (v['weight'] ?? 0) as int);
      out.setRange(4, 4 + t.length, t);
      return out;
    };

  // CAA
  types['CAA']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final flags = buf[off++];
      final taglen = buf[off++];
      final tag = decText(buf, off, off + taglen);
      off += taglen;
      final val = decText(buf, off, s + rdlen);
      return DecodedRdata({'flags': flags, 'tag': tag, 'value': val}, rdlen);
    }
    ..encode = (v) {
      final tag = encText(v['tag'] ?? '');
      final val = v['value'] is String
          ? encText(v['value'])
          : (v['value'] is Uint8List ? v['value'] as Uint8List : Uint8List(0));
      final out = Uint8List(1 + 1 + tag.length + val.length);
      var i = 0;
      out[i++] = (v['flags'] ?? 0) & 0xff;
      out[i++] = tag.length & 0xff;
      out.setRange(i, i + tag.length, tag);
      i += tag.length;
      out.setRange(i, i + val.length, val);
      return out;
    };

  // OPENPGPKEY
  types['OPENPGPKEY']!.decode = (buf, off, rdlen) => DecodedRdata({
    'key': Uint8List.fromList(buf.sublist(off, off + rdlen)),
  }, rdlen);
  types['OPENPGPKEY']!.encode = (v) {
    final k = (v['key'] is Uint8List) ? v['key'] as Uint8List : Uint8List(0);
    return Uint8List.fromList(k);
  };

  // EUI48 / EUI64
  types['EUI48']!
    ..decode = (buf, off, rdlen) {
      if (rdlen != 6) throw FormatException('EUI48 len');
      return DecodedRdata({
        'address': Uint8List.fromList(buf.sublist(off, off + 6)),
      }, 6);
    }
    ..encode = (v) {
      final a = (v['address'] is Uint8List)
          ? v['address'] as Uint8List
          : Uint8List(6);
      if (a.length != 6) throw FormatException('EUI48 need 6');
      return Uint8List.fromList(a.sublist(0, 6));
    };
  types['EUI64']!
    ..decode = (buf, off, rdlen) {
      if (rdlen != 8) throw FormatException('EUI64 len');
      return DecodedRdata({
        'address': Uint8List.fromList(buf.sublist(off, off + 8)),
      }, 8);
    }
    ..encode = (v) {
      final a = (v['address'] is Uint8List)
          ? v['address'] as Uint8List
          : Uint8List(8);
      if (a.length != 8) throw FormatException('EUI64 need 8');
      return Uint8List.fromList(a.sublist(0, 8));
    };

  // DHCID
  types['DHCID']!.decode = (buf, off, rdlen) => DecodedRdata({
    'data': Uint8List.fromList(buf.sublist(off, off + rdlen)),
  }, rdlen);
  types['DHCID']!.encode = (v) {
    final d = (v['data'] is Uint8List) ? v['data'] as Uint8List : Uint8List(0);
    return Uint8List.fromList(d);
  };

  // LOC
  Map<String, int> rln(int x) => {'mant': (x >> 4) & 0x0f, 'exp': x & 0x0f};
  int wln(int m, int e) => ((m & 0x0f) << 4) | (e & 0x0f);
  types['LOC']!
    ..decode = (buf, off, rdlen) {
      if (rdlen != 16) throw FormatException('LOC len');
      final dv = dvFrom(buf);
      final version = buf[off++];
      final size = buf[off++], horiz = buf[off++], vert = buf[off++];
      final lat = readU32(dv, off);
      off += 4;
      final lon = readU32(dv, off);
      off += 4;
      final alt = readU32(dv, off);
      off += 4;
      return DecodedRdata({
        'version': version,
        'size': rln(size),
        'horizontal': rln(horiz),
        'vertical': rln(vert),
        'latitude': lat,
        'longitude': lon,
        'altitude': alt,
      }, 16);
    }
    ..encode = (v) {
      final out = Uint8List(16);
      final dv = ByteData.view(out.buffer);
      var o = 0;
      out[o++] = (v['version'] ?? 0) & 0xff;
      Map sz = (v['size'] is Map) ? v['size'] as Map : const {};
      Map hr = (v['horizontal'] is Map) ? v['horizontal'] as Map : const {};
      Map vr = (v['vertical'] is Map) ? v['vertical'] as Map : const {};
      out[o++] = wln((sz['mant'] ?? 0) as int, (sz['exp'] ?? 0) as int);
      out[o++] = wln((hr['mant'] ?? 0) as int, (hr['exp'] ?? 0) as int);
      out[o++] = wln((vr['mant'] ?? 0) as int, (vr['exp'] ?? 0) as int);
      o = writeU32(dv, o, (v['latitude'] ?? 0) as int);
      o = writeU32(dv, o, (v['longitude'] ?? 0) as int);
      o = writeU32(dv, o, (v['altitude'] ?? 0) as int);
      return out;
    };

  // NXT (obsolete)
  types['NXT']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final n = decodeName(buf, off);
      off = n.off;
      final bitmap = Uint8List.fromList(buf.sublist(off, s + rdlen));
      return DecodedRdata({'next': n.name, 'bitmap': bitmap}, rdlen);
    }
    ..encode = (v) {
      final off = encodeName(_nameBuf, 0, (v['next'] ?? '.').toString());
      final bm = (v['bitmap'] is Uint8List)
          ? v['bitmap'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(off + bm.length);
      out.setRange(0, off, _nameBuf);
      out.setRange(off, off + bm.length, bm);
      return out;
    };

  // A6 (obsolete)
  types['A6']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final prefix = buf[off++];
      if (prefix > 128) throw FormatException('A6 prefix');
      final sufBytes = ((128 - prefix) / 8).ceil();
      final suffix = Uint8List.fromList(buf.sublist(off, off + sufBytes));
      off += sufBytes;
      final n = decodeName(buf, off);
      off = n.off;
      if (off - s != rdlen) throw FormatException('A6 len');
      return DecodedRdata({
        'prefixLength': prefix,
        'suffix': suffix,
        'prefixName': n.name,
      }, rdlen);
    }
    ..encode = (v) {
      final prefix = (v['prefixLength'] ?? 0) as int;
      final suf = (v['suffix'] is Uint8List)
          ? v['suffix'] as Uint8List
          : Uint8List(0);
      var off = 0;
      _nameBuf[off++] = prefix & 0xff;
      final need = ((128 - prefix) / 8).ceil();
      if (suf.length != need) throw FormatException('A6 suffix len');
      _nameBuf.setRange(off, off + suf.length, suf);
      off += suf.length;
      off = encodeName(_nameBuf, off, (v['prefixName'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, off));
    };

  // APL
  types['APL']!
    ..decode = (buf, off, rdlen) {
      final end = off + rdlen;
      final dv = dvFrom(buf);
      final items = <Map<String, dynamic>>[];
      while (off < end) {
        final fam = readU16(dv, off);
        off += 2;
        final prefix = buf[off++];
        final blen = buf[off++];
        final neg = (blen & 0x80) != 0;
        final afdlen = blen & 0x7f;
        if (off + afdlen > end) throw FormatException('APL overflow');
        final addr = Uint8List.fromList(buf.sublist(off, off + afdlen));
        off += afdlen;
        items.add({
          'family': fam,
          'prefix': prefix,
          'neg': neg,
          'address': addr,
        });
      }
      return DecodedRdata({'items': items}, rdlen);
    }
    ..encode = (v) {
      final items = (v['items'] is List) ? v['items'] as List : const [];
      var total = 0;
      final pieces = <Map<String, dynamic>>[];
      for (final it in items) {
        final afd = (it['address'] is Uint8List)
            ? it['address'] as Uint8List
            : Uint8List(0);
        final len = 2 + 1 + 1 + afd.length;
        total += len;
        pieces.add({'it': it, 'afd': afd, 'len': len});
      }
      final out = Uint8List(total);
      final dv = ByteData.view(out.buffer);
      var o = 0;
      for (final p in pieces) {
        final it = p['it'];
        final afd = p['afd'] as Uint8List;
        o = writeU16(dv, o, (it['family'] ?? 0) as int);
        out[o++] = (it['prefix'] ?? 0) & 0xff;
        out[o++] =
            (((it['neg'] == true) ? 0x80 : 0) | (afd.length & 0x7f)) & 0xff;
        out.setRange(o, o + afd.length, afd);
        o += afd.length;
      }
      return out;
    };

  // IPSECKEY
  types['IPSECKEY']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final prec = buf[off++];
      final gwt = buf[off++];
      final alg = buf[off++];
      dynamic gateway;
      if (gwt == 0) {
        gateway = null;
      } else if (gwt == 1) {
        gateway = Uint8List.fromList(buf.sublist(off, off + 4));
        off += 4;
      } else if (gwt == 2) {
        gateway = Uint8List.fromList(buf.sublist(off, off + 16));
        off += 16;
      } else if (gwt == 3) {
        final n = decodeName(buf, off);
        off = n.off;
        gateway = n.name;
      } else {
        throw FormatException('IPSECKEY gwt');
      }
      final pub = Uint8List.fromList(buf.sublist(off, s + rdlen));
      return DecodedRdata({
        'precedence': prec,
        'gatewayType': gwt,
        'algorithm': alg,
        'gateway': gateway,
        'publicKey': pub,
      }, rdlen);
    }
    ..encode = (v) {
      final head = Uint8List(3);
      head[0] = (v['precedence'] ?? 0) & 0xff;
      head[1] = (v['gatewayType'] ?? 0) & 0xff;
      head[2] = (v['algorithm'] ?? 0) & 0xff;
      Uint8List tail;
      final gwt = head[1];
      final gw = v['gateway'];
      if (gwt == 0) {
        tail = Uint8List(0);
      } else if (gwt == 1) {
        if (gw is! Uint8List || gw.length != 4)
          throw FormatException('IPSECKEY IPv4');
        tail = Uint8List.fromList(gw.sublist(0, 4));
      } else if (gwt == 2) {
        if (gw is! Uint8List || gw.length != 16)
          throw FormatException('IPSECKEY IPv6');
        tail = Uint8List.fromList(gw.sublist(0, 16));
      } else if (gwt == 3) {
        final o = encodeName(_nameBuf, 0, (gw ?? '.').toString());
        tail = Uint8List.fromList(_nameBuf.sublist(0, o));
      } else {
        tail = Uint8List(0);
      }
      final pk = (v['publicKey'] is Uint8List)
          ? v['publicKey'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(head.length + tail.length + pk.length);
      out.setRange(0, head.length, head);
      out.setRange(head.length, head.length + tail.length, tail);
      out.setRange(head.length + tail.length, out.length, pk);
      return out;
    };

  // NSEC
  types['NSEC']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final n = decodeName(buf, off);
      off = n.off;
      final bm = decodeTypeBitmaps(buf, off, s + rdlen);
      off = bm.off;
      if (off != s + rdlen) throw FormatException('NSEC trailing');
      return DecodedRdata({'nextDomainName': n.name, 'types': bm.types}, rdlen);
    }
    ..encode = (v) {
      final off = encodeName(
        _nameBuf,
        0,
        (v['nextDomainName'] ?? '.').toString(),
      );
      final tlist = _toIntList(v['types']);
      final bm = encodeTypeBitmaps(tlist);
      final out = Uint8List(off + bm.length);
      out.setRange(0, off, _nameBuf);
      out.setRange(off, off + bm.length, bm);
      return out;
    };

  // NSEC3
  types['NSEC3']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final alg = buf[off++];
      final flags = buf[off++];
      final iter = readU16(dv, off);
      off += 2;
      final sl = buf[off++];
      final salt = Uint8List.fromList(buf.sublist(off, off + sl));
      off += sl;
      final hl = buf[off++];
      final next = Uint8List.fromList(buf.sublist(off, off + hl));
      off += hl;
      final bm = decodeTypeBitmaps(buf, off, s + rdlen);
      off = bm.off;
      if (off != s + rdlen) throw FormatException('NSEC3 trailing');
      return DecodedRdata({
        'hashAlgorithm': alg,
        'flags': flags,
        'iterations': iter,
        'salt': salt,
        'nextHashedOwnerName': next,
        'types': bm.types,
      }, rdlen);
    }
    ..encode = (v) {
      final salt = (v['salt'] is Uint8List)
          ? v['salt'] as Uint8List
          : Uint8List(0);
      final next = (v['nextHashedOwnerName'] is Uint8List)
          ? v['nextHashedOwnerName'] as Uint8List
          : Uint8List(0);
      final tlist = _toIntList(v['types']);
      final bm = encodeTypeBitmaps(tlist);
      final out = Uint8List(
        1 + 1 + 2 + 1 + salt.length + 1 + next.length + bm.length,
      );
      final dv = ByteData.view(out.buffer);
      var o = 0;
      out[o++] = (v['hashAlgorithm'] ?? 0) & 0xff;
      out[o++] = (v['flags'] ?? 0) & 0xff;
      o = writeU16(dv, o, (v['iterations'] ?? 0) as int);
      out[o++] = salt.length & 0xff;
      out.setRange(o, o + salt.length, salt);
      o += salt.length;
      out[o++] = next.length & 0xff;
      out.setRange(o, o + next.length, next);
      o += next.length;
      out.setRange(o, o + bm.length, bm);
      return out;
    };

  types['NSEC3PARAM']!
    ..decode = (buf, off, rdlen) {
      final dv = dvFrom(buf);
      final alg = buf[off++];
      final flags = buf[off++];
      final iter = readU16(dv, off);
      off += 2;
      final sl = buf[off++];
      final salt = Uint8List.fromList(buf.sublist(off, off + sl));
      return DecodedRdata({
        'hashAlgorithm': alg,
        'flags': flags,
        'iterations': iter,
        'salt': salt,
      }, rdlen);
    }
    ..encode = (v) {
      final salt = (v['salt'] is Uint8List)
          ? v['salt'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(1 + 1 + 2 + 1 + salt.length);
      final dv = ByteData.view(out.buffer);
      var o = 0;
      out[o++] = (v['hashAlgorithm'] ?? 0) & 0xff;
      out[o++] = (v['flags'] ?? 0) & 0xff;
      o = writeU16(dv, o, (v['iterations'] ?? 0) as int);
      out[o++] = salt.length & 0xff;
      out.setRange(o, o + salt.length, salt);
      return out;
    };

  // HIP
  types['HIP']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final hl = buf[off++];
      final alg = buf[off++];
      final pkl = readU16(dv, off);
      off += 2;
      final hit = Uint8List.fromList(buf.sublist(off, off + hl));
      off += hl;
      final pk = Uint8List.fromList(buf.sublist(off, off + pkl));
      off += pkl;
      final servers = <String>[];
      while (off < s + rdlen) {
        final n = decodeName(buf, off);
        off = n.off;
        servers.add(n.name);
      }
      return DecodedRdata({
        'algorithm': alg,
        'hit': hit,
        'publicKey': pk,
        'servers': servers,
      }, rdlen);
    }
    ..encode = (v) {
      final hit = (v['hit'] is Uint8List)
          ? v['hit'] as Uint8List
          : Uint8List(0);
      final pk = (v['publicKey'] is Uint8List)
          ? v['publicKey'] as Uint8List
          : Uint8List(0);
      final names = (v['servers'] is List) ? v['servers'] as List : const [];
      var off = 0;
      for (final n in names) {
        off = encodeName(_nameBuf, off, (n ?? '.').toString());
      }
      final tail = Uint8List.fromList(_nameBuf.sublist(0, off));
      final out = Uint8List(1 + 1 + 2 + hit.length + pk.length + tail.length);
      final dv = ByteData.view(out.buffer);
      var o = 0;
      out[o++] = hit.length & 0xff;
      out[o++] = (v['algorithm'] ?? 0) & 0xff;
      o = writeU16(dv, o, pk.length);
      out.setRange(o, o + hit.length, hit);
      o += hit.length;
      out.setRange(o, o + pk.length, pk);
      o += pk.length;
      out.setRange(o, o + tail.length, tail);
      return out;
    };

  // TKEY
  types['TKEY']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final alg = decodeName(buf, off);
      off = alg.off;
      final inc = readU32(dv, off);
      off += 4;
      final exp = readU32(dv, off);
      off += 4;
      final mode = readU16(dv, off);
      off += 2;
      final err = readU16(dv, off);
      off += 2;
      final klen = readU16(dv, off);
      off += 2;
      final key = Uint8List.fromList(buf.sublist(off, off + klen));
      off += klen;
      final olen = readU16(dv, off);
      off += 2;
      final other = Uint8List.fromList(buf.sublist(off, off + olen));
      off += olen;
      if (off - s != rdlen) throw FormatException('TKEY len');
      return DecodedRdata({
        'algorithm': alg.name,
        'inception': inc,
        'expiration': exp,
        'mode': mode,
        'error': err,
        'key': key,
        'other': other,
      }, rdlen);
    }
    ..encode = (v) {
      final o0 = encodeName(_nameBuf, 0, (v['algorithm'] ?? '.').toString());
      final key = (v['key'] is Uint8List)
          ? v['key'] as Uint8List
          : Uint8List(0);
      final other = (v['other'] is Uint8List)
          ? v['other'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(
        o0 + 4 + 4 + 2 + 2 + 2 + key.length + 2 + other.length,
      );
      final dv = ByteData.view(out.buffer);
      var p = 0;
      out.setRange(p, p + o0, _nameBuf);
      p += o0;
      p = writeU32(dv, p, (v['inception'] ?? 0) as int);
      p = writeU32(dv, p, (v['expiration'] ?? 0) as int);
      p = writeU16(dv, p, (v['mode'] ?? 0) as int);
      p = writeU16(dv, p, (v['error'] ?? 0) as int);
      p = writeU16(dv, p, key.length);
      out.setRange(p, p + key.length, key);
      p += key.length;
      p = writeU16(dv, p, other.length);
      out.setRange(p, p + other.length, other);
      return out;
    };

  // TSIG
  types['TSIG']!
    ..decode = (buf, off, rdlen) {
      final s = off;
      final dv = dvFrom(buf);
      final alg = decodeName(buf, off);
      off = alg.off;
      final tHigh = readU16(dv, off);
      off += 2;
      final tLow = readU32(dv, off);
      off += 4;
      final fudge = readU16(dv, off);
      off += 2;
      final macLen = readU16(dv, off);
      off += 2;
      final mac = Uint8List.fromList(buf.sublist(off, off + macLen));
      off += macLen;
      final origId = readU16(dv, off);
      off += 2;
      final err = readU16(dv, off);
      off += 2;
      final otherLen = readU16(dv, off);
      off += 2;
      final other = Uint8List.fromList(buf.sublist(off, off + otherLen));
      off += otherLen;
      if (off - s != rdlen) throw FormatException('TSIG len');
      return DecodedRdata({
        'algorithm': alg.name,
        'timeSignedHigh': tHigh,
        'timeSignedLow': tLow,
        'fudge': fudge,
        'mac': mac,
        'originalId': origId,
        'error': err,
        'otherData': other,
      }, rdlen);
    }
    ..encode = (v) {
      final o0 = encodeName(_nameBuf, 0, (v['algorithm'] ?? '.').toString());
      final mac = (v['mac'] is Uint8List)
          ? v['mac'] as Uint8List
          : Uint8List(0);
      final other = (v['otherData'] is Uint8List)
          ? v['otherData'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(
        o0 + 2 + 4 + 2 + 2 + mac.length + 2 + 2 + 2 + other.length,
      );
      final dv = ByteData.view(out.buffer);
      var p = 0;
      out.setRange(p, p + o0, _nameBuf);
      p += o0;
      p = writeU16(dv, p, (v['timeSignedHigh'] ?? 0) as int);
      p = writeU32(dv, p, (v['timeSignedLow'] ?? 0) as int);
      p = writeU16(dv, p, (v['fudge'] ?? 0) as int);
      p = writeU16(dv, p, mac.length);
      out.setRange(p, p + mac.length, mac);
      p += mac.length;
      p = writeU16(dv, p, (v['originalId'] ?? 0) as int);
      p = writeU16(dv, p, (v['error'] ?? 0) as int);
      p = writeU16(dv, p, other.length);
      out.setRange(p, p + other.length, other);
      return out;
    };

  // NID
  types['NID']!
    ..decode = (buf, off, rdlen) {
      final dv = dvFrom(buf);
      if (rdlen != 10) throw FormatException('NID len');
      final pref = readU16(dv, off);
      off += 2;
      final h = readU32(dv, off);
      off += 4;
      final l = readU32(dv, off);
      off += 4;
      return DecodedRdata({
        'preference': pref,
        'nodeIdHigh': h,
        'nodeIdLow': l,
      }, rdlen);
    }
    ..encode = (v) {
      final out = Uint8List(10);
      final dv = ByteData.view(out.buffer);
      writeU16(dv, 0, (v['preference'] ?? 0) as int);
      writeU32(dv, 2, (v['nodeIdHigh'] ?? 0) as int);
      writeU32(dv, 6, (v['nodeIdLow'] ?? 0) as int);
      return out;
    };

  // RAW pass-through
  RrCodec rawCodec() => RrCodec(
    decode: (buf, off, rdlen) => DecodedRdata({
      'raw': Uint8List.fromList(buf.sublist(off, off + rdlen)),
    }, rdlen),
    encode: (v) {
      final d = (v['raw'] is Uint8List) ? v['raw'] as Uint8List : Uint8List(0);
      return Uint8List.fromList(d);
    },
  );
  for (final t in [
    'EID',
    'NIMLOC',
    'ATMA',
    'SINK',
    'NINFO',
    'RKEY',
    'TALINK',
  ]) {
    final c = rawCodec();
    types[t]!
      ..decode = c.decode
      ..encode = c.encode;
  }
  for (final t in ['IXFR', 'AXFR', 'ANY']) {
    final c = rawCodec();
    types[t]!
      ..decode = c.decode
      ..encode = c.encode;
  }

  // KX
  types['KX']!
    ..decode = (buf, off, rdlen) {
      final start = off;
      final dv = dvFrom(buf);
      final pref = readU16(dv, off);
      off += 2;
      final n = decodeName(buf, off);
      off = n.off;
      if (off - start != rdlen) throw FormatException('KX length mismatch');
      return DecodedRdata({'preference': pref, 'exchanger': n.name}, rdlen);
    }
    ..encode = (v) {
      var o = 0;
      _nameDv.setUint16(o, (v['preference'] ?? 0) as int, Endian.big);
      o += 2;
      o = encodeName(_nameBuf, o, (v['exchanger'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, o));
    };

  // CSYNC
  types['CSYNC']!
    ..decode = (buf, off, rdlen) {
      final start = off;
      final dv = dvFrom(buf);
      final serial = readU32(dv, off);
      off += 4;
      final flags = readU16(dv, off);
      off += 2;
      final bm = decodeTypeBitmaps(buf, off, start + rdlen);
      off = bm.off;
      if (off != start + rdlen) throw FormatException('CSYNC trailing bytes');
      return DecodedRdata({
        'serial': serial,
        'flags': flags,
        'types': bm.types,
      }, rdlen);
    }
    ..encode = (v) {
      final tlist = _toIntList(v['types']);
      final bm = encodeTypeBitmaps(tlist);
      final out = Uint8List(6 + bm.length);
      final dv = ByteData.view(out.buffer);
      dv.setUint32(0, (v['serial'] ?? 0) as int, Endian.big);
      dv.setUint16(4, (v['flags'] ?? 0) as int, Endian.big);
      out.setRange(6, 6 + bm.length, bm);
      return out;
    };

  // ZONEMD
  types['ZONEMD']!
    ..decode = (buf, off, rdlen) {
      if (rdlen < 2) throw FormatException('ZONEMD short');
      final scheme = buf[off++];
      final alg = buf[off++];
      final dig = Uint8List.fromList(buf.sublist(off, off + (rdlen - 2)));
      return DecodedRdata({
        'scheme': scheme,
        'hashAlgorithm': alg,
        'digest': dig,
      }, rdlen);
    }
    ..encode = (v) {
      final d = (v['digest'] is Uint8List)
          ? v['digest'] as Uint8List
          : Uint8List(0);
      final out = Uint8List(2 + d.length);
      out[0] = (v['scheme'] ?? 0) & 0xff;
      out[1] = (v['hashAlgorithm'] ?? 0) & 0xff;
      out.setRange(2, 2 + d.length, d);
      return out;
    };

  // L32 / L64 / LP
  types['L32']!
    ..decode = (buf, off, rdlen) {
      if (rdlen != 6) throw FormatException('L32 len');
      final dv = dvFrom(buf);
      final pref = readU16(dv, off);
      off += 2;
      final a = '${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}';
      return DecodedRdata({'preference': pref, 'locator32': a}, rdlen);
    }
    ..encode = (v) {
      final out = Uint8List(6);
      final dv = ByteData.view(out.buffer);
      final p = (v['locator32'] ?? '0.0.0.0').toString().split('.');
      dv.setUint16(0, (v['preference'] ?? 0) as int, Endian.big);
      for (var i = 0; i < 4; i++) out[2 + i] = int.parse(p[i]) & 0xff;
      return out;
    };
  types['L64']!
    ..decode = (buf, off, rdlen) {
      if (rdlen != 10) throw FormatException('L64 len');
      final dv = dvFrom(buf);
      final pref = readU16(dv, off);
      off += 2;
      final h = readU32(dv, off);
      off += 4;
      final l = readU32(dv, off);
      off += 4;
      return DecodedRdata({
        'preference': pref,
        'locator64High': h,
        'locator64Low': l,
      }, rdlen);
    }
    ..encode = (v) {
      final out = Uint8List(10);
      final dv = ByteData.view(out.buffer);
      dv.setUint16(0, (v['preference'] ?? 0) as int, Endian.big);
      dv.setUint32(2, (v['locator64High'] ?? 0) as int, Endian.big);
      dv.setUint32(6, (v['locator64Low'] ?? 0) as int, Endian.big);
      return out;
    };
  types['LP']!
    ..decode = (buf, off, rdlen) {
      final start = off;
      final dv = dvFrom(buf);
      final pref = readU16(dv, off);
      off += 2;
      final n = decodeName(buf, off);
      off = n.off;
      if (off - start != rdlen) throw FormatException('LP len');
      return DecodedRdata({'preference': pref, 'fqdn': n.name}, rdlen);
    }
    ..encode = (v) {
      var o = 0;
      _nameDv.setUint16(o, (v['preference'] ?? 0) as int, Endian.big);
      o += 2;
      o = encodeName(_nameBuf, o, (v['fqdn'] ?? '.').toString());
      return Uint8List.fromList(_nameBuf.sublist(0, o));
    };
}

// Convert v['types'] which may contain ints or string names to int list.
List<int> _toIntList(dynamic v) {
  if (v is! List) return const [];
  final out = <int>[];
  for (final e in v) {
    if (e is int) {
      out.add(e);
    } else if (e is String) {
      final c = typeToCode[e.toUpperCase()];
      if (c != null) out.add(c);
    }
  }
  return out;
}

// ===== type bitmap helpers (NSEC / NSEC3 / CSYNC) =====
class _TypeBitmapsResult {
  final List<int> types;
  final int off;
  _TypeBitmapsResult(this.types, this.off);
}

_TypeBitmapsResult decodeTypeBitmaps(Uint8List buf, int off, int end) {
  final typesArr = <int>[];
  while (off < end) {
    final block = buf[off++];
    final blen = buf[off++];
    if (blen == 0 || off + blen > end) throw FormatException('bitmap overflow');
    for (var i = 0; i < blen; i++) {
      final byte = buf[off + i];
      for (var bit = 0; bit < 8; bit++) {
        if ((byte & (0x80 >> bit)) != 0) {
          typesArr.add(block * 256 + i * 8 + bit);
        }
      }
    }
    off += blen;
  }
  return _TypeBitmapsResult(typesArr, off);
}

Uint8List encodeTypeBitmaps(List<int> typeCodes) {
  final unique = typeCodes.toSet().toList()..sort();
  if (unique.isEmpty) return Uint8List(0);
  final blocks = <int, List<int>>{};
  for (final t in unique) {
    final blk = t ~/ 256;
    final pos = t % 256;
    final idx = pos ~/ 8;
    final bit = pos % 8;
    final arr = blocks.putIfAbsent(blk, () => <int>[]);
    while (arr.length <= idx) arr.add(0);
    arr[idx] = arr[idx] | (0x80 >> bit);
  }
  final keys = blocks.keys.toList()..sort();
  final parts = <Uint8List>[];
  var total = 0;
  for (final k in keys) {
    final arr = blocks[k]!;
    var last = arr.length - 1;
    while (last >= 0 && arr[last] == 0) last--;
    final len = (last + 1).clamp(0, 255);
    final seg = Uint8List(2 + len);
    seg[0] = k & 0xff;
    seg[1] = len & 0xff;
    for (var j = 0; j < len; j++) seg[2 + j] = arr[j];
    parts.add(seg);
    total += seg.length;
  }
  final out = Uint8List(total);
  var o = 0;
  for (final p in parts) {
    out.setRange(o, o + p.length, p);
    o += p.length;
  }
  return out;
}

// ===== SVCB/HTTPS structured params =====
List<String> _decodeAlpn(Uint8List u8) {
  var off = 0;
  final out = <String>[];
  while (off < u8.length) {
    final l = u8[off++];
    if (l == 0 || off + l > u8.length) throw FormatException('alpn malformed');
    out.add(utf8Dec.convert(u8.sublist(off, off + l)));
    off += l;
  }
  if (off != u8.length) throw FormatException('alpn trailing bytes');
  return out;
}

Uint8List _encodeAlpn(List ids) {
  final parts = <Uint8List>[];
  for (final s in ids) {
    final b = utf8Enc.convert(s.toString());
    if (b.isEmpty || b.length > 255) throw FormatException('alpn-id length');
    final seg = Uint8List(1 + b.length);
    seg[0] = b.length;
    seg.setRange(1, 1 + b.length, b);
    parts.add(seg);
  }
  var total = 0;
  for (final p in parts) total += p.length;
  final out = Uint8List(total);
  var o = 0;
  for (final p in parts) {
    out.setRange(o, o + p.length, p);
    o += p.length;
  }
  return out;
}

int _decodePort(Uint8List u8) {
  if (u8.length != 2) throw FormatException('port length');
  return dvFrom(u8).getUint16(0, Endian.big);
}

Uint8List _encodePort(int n) {
  final out = Uint8List(2);
  dvFrom(out).setUint16(0, n & 0xffff, Endian.big);
  return out;
}

List<String> _decodeIpv4hint(Uint8List u8) {
  if (u8.length % 4 != 0) throw FormatException('ipv4hint len');
  final out = <String>[];
  for (var i = 0; i < u8.length; i += 4) {
    out.add('${u8[i]}.${u8[i + 1]}.${u8[i + 2]}.${u8[i + 3]}');
  }
  return out;
}

Uint8List _encodeIpv4hint(List arr) {
  final out = Uint8List(arr.length * 4);
  var o = 0;
  for (final v in arr) {
    if (v is Uint8List) {
      if (v.length != 4) throw FormatException('ipv4hint item');
      out.setRange(o, o + 4, v);
      o += 4;
    } else {
      final p = v.toString().split('.');
      if (p.length != 4) throw FormatException('ipv4hint string');
      for (var i = 0; i < 4; i++) out[o++] = int.parse(p[i]) & 0xff;
    }
  }
  return out;
}

List<Uint8List> _decodeIpv6hint(Uint8List u8) {
  if (u8.length % 16 != 0) throw FormatException('ipv6hint len');
  final out = <Uint8List>[];
  for (var i = 0; i < u8.length; i += 16) {
    out.add(Uint8List.fromList(u8.sublist(i, i + 16)));
  }
  return out;
}

Uint8List _encodeIpv6hint(List items) {
  final out = Uint8List(items.length * 16);
  var o = 0;
  for (final it in items) {
    Uint8List bytes;
    if (it is Uint8List) {
      if (it.length != 16)
        throw FormatException('ipv6hint item must be 16 bytes');
      bytes = it;
    } else if (it is String) {
      bytes = ipv6ToBytes(it);
    } else {
      throw FormatException('ipv6hint item must be 16 bytes');
    }
    out.setRange(o, o + 16, bytes);
    o += 16;
  }
  return out;
}

List<int> _decodeMandatory(Uint8List u8) {
  if (u8.isEmpty || u8.length % 2 != 0)
    throw FormatException('mandatory malformed');
  final dv = dvFrom(u8);
  final arr = <int>[];
  for (var i = 0; i < u8.length; i += 2) arr.add(dv.getUint16(i, Endian.big));
  return arr;
}

Uint8List _encodeMandatory(List keys) {
  final out = Uint8List(keys.length * 2);
  final dv = dvFrom(out);
  for (var i = 0; i < keys.length; i++) {
    dv.setUint16(i * 2, (keys[i] as int) & 0xffff, Endian.big);
  }
  return out;
}

String _decodeDohpath(Uint8List u8) => utf8Dec.convert(u8);
Uint8List _encodeDohpath(String s) => Uint8List.fromList(utf8Enc.convert(s));

List<int> _decodeTlsGroups(Uint8List u8) {
  if (u8.isEmpty || u8.length % 2 != 0)
    throw FormatException('tls-supported-groups');
  final dv = dvFrom(u8);
  final out = <int>[];
  for (var i = 0; i < u8.length; i += 2) out.add(dv.getUint16(i, Endian.big));
  return out;
}

Uint8List _encodeTlsGroups(List ids) {
  final out = Uint8List(ids.length * 2);
  final dv = dvFrom(out);
  for (var i = 0; i < ids.length; i++) {
    dv.setUint16(i * 2, (ids[i] as int) & 0xffff, Endian.big);
  }
  return out;
}

Map<String, dynamic> parseSvcParams(List<Map<String, dynamic>> rawList) {
  final out = <String, dynamic>{
    'mandatory': null,
    'alpn': null,
    'noDefaultAlpn': false,
    'port': null,
    'ipv4hint': null,
    'ech': null,
    'ipv6hint': null,
    'dohpath': null,
    'ohttp': null,
    'tlsSupportedGroups': null,
    'unknown': <Map<String, dynamic>>[],
  };

  for (final p in rawList) {
    final k = p['key'] as int;
    final v = (p['value'] is Uint8List)
        ? p['value'] as Uint8List
        : Uint8List(0);
    switch (k) {
      case SvcParamKeys.mandatory:
        out['mandatory'] = _decodeMandatory(v);
        break;
      case SvcParamKeys.alpn:
        out['alpn'] = _decodeAlpn(v);
        break;
      case SvcParamKeys.noDefaultAlpn:
        if (v.isNotEmpty)
          throw FormatException('no-default-alpn must be empty');
        out['noDefaultAlpn'] = true;
        break;
      case SvcParamKeys.port:
        out['port'] = _decodePort(v);
        break;
      case SvcParamKeys.ipv4hint:
        out['ipv4hint'] = _decodeIpv4hint(v);
        break;
      case SvcParamKeys.ech:
        out['ech'] = Uint8List.fromList(v);
        break;
      case SvcParamKeys.ipv6hint:
        out['ipv6hint'] = _decodeIpv6hint(v);
        break;
      case SvcParamKeys.dohpath:
        out['dohpath'] = _decodeDohpath(v);
        break;
      case SvcParamKeys.tlsSupportedGroups:
        out['tlsSupportedGroups'] = _decodeTlsGroups(v);
        break;
      case SvcParamKeys.ohttp:
        out['ohttp'] = utf8Dec.convert(v);
        break;
      default:
        (out['unknown'] as List).add({
          'key': k,
          'value': Uint8List.fromList(v),
        });
    }
  }
  return out;
}

List<Map<String, dynamic>> buildSvcParams(Map<String, dynamic> obj) {
  final res = <Map<String, dynamic>>[];
  if (obj['mandatory'] is List && (obj['mandatory'] as List).isNotEmpty) {
    res.add({
      'key': SvcParamKeys.mandatory,
      'value': _encodeMandatory(obj['mandatory']),
    });
  }
  if (obj['alpn'] is List && (obj['alpn'] as List).isNotEmpty) {
    res.add({'key': SvcParamKeys.alpn, 'value': _encodeAlpn(obj['alpn'])});
  }
  if (obj['noDefaultAlpn'] == true) {
    res.add({'key': SvcParamKeys.noDefaultAlpn, 'value': Uint8List(0)});
  }
  if (obj['port'] != null) {
    res.add({
      'key': SvcParamKeys.port,
      'value': _encodePort(obj['port'] as int),
    });
  }
  if (obj['ipv4hint'] is List && (obj['ipv4hint'] as List).isNotEmpty) {
    res.add({
      'key': SvcParamKeys.ipv4hint,
      'value': _encodeIpv4hint(obj['ipv4hint']),
    });
  }
  if (obj['ech'] is Uint8List) {
    res.add({'key': SvcParamKeys.ech, 'value': Uint8List.fromList(obj['ech'])});
  }
  if (obj['ipv6hint'] is List && (obj['ipv6hint'] as List).isNotEmpty) {
    res.add({
      'key': SvcParamKeys.ipv6hint,
      'value': _encodeIpv6hint(obj['ipv6hint']),
    });
  }
  if (obj['dohpath'] != null) {
    res.add({
      'key': SvcParamKeys.dohpath,
      'value': _encodeDohpath(obj['dohpath'].toString()),
    });
  }
  if (obj['tlsSupportedGroups'] is List &&
      (obj['tlsSupportedGroups'] as List).isNotEmpty) {
    res.add({
      'key': SvcParamKeys.tlsSupportedGroups,
      'value': _encodeTlsGroups(obj['tlsSupportedGroups']),
    });
  }
  if (obj['ohttp'] != null) {
    res.add({
      'key': SvcParamKeys.ohttp,
      'value': Uint8List.fromList(utf8Enc.convert(obj['ohttp'].toString())),
    });
  }
  if (obj['unknown'] is List) {
    for (final u in (obj['unknown'] as List)) {
      res.add({
        'key': u['key'] as int,
        'value': (u['value'] is Uint8List)
            ? Uint8List.fromList(u['value'])
            : Uint8List(0),
      });
    }
  }
  res.sort((a, b) => (a['key'] as int) - (b['key'] as int));
  return res;
}

// Initialize on library load.
final bool _initialized = (() {
  _initTypes();
  return true;
})();

bool ensureTypesInitialized() => _initialized;
