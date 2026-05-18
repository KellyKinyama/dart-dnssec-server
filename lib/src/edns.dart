/*
 * dnssec-server: DNS server (Dart port)
 * EDNS option codecs.
 */
import 'dart:typed_data';

import 'constants.dart';
import 'utils.dart';

/// Parses a list of raw EDNS options ({code, data}) into a structured map.
Map<String, dynamic> parseEDNSOptions(List<Map<String, dynamic>> list) {
  final out = <String, dynamic>{
    'raw': List<Map<String, dynamic>>.from(list),
    'nsid': null,
    'dau': null,
    'dhu': null,
    'n3u': null,
    'ecs': null,
    'expire': null,
    'cookie': null,
    'keepalive': null,
    'padding': null,
    'keyTag': null,
    'ede': null,
    'unknown': <Map<String, dynamic>>[],
  };

  for (final op in list) {
    final code = op['code'] as int;
    final data = (op['data'] is Uint8List)
        ? op['data'] as Uint8List
        : Uint8List(0);
    final dv = dvFrom(data);

    switch (code) {
      case EdnsOpt.NSID:
        out['nsid'] = Uint8List.fromList(data);
        break;
      case EdnsOpt.DAU:
        out['dau'] = List<int>.from(data);
        break;
      case EdnsOpt.DHU:
        out['dhu'] = List<int>.from(data);
        break;
      case EdnsOpt.N3U:
        out['n3u'] = List<int>.from(data);
        break;
      case EdnsOpt.ECS:
        if (data.length < 4) {
          (out['unknown'] as List).add({
            'code': code,
            'data': Uint8List.fromList(data),
          });
          break;
        }
        final family = dv.getUint16(0, Endian.big);
        final src = data[2], scp = data[3];
        final n = (src / 8).ceil();
        if (data.length < 4 + n) {
          (out['unknown'] as List).add({
            'code': code,
            'data': Uint8List.fromList(data),
          });
          break;
        }
        out['ecs'] = {
          'family': family,
          'sourcePrefixLength': src,
          'scopePrefixLength': scp,
          'addressBytes': Uint8List.fromList(data.sublist(4, 4 + n)),
        };
        break;
      case EdnsOpt.EXPIRE:
        if (data.length == 4) {
          out['expire'] = dv.getUint32(0, Endian.big);
        } else if (data.isNotEmpty) {
          (out['unknown'] as List).add({
            'code': code,
            'data': Uint8List.fromList(data),
          });
        }
        break;
      case EdnsOpt.COOKIE:
        if (data.length >= 8) {
          out['cookie'] = {
            'client': Uint8List.fromList(data.sublist(0, 8)),
            'server': data.length > 8
                ? Uint8List.fromList(data.sublist(8))
                : null,
          };
        } else {
          (out['unknown'] as List).add({
            'code': code,
            'data': Uint8List.fromList(data),
          });
        }
        break;
      case EdnsOpt.KEEPALIVE:
        if (data.isEmpty) {
          out['keepalive'] = {'timeoutUnits100ms': null};
        } else if (data.length == 2) {
          out['keepalive'] = {'timeoutUnits100ms': dv.getUint16(0, Endian.big)};
        } else {
          (out['unknown'] as List).add({
            'code': code,
            'data': Uint8List.fromList(data),
          });
        }
        break;
      case EdnsOpt.PADDING:
        out['padding'] = Uint8List.fromList(data);
        break;
      case EdnsOpt.CHAIN:
        (out['unknown'] as List).add({
          'code': code,
          'data': Uint8List.fromList(data),
        });
        break;
      case EdnsOpt.KEYTAG:
        if (data.length % 2 != 0) {
          (out['unknown'] as List).add({
            'code': code,
            'data': Uint8List.fromList(data),
          });
          break;
        }
        final arr = <int>[];
        for (var i = 0; i < data.length; i += 2) {
          arr.add(dv.getUint16(i, Endian.big));
        }
        out['keyTag'] = arr;
        break;
      case EdnsOpt.EDE:
        if (data.length >= 2) {
          final info = dv.getUint16(0, Endian.big);
          final extra = data.sublist(2);
          final item = <String, dynamic>{'infoCode': info};
          if (extra.isNotEmpty) item['extraText'] = utf8Dec.convert(extra);
          out['ede'] ??= <Map<String, dynamic>>[];
          (out['ede'] as List).add(item);
        }
        break;
      default:
        (out['unknown'] as List).add({
          'code': code,
          'data': Uint8List.fromList(data),
        });
    }
  }

  return out;
}

/// Builds a list of raw EDNS options from a structured map.
List<Map<String, dynamic>> buildEDNSOptions(Map<String, dynamic>? obj) {
  final out = <Map<String, dynamic>>[];
  if (obj == null) return out;

  if (obj['nsid'] is Uint8List) {
    out.add({'code': EdnsOpt.NSID, 'data': Uint8List.fromList(obj['nsid'])});
  }
  if (obj['dau'] is List) {
    out.add({
      'code': EdnsOpt.DAU,
      'data': Uint8List.fromList(
        (obj['dau'] as List).map((x) => (x as int) & 0xff).toList(),
      ),
    });
  }
  if (obj['dhu'] is List) {
    out.add({
      'code': EdnsOpt.DHU,
      'data': Uint8List.fromList(
        (obj['dhu'] as List).map((x) => (x as int) & 0xff).toList(),
      ),
    });
  }
  if (obj['n3u'] is List) {
    out.add({
      'code': EdnsOpt.N3U,
      'data': Uint8List.fromList(
        (obj['n3u'] as List).map((x) => (x as int) & 0xff).toList(),
      ),
    });
  }
  if (obj['ecs'] is Map) {
    final e = obj['ecs'] as Map;
    final src = (e['sourcePrefixLength'] ?? 0) as int;
    final bytes = (src / 8).ceil();
    final addr = e['addressBytes'];
    if (addr is! Uint8List || addr.length != bytes) {
      throw FormatException('ECS.addressBytes length mismatch');
    }
    final payload = Uint8List(4 + bytes);
    final dv = dvFrom(payload);
    dv.setUint16(0, (e['family'] ?? 0) as int, Endian.big);
    payload[2] = src & 0xff;
    payload[3] = (e['scopePrefixLength'] ?? 0) & 0xff;
    payload.setRange(4, 4 + bytes, addr);
    out.add({'code': EdnsOpt.ECS, 'data': payload});
  }
  if (obj.containsKey('expire')) {
    final ex = obj['expire'];
    if (ex is int) {
      final payload = Uint8List(4);
      dvFrom(payload).setUint32(0, ex & 0xFFFFFFFF, Endian.big);
      out.add({'code': EdnsOpt.EXPIRE, 'data': payload});
    } else if (ex == null) {
      out.add({'code': EdnsOpt.EXPIRE, 'data': Uint8List(0)});
    }
  }
  if (obj['cookie'] is Map) {
    final c = obj['cookie'] as Map;
    final client = c['client'];
    if (client is! Uint8List || client.length < 8) {
      throw FormatException('COOKIE.client must be >= 8 bytes');
    }
    final server = (c['server'] is Uint8List)
        ? c['server'] as Uint8List
        : Uint8List(0);
    final payload = Uint8List(client.length + server.length);
    payload.setRange(0, client.length, client);
    payload.setRange(client.length, payload.length, server);
    out.add({'code': EdnsOpt.COOKIE, 'data': payload});
  }
  if (obj['keepalive'] is Map) {
    final t = (obj['keepalive'] as Map)['timeoutUnits100ms'];
    if (t == null) {
      out.add({'code': EdnsOpt.KEEPALIVE, 'data': Uint8List(0)});
    } else {
      final payload = Uint8List(2);
      dvFrom(payload).setUint16(0, (t as int) & 0xFFFF, Endian.big);
      out.add({'code': EdnsOpt.KEEPALIVE, 'data': payload});
    }
  }
  if (obj['padding'] is Uint8List) {
    out.add({
      'code': EdnsOpt.PADDING,
      'data': Uint8List.fromList(obj['padding']),
    });
  }
  if (obj['chain'] is Uint8List) {
    out.add({'code': EdnsOpt.CHAIN, 'data': Uint8List.fromList(obj['chain'])});
  }
  if (obj['keyTag'] is List) {
    final kt = obj['keyTag'] as List;
    final payload = Uint8List(kt.length * 2);
    final dv = dvFrom(payload);
    for (var i = 0; i < kt.length; i++) {
      dv.setUint16(i * 2, (kt[i] as int) & 0xFFFF, Endian.big);
    }
    out.add({'code': EdnsOpt.KEYTAG, 'data': payload});
  }
  if (obj['ede'] is List) {
    for (final e in (obj['ede'] as List)) {
      final code = ((e['infoCode'] ?? 0) as int) & 0xFFFF;
      Uint8List text;
      if (e['extraText'] != null) {
        text = Uint8List.fromList(utf8Enc.convert(e['extraText'].toString()));
      } else if (e['extraData'] is Uint8List) {
        text = e['extraData'] as Uint8List;
      } else {
        text = Uint8List(0);
      }
      final payload = Uint8List(2 + text.length);
      dvFrom(payload).setUint16(0, code, Endian.big);
      if (text.isNotEmpty) payload.setRange(2, 2 + text.length, text);
      out.add({'code': EdnsOpt.EDE, 'data': payload});
    }
  }
  if (obj['unknown'] is List) {
    for (final u in (obj['unknown'] as List)) {
      out.add({
        'code': (u['code'] as int) & 0xFFFF,
        'data': (u['data'] is Uint8List)
            ? Uint8List.fromList(u['data'])
            : Uint8List(0),
      });
    }
  }

  return out;
}
