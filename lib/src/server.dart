/*
 * dnssec-server: DNS server (Dart port)
 * UDP/TCP/TLS listener + DNSSEC signing.
 */
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart' as pc;

import 'cipher/cipher.dart' as cipher;
import 'cipher/rsa.dart' as crsa;
import 'package:elliptic/elliptic.dart' as elliptic;
import 'constants.dart';
import 'utils.dart';
import 'wire.dart' as wire;

// ---------- helpers ----------
String _toHex(Uint8List u) {
  final sb = StringBuffer();
  for (final b in u) {
    sb.write(b.toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString().toUpperCase();
}

String _toB64(Uint8List u) => base64.encode(u);

Uint8List _toU8(Object x) {
  if (x is Uint8List) return x;
  if (x is List<int>) return Uint8List.fromList(x);
  if (x is String) {
    // Could be PEM (text) or plain base64.
    if (x.contains('-----BEGIN')) {
      return crsa.stripPemToDer(x);
    }
    return Uint8List.fromList(base64.decode(x));
  }
  throw ArgumentError('Unsupported privateKey format');
}

int _clamp(int n, int a, int b) {
  if (n < a) return a;
  if (n > b) return b;
  return n;
}

String _familyOf(String addr) => addr.contains(':') ? 'IPv6' : 'IPv4';

// helper kept for callers (decoding ECS bytes to IP).
// ignore: unused_element
String? _ecsBytesToIp(int family, Uint8List? bytesIn, int? prefixLen) {
  final b = List<int>.from(bytesIn ?? <int>[]);
  var pl = (prefixLen ?? 0) > 0 ? prefixLen! : (b.length * 8);
  final need = (pl / 8).ceil();
  while (b.length < need) b.add(0);
  if (pl % 8 != 0) {
    final bits = pl % 8;
    final mask = (0xFF << (8 - bits)) & 0xFF;
    b[need - 1] = b[need - 1] & mask;
  }
  if (family == 1) {
    while (b.length < 4) b.add(0);
    return b.sublist(0, 4).join('.');
  }
  if (family == 2) {
    while (b.length < 16) b.add(0);
    final parts = <String>[];
    for (var i = 0; i < 16; i += 2) {
      final part = ((b[i] << 8) | b[i + 1]) & 0xFFFF;
      parts.add(part.toRadixString(16));
    }
    return parts.join(':').replaceFirst(RegExp(r'(^|:)0(:0)+(:|$)'), '::');
  }
  return null;
}

// ---------- DNSSEC algorithms ----------
//
// Supported numbers (https://www.iana.org/assignments/dns-sec-alg-numbers):
//   5  RSASHA1
//   7  RSASHA1-NSEC3-SHA1
//   8  RSASHA256
//   10 RSASHA512
//   13 ECDSAP256SHA256

const int _algRsaSha1 = 5;
const int _algRsaSha1Nsec3 = 7;
const int _algRsaSha256 = 8;
const int _algRsaSha512 = 10;
const int _algEcdsaP256Sha256 = 13;
const int _algEcdsaP384Sha384 = 14;
const int _algEd25519 = 15;

bool _isRsaAlg(int a) =>
    a == _algRsaSha1 ||
    a == _algRsaSha1Nsec3 ||
    a == _algRsaSha256 ||
    a == _algRsaSha512;

bool _isEcdsaAlg(int a) => a == _algEcdsaP256Sha256 || a == _algEcdsaP384Sha384;

elliptic.Curve _curveFor(int algorithm) {
  switch (algorithm) {
    case _algEcdsaP256Sha256:
      return elliptic.getP256();
    case _algEcdsaP384Sha384:
      return elliptic.getP384();
    default:
      throw ArgumentError('Algorithm $algorithm is not an ECDSA algorithm');
  }
}

/// Produce the DNSKEY "Public Key" field (the bytes after flags/proto/alg)
/// in the wire format mandated by [algorithm].
Uint8List _publicKeyFieldFromPrivate(int algorithm, Object privateKey) {
  if (_isEcdsaAlg(algorithm)) {
    final priv = _toU8(privateKey);
    return cipher.ecdsaDerivePublicXY(priv, curve: _curveFor(algorithm));
  }
  if (algorithm == _algEd25519) {
    final seed = _toU8(privateKey);
    if (seed.length != 32) {
      throw ArgumentError(
        'Ed25519 private key must be a 32-byte seed (got ${seed.length} bytes)',
      );
    }
    return cipher.ed25519PublicFromSeed(seed);
  }
  if (_isRsaAlg(algorithm)) {
    final pemOrDer = privateKey is String && privateKey.contains('-----BEGIN')
        ? privateKey
        : (privateKey is String
              ? '-----BEGIN PRIVATE KEY-----\n$privateKey\n-----END PRIVATE KEY-----'
              : null);
    if (pemOrDer == null) {
      throw ArgumentError('RSA private key must be PEM or PKCS#8 DER bytes');
    }
    final priv = crsa.parseRsaPrivateKeyPem(pemOrDer);
    final pub = pc.RSAPublicKey(priv.modulus!, priv.publicExponent!);
    return crsa.encodeRsaDnskeyPublicKey(pub);
  }
  throw UnimplementedError('Algorithm $algorithm not supported');
}

/// Generate a fresh raw ECDSA private key (32 bytes for P-256, 48 for P-384).
Uint8List _generateEcdsaPrivateKey(int algorithm) {
  final ec = _curveFor(algorithm);
  final kp = cipher.ecdsaGenerateKeyPair(curve: ec);
  return Uint8List.fromList(kp.privateKey);
}

/// Generate a fresh RSA keypair, return the PEM PKCS#8 private key string.
String _generateRsaPrivateKeyPem({int bits = 2048}) =>
    crsa.rsaGenerateKeyPairPem(bits: bits).privateKeyPem;

/// Compute the DNSSEC signature for [rrsetBytes].
///
/// Returns the bytes that go into the RRSIG `signature` field.
Uint8List _signRrset({
  required String signerName,
  required Uint8List rrsetBytes,
  required int algorithm,
  required int keyTag,
  required int sigExpiration,
  required int sigInception,
  required Object privateKey,
  required int labels,
  required String rrType,
  required int ttl,
}) {
  final tmp = Uint8List(256);
  final off = wire.encodeName(tmp, 0, signerName);
  final signerNameBytes = Uint8List.fromList(tmp.sublist(0, off));

  final rrTypeCode = typeToCode[rrType.toUpperCase()] ?? 0;
  final header = Uint8List(18);
  header[0] = (rrTypeCode >> 8) & 0xff;
  header[1] = rrTypeCode & 0xff;
  header[2] = algorithm;
  header[3] = labels;
  for (var i = 0; i < 4; i++) {
    header[4 + i] = (ttl >> (24 - i * 8)) & 0xff;
    header[8 + i] = (sigExpiration >> (24 - i * 8)) & 0xff;
    header[12 + i] = (sigInception >> (24 - i * 8)) & 0xff;
  }
  header[16] = (keyTag >> 8) & 0xff;
  header[17] = keyTag & 0xff;

  final payload = Uint8List(
    header.length + signerNameBytes.length + rrsetBytes.length,
  );
  payload.setRange(0, header.length, header);
  payload.setRange(
    header.length,
    header.length + signerNameBytes.length,
    signerNameBytes,
  );
  payload.setRange(
    header.length + signerNameBytes.length,
    payload.length,
    rrsetBytes,
  );

  switch (algorithm) {
    case _algEcdsaP256Sha256: // 13
      final hash = cipher.sha256Hash(payload);
      return cipher.ecdsaSignRaw(_toU8(privateKey), hash);
    case _algEcdsaP384Sha384: // 14
      final hash = cipher.sha384Hash(payload);
      return cipher.ecdsaSignRaw(
        _toU8(privateKey),
        hash,
        curve: elliptic.getP384(),
      );
    case _algEd25519: // 15
      // Ed25519 hashes the message internally; pass the raw payload.
      return cipher.ed25519Sign(_toU8(privateKey), payload);
    case _algRsaSha1: // 5
    case _algRsaSha1Nsec3: // 7
      final priv = _loadRsaPrivate(privateKey);
      return crsa.rsaSignSha1(priv, payload);
    case _algRsaSha256: // 8
      final priv = _loadRsaPrivate(privateKey);
      return crsa.rsaSignSha256(priv, payload);
    case _algRsaSha512: // 10
      final priv = _loadRsaPrivate(privateKey);
      return crsa.rsaSignSha512(priv, payload);
    default:
      throw UnimplementedError('Algorithm $algorithm not supported');
  }
}

pc.RSAPrivateKey _loadRsaPrivate(Object key) {
  if (key is pc.RSAPrivateKey) return key;
  if (key is String) {
    if (key.contains('-----BEGIN')) {
      return crsa.parseRsaPrivateKeyPem(key);
    }
    // bare base64 → wrap as PEM
    return crsa.parseRsaPrivateKeyPem(
      '-----BEGIN PRIVATE KEY-----\n$key\n-----END PRIVATE KEY-----',
    );
  }
  throw ArgumentError('RSA private key must be PEM string or RSAPrivateKey');
}

// ---------- DNSKEY/DS material ----------
Uint8List _buildDnskeyRdata(
  int flags,
  int protocol,
  int algorithm,
  Uint8List publicKeyField,
) {
  final rdata = Uint8List(4 + publicKeyField.length);
  rdata[0] = (flags >> 8) & 0xff;
  rdata[1] = flags & 0xff;
  rdata[2] = protocol & 0xff;
  rdata[3] = algorithm & 0xff;
  rdata.setRange(4, 4 + publicKeyField.length, publicKeyField);
  return rdata;
}

int _computeKeyTag(Uint8List rdata) {
  var acc = 0;
  for (var i = 0; i < rdata.length; i++) {
    acc += (i.isOdd) ? rdata[i] : (rdata[i] << 8);
    acc &= 0xFFFFFFFF;
  }
  acc += (acc >> 16) & 0xFFFF;
  return acc & 0xFFFF;
}

class DnssecKey {
  final int keyTag;

  /// Either base64 of the raw 32-byte P-256 scalar (for alg 13) or
  /// PEM PKCS#8 text (for the RSA algorithms 5/7/8/10).
  final String privateKey;

  /// Base64 of the DNSKEY "Public Key" field (raw X||Y for ECDSA, RFC-3110
  /// `eLen | e | n` for RSA). This is the exact byte sequence that goes
  /// into a wire-format DNSKEY RDATA after `flags|proto|algo`.
  final String publicKey;
  final int algorithm;
  final int? digestType;
  final String? digest;
  DnssecKey({
    required this.keyTag,
    required this.privateKey,
    required this.publicKey,
    required this.algorithm,
    this.digestType,
    this.digest,
  });
  Map<String, dynamic> toMap() => {
    'keyTag': keyTag,
    'privateKey': privateKey,
    'publicKey': publicKey,
    'algorithm': algorithm,
    if (digestType != null) 'digestType': digestType,
    if (digest != null) 'digest': digest,
  };
}

class DnssecMaterial {
  final String signersName;
  final DnssecKey ksk;
  final DnssecKey zsk;
  DnssecMaterial({
    required this.signersName,
    required this.ksk,
    required this.zsk,
  });
  Map<String, dynamic> toMap() => {
    'signersName': signersName,
    'ksk': ksk.toMap(),
    'zsk': zsk.toMap(),
  };
}

/// Build a {KSK, ZSK, DS} bundle for [signersName].
///
/// [algorithm] selects the DNSSEC algorithm (default 13 / ECDSA P-256). For
/// RSA algorithms (5/7/8/10) [rsaBits] controls the key size.
///
/// If [kskPrivateKey] / [zskPrivateKey] are supplied they are used as-is
/// (base64 raw bytes for ECDSA, PEM PKCS#8 for RSA). Otherwise a fresh key
/// is generated.
DnssecMaterial buildDnssecMaterial({
  required String signersName,
  int algorithm = _algEcdsaP256Sha256,
  int rsaBits = 2048,
  int digestType = 2,
  Object? kskPrivateKey,
  Object? zskPrivateKey,
}) {
  const protocol = 3;
  const kskFlags = 257;
  const zskFlags = 256;

  final signer = fqdn(signersName);

  Object freshPrivate() {
    if (_isEcdsaAlg(algorithm)) return _generateEcdsaPrivateKey(algorithm);
    if (algorithm == _algEd25519) {
      return Uint8List.fromList(cipher.ed25519GenerateKeyPair().seed);
    }
    if (_isRsaAlg(algorithm)) return _generateRsaPrivateKeyPem(bits: rsaBits);
    throw UnimplementedError('Algorithm $algorithm not supported');
  }

  final kskPriv = kskPrivateKey ?? freshPrivate();
  final zskPriv = zskPrivateKey ?? freshPrivate();

  final kskPubField = _publicKeyFieldFromPrivate(algorithm, kskPriv);
  final kskRdata = _buildDnskeyRdata(
    kskFlags,
    protocol,
    algorithm,
    kskPubField,
  );
  final kskTag = _computeKeyTag(kskRdata);

  final tmp = Uint8List(256);
  final len = wire.encodeName(tmp, 0, signer.toLowerCase());
  final ownerWire = Uint8List.fromList(tmp.sublist(0, len));
  final toDigest = Uint8List(ownerWire.length + kskRdata.length);
  toDigest.setRange(0, ownerWire.length, ownerWire);
  toDigest.setRange(ownerWire.length, toDigest.length, kskRdata);

  Uint8List dsBytes;
  switch (digestType) {
    case 1:
      dsBytes = cipher.sha1Hash(toDigest);
      break;
    case 2:
      dsBytes = cipher.sha256Hash(toDigest);
      break;
    case 4:
      dsBytes = cipher.sha384Hash(toDigest);
      break;
    default:
      throw FormatException('Unsupported digestType $digestType');
  }

  final zskPubField = _publicKeyFieldFromPrivate(algorithm, zskPriv);
  final zskRdata = _buildDnskeyRdata(
    zskFlags,
    protocol,
    algorithm,
    zskPubField,
  );
  final zskTag = _computeKeyTag(zskRdata);

  String stringifyPriv(Object p) {
    if (p is String) return p;
    if (p is Uint8List) return _toB64(p);
    if (p is List<int>) return _toB64(Uint8List.fromList(p));
    throw ArgumentError('Unsupported private-key value');
  }

  return DnssecMaterial(
    signersName: signer,
    ksk: DnssecKey(
      keyTag: kskTag,
      privateKey: stringifyPriv(kskPriv),
      publicKey: _toB64(kskPubField),
      algorithm: algorithm,
      digestType: digestType,
      digest: _toHex(dsBytes),
    ),
    zsk: DnssecKey(
      keyTag: zskTag,
      privateKey: stringifyPriv(zskPriv),
      publicKey: _toB64(zskPubField),
      algorithm: algorithm,
    ),
  );
}

// ---------- Request / Response ----------
typedef DnsHandler = void Function(DnsRequest req, DnsResponse res);

typedef DnssecKeyCallback =
    void Function(
      String name,
      void Function(Object? error, DnssecMaterial? result) cb,
    );

class DnsRrsigCache {
  final FutureOr<Map<String, dynamic>?> Function(Map<String, dynamic> params)
  get;
  final FutureOr<void> Function(
    Map<String, dynamic> params,
    Map<String, dynamic> value,
  )
  set;
  final void Function()? clear;
  final int Function()? size;
  DnsRrsigCache({required this.get, required this.set, this.clear, this.size});
}

class DnssecOptions {
  final DnssecKeyCallback? keyCallback;

  /// Either an in-memory true (built-in) or a custom DnsRrsigCache.
  final Object? cache;
  final int cacheMax;
  DnssecOptions({this.keyCallback, this.cache, this.cacheMax = 10000});
}

class DnsServerOptions {
  bool alwaysAa;
  bool alwaysRa;

  /// UDP host/port (or null to disable).
  final ({String host, int port})? udp4;
  final ({String host, int port})? udp6;

  /// TCP host/port (or null to disable).
  final ({String host, int port, int idleMs})? tcp;

  /// TLS options for DoT (or null to disable).
  final TlsListenerOptions? tls;

  /// DNS-over-QUIC stub. Currently a no-op placeholder for API parity with
  /// the upstream JS server; setting this attaches a `quic` slot on the
  /// server context but does NOT actually start a QUIC listener (Dart's
  /// stdlib has no QUIC support yet). Provided so that callers can wire up
  /// QUIC once the underlying transport is available.
  final QuicListenerOptions? quic;
  final void Function(Object error, String transport)? onError;
  final DnssecOptions? dnssec;

  DnsServerOptions({
    this.alwaysAa = true,
    this.alwaysRa = false,
    this.udp4 = (host: '0.0.0.0', port: 53),
    this.udp6 = (host: '::', port: 53),
    this.tcp = (host: '::', port: 53, idleMs: 30000),
    this.tls,
    this.quic,
    this.onError,
    this.dnssec,
  });
}

class QuicListenerOptions {
  final String host;
  final int port;
  final int idleMs;
  final String certificateChainPath;
  final String privateKeyPath;
  final String? password;
  QuicListenerOptions({
    this.host = '::',
    this.port = 853,
    this.idleMs = 0,
    required this.certificateChainPath,
    required this.privateKeyPath,
    this.password,
  });
}

class TlsListenerOptions {
  final String host;
  final int port;
  final int idleMs;

  /// Path to a PEM certificate chain file.
  final String certificateChainPath;

  /// Path to a PEM private key file.
  final String privateKeyPath;

  /// Optional password for the private key file.
  final String? password;
  TlsListenerOptions({
    this.host = '::',
    this.port = 853,
    this.idleMs = 0,
    required this.certificateChainPath,
    required this.privateKeyPath,
    this.password,
  });
}

class DnsRequest {
  final int id;
  final String transport; // 'udp4' | 'udp6' | 'tcp' | 'tls'
  final String remoteAddress;
  final int remotePort;
  final String name;
  final dynamic type; // String or int
  final dynamic class_; // String or int
  final bool flagQr, flagAa, flagTc, flagRd, flagRa, flagAd, flagCd;
  final bool flagDo;
  final Map<String, dynamic>? edns;
  final Map<String, dynamic>? ecs;
  final Uint8List raw;
  final wire.DnsMessage message;

  // transport-specific (internal)
  final RawDatagramSocket? udpSocket;
  final Socket? streamSocket;

  DnsRequest({
    required this.id,
    required this.transport,
    required this.remoteAddress,
    required this.remotePort,
    required this.name,
    required this.type,
    required this.class_,
    required this.flagQr,
    required this.flagAa,
    required this.flagTc,
    required this.flagRd,
    required this.flagRa,
    required this.flagAd,
    required this.flagCd,
    required this.flagDo,
    required this.edns,
    required this.ecs,
    required this.raw,
    required this.message,
    this.udpSocket,
    this.streamSocket,
  });

  String get family => _familyOf(remoteAddress);
}

class DnsResponse {
  Map<String, dynamic> header;
  List<Map<String, dynamic>> answers = [];
  List<Map<String, dynamic>> authority = [];
  List<Map<String, dynamic>> additionals = [];
  Map<String, dynamic>? edns;
  final _ServerCtx _ctx;
  final DnsRequest _req;

  DnsResponse._(this._ctx, this._req, this.header, this.edns);

  void send() => _ctx._sendResponse(_req, this);
  Uint8List finalize() => _ctx._finalizeWire(_req, this);
}

// ---------- DnsServer ----------
class DnsServer {
  final _ServerCtx _ctx;
  DnsServer._(this._ctx);

  Future<void> close() async {
    final futs = <Future<void>>[];
    if (_ctx.udp4 != null) {
      _ctx.udp4!.close();
    }
    if (_ctx.udp6 != null) {
      _ctx.udp6!.close();
    }
    if (_ctx.tcp != null) futs.add(_ctx.tcp!.close());
    if (_ctx.tls != null) futs.add(_ctx.tls!.close());
    await Future.wait(futs);
  }

  void clearRrsigCache() => _ctx.dnssecCache?.clear?.call();
  int rrsigCacheSize() => _ctx.dnssecCache?.size?.call() ?? 0;

  /// QUIC stub state, or null if `DnsServerOptions.quic` was not set.
  /// Currently always `{ 'options': ..., 'close': () {} }` — provided for
  /// API parity with the JS port; a real DoQ listener is not yet wired up.
  Map<String, dynamic>? get quic => _ctx.quic;
}

class _ServerCtx {
  final DnsServerOptions options;
  RawDatagramSocket? udp4;
  RawDatagramSocket? udp6;
  ServerSocket? tcp;
  SecureServerSocket? tls;

  /// QUIC stub: when [DnsServerOptions.quic] is non-null this holds a
  /// dummy `{ 'options': ..., 'close': () {} }` map mirroring the JS port.
  Map<String, dynamic>? quic;
  DnsRrsigCache? dnssecCache;

  _ServerCtx(this.options);

  void _sendResponse(DnsRequest req, DnsResponse res) =>
      sendResponse(this, req, res);
  Uint8List _finalizeWire(DnsRequest req, DnsResponse res) =>
      finalizeWire(this, req, res);
}

DnsServer createServer(DnsServerOptions options, DnsHandler handler) {
  final ctx = _ServerCtx(options);

  // QUIC stub (matches JS startQuicServer comment): record the options so
  // callers can introspect them, but do not bind a socket.
  if (options.quic != null) {
    ctx.quic = <String, dynamic>{'options': options.quic, 'close': () {}};
  }

  // built-in cache support
  final dnssec = options.dnssec;
  if (dnssec != null) {
    if (dnssec.cache is DnsRrsigCache) {
      ctx.dnssecCache = dnssec.cache as DnsRrsigCache;
    } else if (dnssec.cache == true) {
      final map = <String, Map<String, dynamic>>{};
      final maxSize = dnssec.cacheMax;
      ctx.dnssecCache = DnsRrsigCache(
        get: (params) => map['${params['hash']}|${params['keyTag']}'],
        set: (params, value) {
          final k = '${params['hash']}|${params['keyTag']}';
          if (map.length >= maxSize) map.clear();
          map[k] = value;
        },
        clear: () => map.clear(),
        size: () => map.length,
      );
    }
  }

  // ---- UDP4 ----
  if (options.udp4 != null) {
    final u = options.udp4!;
    RawDatagramSocket.bind(
          InternetAddress(u.host, type: InternetAddressType.IPv4),
          u.port,
        )
        .then((sock) {
          ctx.udp4 = sock;
          sock.listen((event) {
            if (event != RawSocketEvent.read) return;
            final dg = sock.receive();
            if (dg == null) return;
            _handleUdp(ctx, sock, dg, 'udp4', handler);
          }, onError: (e) => options.onError?.call(e, 'udp4'));
        })
        .catchError((e) => options.onError?.call(e, 'udp4'));
  }

  // ---- UDP6 ----
  if (options.udp6 != null) {
    final u = options.udp6!;
    RawDatagramSocket.bind(
          InternetAddress(u.host, type: InternetAddressType.IPv6),
          u.port,
        )
        .then((sock) {
          ctx.udp6 = sock;
          sock.listen((event) {
            if (event != RawSocketEvent.read) return;
            final dg = sock.receive();
            if (dg == null) return;
            _handleUdp(ctx, sock, dg, 'udp6', handler);
          }, onError: (e) => options.onError?.call(e, 'udp6'));
        })
        .catchError((e) => options.onError?.call(e, 'udp6'));
  }

  // ---- TCP ----
  if (options.tcp != null) {
    final t = options.tcp!;
    ServerSocket.bind(t.host, t.port)
        .then((srv) {
          ctx.tcp = srv;
          srv.listen(
            (sock) => _handleStreamSocket(ctx, sock, 'tcp', t.idleMs, handler),
            onError: (e) => options.onError?.call(e, 'tcp'),
          );
        })
        .catchError((e) => options.onError?.call(e, 'tcp'));
  }

  // ---- TLS (DoT) ----
  if (options.tls != null) {
    final tlsOpt = options.tls!;
    final ctxTls = SecurityContext()
      ..useCertificateChain(tlsOpt.certificateChainPath)
      ..usePrivateKey(tlsOpt.privateKeyPath, password: tlsOpt.password);
    SecureServerSocket.bind(
          tlsOpt.host,
          tlsOpt.port,
          ctxTls,
          supportedProtocols: const ['dot'],
        )
        .then((srv) {
          ctx.tls = srv;
          srv.listen(
            (sock) =>
                _handleStreamSocket(ctx, sock, 'tls', tlsOpt.idleMs, handler),
            onError: (e) => options.onError?.call(e, 'tls'),
          );
        })
        .catchError((e) => options.onError?.call(e, 'tls'));
  }

  return DnsServer._(ctx);
}

void _handleUdp(
  _ServerCtx ctx,
  RawDatagramSocket sock,
  Datagram dg,
  String transport,
  DnsHandler handler,
) {
  try {
    final msg = wire.decodeMessage(dg.data);
    _earlyGuardsAndHandle(
      ctx,
      msg,
      transport,
      dg.address.address,
      dg.port,
      dg.data,
      sock,
      null,
      handler,
    );
  } catch (_) {
    try {
      final dv = ByteData.view(
        dg.data.buffer,
        dg.data.offsetInBytes,
        dg.data.lengthInBytes,
      );
      final id = dv.getUint16(0, Endian.big);
      final err = wire.encodeMessage({
        'header': {
          'id': id,
          'qr': true,
          'rcode': 1,
          'qdcount': 0,
          'ancount': 0,
          'nscount': 0,
          'arcount': 0,
        },
        'questions': [],
        'answers': [],
        'authority': [],
        'additionals': [],
      });
      sock.send(err, dg.address, dg.port);
    } catch (_) {}
  }
}

void _handleStreamSocket(
  _ServerCtx ctx,
  Socket sock,
  String transport,
  int idleMs,
  DnsHandler handler,
) {
  final buffer = BytesBuilder();
  Timer? idleTimer;
  void resetIdle() {
    idleTimer?.cancel();
    if (idleMs > 0) {
      idleTimer = Timer(Duration(milliseconds: idleMs), () => sock.destroy());
    }
  }

  resetIdle();
  sock.listen(
    (chunk) {
      buffer.add(chunk);
      var bytes = buffer.toBytes();
      while (bytes.length >= 2) {
        final dv = ByteData.view(
          bytes.buffer,
          bytes.offsetInBytes,
          bytes.lengthInBytes,
        );
        final msgLen = dv.getUint16(0, Endian.big);
        if (bytes.length < 2 + msgLen) break;
        final body = Uint8List.fromList(bytes.sublist(2, 2 + msgLen));
        bytes = Uint8List.fromList(bytes.sublist(2 + msgLen));
        try {
          final msg = wire.decodeMessage(body);
          _earlyGuardsAndHandle(
            ctx,
            msg,
            transport,
            sock.remoteAddress.address,
            sock.remotePort,
            body,
            null,
            sock,
            handler,
          );
        } catch (_) {
          sock.destroy();
          return;
        }
      }
      buffer.clear();
      if (bytes.isNotEmpty) buffer.add(bytes);
      resetIdle();
    },
    onError: (e) => ctx.options.onError?.call(e, transport),
    onDone: () => idleTimer?.cancel(),
  );
}

void _earlyGuardsAndHandle(
  _ServerCtx ctx,
  wire.DnsMessage msg,
  String transport,
  String remoteAddr,
  int remotePort,
  Uint8List rawBuf,
  RawDatagramSocket? udpSocket,
  Socket? streamSocket,
  DnsHandler handler,
) {
  final hdr = msg.header;
  final qd = (hdr['qdcount'] as int?) ?? 0;
  final opcode = (hdr['opcode'] as int?) ?? 0;

  DnsRequest mkReq() => _buildReq(
    transport,
    remoteAddr,
    remotePort,
    rawBuf,
    msg,
    udpSocket: udpSocket,
    streamSocket: streamSocket,
  );
  DnsResponse mkRes(DnsRequest req) => _buildRes(req, ctx);

  // EDNS BADVERS
  if (msg.edns != null && ((msg.edns!['version'] ?? 0) as int) != 0) {
    final req = mkReq();
    final res = mkRes(req);
    res.header['rcode'] = 0;
    res.edns ??= {
      'udpSize': _clamp(((req.edns?['udpSize'] ?? 1232) as int), 512, 4096),
      'extRcode': 16,
      'version': 0,
      'do': false,
      'z': 0,
      'options': [],
    };
    res.edns!['extRcode'] = 16;
    sendResponse(ctx, req, res);
    return;
  }
  if (qd < 1) {
    final req = mkReq();
    final res = mkRes(req);
    res.header['rcode'] = 1;
    sendResponse(ctx, req, res);
    return;
  }
  if (msg.questions.isEmpty ||
      msg.questions[0]['name'] == null ||
      msg.questions[0]['type'] == null) {
    final req = mkReq();
    final res = mkRes(req);
    res.header['rcode'] = 1;
    sendResponse(ctx, req, res);
    return;
  }
  if (opcode != 0) {
    final req = mkReq();
    final res = mkRes(req);
    res.header['rcode'] = 4;
    sendResponse(ctx, req, res);
    return;
  }

  final req = mkReq();
  final res = mkRes(req);

  _autoAnswerIfApplicable(req, res, ctx, (sent) {
    if (!sent) handler(req, res);
  });
}

DnsRequest _buildReq(
  String transport,
  String remoteAddr,
  int remotePort,
  Uint8List buf,
  wire.DnsMessage msg, {
  RawDatagramSocket? udpSocket,
  Socket? streamSocket,
}) {
  final q = msg.questions.isNotEmpty ? msg.questions[0] : null;
  final name = q != null ? fqdn(q['name'] as String?) : '.';
  final type = q?['type'];
  final klass = q?['class'];
  final ed = msg.edns != null ? _sanitizeEdns(msg.edns!) : null;
  final ecs =
      ed?['ecs'] as Map<String, dynamic>? ??
      ((ed?['optionsStructured'] as Map?)?['ecs'] as Map<String, dynamic>?);
  final hdr = msg.header;
  return DnsRequest(
    id: ((hdr['id'] ?? 0) as int) & 0xFFFF,
    transport: transport,
    remoteAddress: remoteAddr,
    remotePort: remotePort,
    name: name,
    type: type,
    class_: klass,
    flagQr: hdr['qr'] == true,
    flagAa: hdr['aa'] == true,
    flagTc: hdr['tc'] == true,
    flagRd: hdr['rd'] == true,
    flagRa: hdr['ra'] == true,
    flagAd: hdr['ad'] == true,
    flagCd: hdr['cd'] == true,
    flagDo: ed != null && ed['do'] == true,
    edns: ed,
    ecs: ecs,
    raw: buf,
    message: msg,
    udpSocket: udpSocket,
    streamSocket: streamSocket,
  );
}

Map<String, dynamic> _sanitizeEdns(Map<String, dynamic> ed) {
  final out = <String, dynamic>{
    'udpSize': _clamp((ed['udpSize'] ?? 1232) as int, 512, 4096),
    'extRcode': (ed['extRcode'] ?? 0) as int,
    'version': (ed['version'] ?? 0) as int,
    'do': ed['do'] == true,
    'z': (ed['z'] ?? 0) as int,
    'options': ed['options'] is List
        ? List.from(ed['options'] as List)
        : <Map<String, dynamic>>[],
  };
  final os = (ed['optionsStructured'] as Map?) ?? const {};
  out['optionsStructured'] = os;
  if (ed['cookie'] != null) out['cookie'] = ed['cookie'];
  if (ed['ecs'] != null) {
    out['ecs'] = ed['ecs'];
  } else if (os['ecs'] != null) {
    out['ecs'] = os['ecs'];
  }
  if (ed['keyTag'] is List) out['keyTag'] = List.from(ed['keyTag'] as List);
  if (ed['ede'] is List) out['ede'] = List.from(ed['ede'] as List);
  return out;
}

DnsResponse _buildRes(DnsRequest req, _ServerCtx ctx) {
  final hdrIn = req.message.header;
  final res = DnsResponse._(
    ctx,
    req,
    {
      'id': req.id,
      'qr': true,
      'opcode': (hdrIn['opcode'] ?? 0) as int,
      'aa': ctx.options.alwaysAa,
      'tc': false,
      'rd': hdrIn['rd'] == true,
      'ra': ctx.options.alwaysRa,
      'ad': false,
      'cd': hdrIn['cd'] == true,
      'rcode': 0,
    },
    req.edns != null
        ? {
            'udpSize': req.edns!['udpSize'],
            'extRcode': 0,
            'version': 0,
            'do': false,
            'z': 0,
            'options': <Map<String, dynamic>>[],
          }
        : null,
  );
  return res;
}

// ---------- encoding & truncation ----------
Uint8List _encodeNow(DnsResponse res, DnsRequest req) {
  final questions = req.message.questions.isNotEmpty
      ? [req.message.questions[0]]
      : (req.name.isNotEmpty
            ? [
                {'name': req.name, 'type': req.type, 'class': req.class_},
              ]
            : <Map<String, dynamic>>[]);
  final msg = {
    'header': res.header,
    'questions': questions,
    'answers': res.answers,
    'authority': res.authority,
    'additionals': res.additionals,
    'edns': res.edns,
  };
  return wire.encodeMessage(msg);
}

Uint8List _truncateSmart(
  _ServerCtx ctx,
  DnsRequest req,
  DnsResponse res,
  int udpMax,
) {
  res.header['tc'] = true;
  for (final sec in const ['additionals', 'authority', 'answers']) {
    final list = sec == 'additionals'
        ? res.additionals
        : (sec == 'authority' ? res.authority : res.answers);
    if (list.isNotEmpty) {
      final save = List<Map<String, dynamic>>.from(list);
      list.clear();
      final w = _encodeNow(res, req);
      if (w.length <= udpMax) return w;
      list.addAll(save);
    }
  }
  final w2 = _encodeNow(res, req);
  return Uint8List.fromList(w2.sublist(0, min(w2.length, udpMax)));
}

Uint8List finalizeWire(_ServerCtx ctx, DnsRequest req, DnsResponse res) {
  var w = _encodeNow(res, req);
  if (req.transport == 'udp4' || req.transport == 'udp6') {
    final udpMax = (res.edns?['udpSize'] as int?) ?? 512;
    if (w.length > udpMax) {
      w = _truncateSmart(ctx, req, res, udpMax);
    }
  }
  return w;
}

void _actualSend(DnsRequest req, Uint8List w) {
  if (req.transport == 'udp4' || req.transport == 'udp6') {
    if (req.udpSocket != null) {
      final addr = req.transport == 'udp4'
          ? InternetAddress(req.remoteAddress, type: InternetAddressType.IPv4)
          : InternetAddress(req.remoteAddress, type: InternetAddressType.IPv6);
      req.udpSocket!.send(w, addr, req.remotePort);
    }
    return;
  }
  if (req.transport == 'tcp' || req.transport == 'tls') {
    if (req.streamSocket != null) {
      final frame = Uint8List(2 + w.length);
      ByteData.view(frame.buffer).setUint16(0, w.length, Endian.big);
      frame.setRange(2, 2 + w.length, w);
      req.streamSocket!.add(frame);
    }
    return;
  }
}

void sendResponse(_ServerCtx ctx, DnsRequest req, DnsResponse res) {
  void doSend() => _actualSend(req, finalizeWire(ctx, req, res));

  // is there already an RRSIG?
  final hasRrsig = res.answers.any((r) => r['type'] == 'RRSIG');
  final dnssec = ctx.options.dnssec;
  if (!hasRrsig &&
      res.answers.isNotEmpty &&
      req.flagDo &&
      dnssec?.keyCallback != null) {
    dnssec!.keyCallback!(req.name, (err, result) {
      if (result == null) {
        doSend();
        return;
      }
      try {
        final answers = res.answers;
        final rrsetBytes = wire.buildRRsetBytesFromAnswers(answers);
        final firstName = answers[0]['name'] as String;
        final labels = firstName
            .replaceAll(RegExp(r'\.$'), '')
            .split('.')
            .length;
        final firstType = answers[0]['type'] as String;
        DnssecKey key = (firstType == 'DNSKEY') ? result.ksk : result.zsk;
        final tsNow = DateTime.now().millisecondsSinceEpoch ~/ 1000;
        final inception = tsNow - 300;
        final expiration = tsNow + (346 * 24 * 3600);

        final algorithm = key.algorithm;
        final cacheParams = <String, dynamic>{
          'name': firstName,
          'type': firstType,
          'class': answers[0]['class'] ?? 'IN',
          'keyTag': key.keyTag,
          'hash': _toHex(cipher.sha256Hash(rrsetBytes)),
        };

        Map<String, dynamic> doSign() {
          final sigBytes = _signRrset(
            signerName: result.signersName,
            rrsetBytes: rrsetBytes,
            algorithm: algorithm,
            keyTag: key.keyTag,
            sigExpiration: expiration,
            sigInception: inception,
            privateKey: key.privateKey,
            labels: labels,
            rrType: firstType,
            ttl: (answers[0]['ttl'] ?? 0) as int,
          );
          final rrsigRecord = <String, dynamic>{
            'name': firstName,
            'type': 'RRSIG',
            'class': answers[0]['class'],
            'ttl': answers[0]['ttl'],
            'data': {
              'typeCovered': typeToCode[firstType.toUpperCase()] ?? 0,
              'algorithm': algorithm,
              'labels': labels,
              'originalTTL': answers[0]['ttl'],
              'expiration': expiration,
              'inception': inception,
              'keyTag': key.keyTag,
              'signersName': result.signersName,
              'signature': sigBytes,
            },
          };
          if (ctx.dnssecCache != null) {
            try {
              final fut = ctx.dnssecCache!.set(cacheParams, {
                'rrsig': rrsigRecord,
                'expiration': expiration,
                'inception': inception,
              });
              if (fut is Future) {
                // fire-and-forget
                fut.then((_) {}, onError: (_) {});
              }
            } catch (_) {}
          }
          return rrsigRecord;
        }

        void appendAndSend(Map<String, dynamic> rrsigRecord) {
          res.answers.add(rrsigRecord);
          res.additionals.add({
            'type': 'OPT',
            'name': '.',
            'edns': {
              'udpSize': 4096,
              'extRcode': 0,
              'version': 0,
              'do': true,
              'options': [],
            },
          });
          doSend();
        }

        if (ctx.dnssecCache != null) {
          final maybeCached = ctx.dnssecCache!.get(cacheParams);
          if (maybeCached is Future) {
            (maybeCached as Future).then((cached) {
              if (cached != null &&
                  cached['rrsig'] != null &&
                  ((cached['expiration'] ?? 0) as int) > tsNow &&
                  ((cached['inception'] ?? 0) as int) <= tsNow) {
                appendAndSend(cached['rrsig'] as Map<String, dynamic>);
              } else {
                appendAndSend(doSign());
              }
            }, onError: (_) => appendAndSend(doSign()));
          } else {
            final cached = maybeCached;
            if (cached != null &&
                cached['rrsig'] != null &&
                ((cached['expiration'] ?? 0) as int) > tsNow &&
                ((cached['inception'] ?? 0) as int) <= tsNow) {
              appendAndSend(cached['rrsig'] as Map<String, dynamic>);
            } else {
              appendAndSend(doSign());
            }
          }
        } else {
          appendAndSend(doSign());
        }
      } catch (e) {
        doSend();
      }
    });
  } else {
    doSend();
  }
}

void _autoAnswerIfApplicable(
  DnsRequest req,
  DnsResponse res,
  _ServerCtx ctx,
  void Function(bool) cb,
) {
  try {
    final dnssec = ctx.options.dnssec;
    if (req.type == 'DNSKEY' && dnssec?.keyCallback != null) {
      dnssec!.keyCallback!(req.name, (err, result) {
        if (result == null) {
          cb(false);
          return;
        }
        res.answers.add({
          'name': result.signersName,
          'type': 'DNSKEY',
          'class': 'IN',
          'ttl': 86400,
          'data': {
            'flags': 257,
            'algorithm': 13,
            'key': _toU8(result.ksk.publicKey),
          },
        });
        res.answers.add({
          'name': result.signersName,
          'type': 'DNSKEY',
          'class': 'IN',
          'ttl': 86400,
          'data': {
            'flags': 256,
            'algorithm': 13,
            'key': _toU8(result.zsk.publicKey),
          },
        });
        res.send();
        cb(true);
      });
    } else {
      cb(false);
    }
  } catch (_) {
    cb(false);
  }
}

// ---------- Zone-based resolver ----------
class ZoneAnswer {
  final int rcode;
  final List<Map<String, dynamic>> answers;
  final List<Map<String, dynamic>> authority;
  final List<Map<String, dynamic>> additionals;
  final String reason;
  ZoneAnswer({
    required this.rcode,
    required this.answers,
    required this.authority,
    required this.additionals,
    required this.reason,
  });
}

Map<String, List<Map<String, dynamic>>> _getZoneIndex(wire.ParsedZone zone) {
  if (zone.index != null) return zone.index!;
  final idx = <String, List<Map<String, dynamic>>>{};
  for (final rr in zone.records) {
    idx
        .putIfAbsent(rr['name'] as String, () => <Map<String, dynamic>>[])
        .add(rr);
  }
  zone.index = idx;
  return idx;
}

ZoneAnswer answerFromZone(
  wire.ParsedZone zone,
  String qname, [
  String qtype = 'A',
  String qclass = 'IN',
]) {
  qtype = qtype.toUpperCase();
  qclass = qclass.toUpperCase();
  final idx = _getZoneIndex(zone);
  final fq = ensureDot(qname);

  bool exists(String name) => idx.containsKey(name);

  List<Map<String, dynamic>> collect(String name, String type) {
    final all = idx[name];
    if (all == null) return const [];
    if (type == 'ANY') return all;
    return all.where((r) => r['type'] == type).toList();
  }

  Map<String, dynamic>? findSoa() {
    final apex = zone.origin;
    Map<String, dynamic>? best;
    for (final rr in zone.records) {
      if (rr['type'] == 'SOA' && rr['name'] == apex) return rr;
      best ??= rr['type'] == 'SOA' ? rr : null;
    }
    return best;
  }

  List<Map<String, dynamic>> wildcardLookup(String name, String type) {
    if (name == '.') return const [];
    final labels = name.substring(0, name.length - 1).split('.');
    for (var i = 0; i < labels.length - 1; i++) {
      final suffix = '${labels.sublist(i + 1).join('.')}.';
      final cand = '*.$suffix';
      final arr = type == 'ANY' ? (idx[cand] ?? const []) : collect(cand, type);
      if (arr.isNotEmpty) {
        return arr
            .map(
              (r) => {
                'name': name,
                'type': r['type'],
                'class': r['class'],
                'ttl': r['ttl'],
                'data': r['data'],
              },
            )
            .toList();
      }
    }
    return const [];
  }

  void addGlue(List<Map<String, dynamic>> rrs, List<Map<String, dynamic>> out) {
    for (final rr in rrs) {
      final targets = <String>[];
      final t = rr['type'] as String?;
      final d = rr['data'] as Map?;
      if (t == 'MX' && d?['exchange'] != null)
        targets.add(d!['exchange'] as String);
      else if (t == 'SRV' && d?['target'] != null)
        targets.add(d!['target'] as String);
      else if (t == 'NS' && d?['name'] != null)
        targets.add(d!['name'] as String);
      else if ((t == 'SVCB' || t == 'HTTPS') && d?['targetName'] != null) {
        targets.add(d!['targetName'] as String);
      }
      for (final tg in targets) {
        out.addAll(collect(tg, 'A'));
        out.addAll(collect(tg, 'AAAA'));
      }
    }
  }

  void addSvcbHints(
    List<Map<String, dynamic>> rrs,
    List<Map<String, dynamic>> out,
  ) {
    for (final rr in rrs) {
      if (rr['type'] != 'SVCB' && rr['type'] != 'HTTPS') continue;
      final d = rr['data'] as Map?;
      final p = d?['paramsStructured'] as Map?;
      final targetName = (d?['targetName'] as String?) ?? rr['name'] as String;
      if (p?['ipv4hint'] is List) {
        for (final h in (p!['ipv4hint'] as List)) {
          out.add({
            'name': targetName,
            'type': 'A',
            'class': 'IN',
            'ttl': rr['ttl'],
            'data': {'address': h},
          });
        }
      }
      if (p?['ipv6hint'] is List) {
        for (final h in (p!['ipv6hint'] as List)) {
          out.add({
            'name': targetName,
            'type': 'AAAA',
            'class': 'IN',
            'ttl': rr['ttl'],
            'data': {'address': h},
          });
        }
      }
    }
  }

  // exact
  final exact = collect(fq, qtype);
  if (exact.isNotEmpty) {
    final additionals = <Map<String, dynamic>>[];
    addGlue(exact, additionals);
    addSvcbHints(exact, additionals);
    return ZoneAnswer(
      rcode: 0,
      answers: exact,
      authority: const [],
      additionals: additionals,
      reason: 'exact',
    );
  }
  if (exists(fq)) {
    final soa = findSoa();
    return ZoneAnswer(
      rcode: 0,
      answers: const [],
      authority: soa != null ? [soa] : const [],
      additionals: const [],
      reason: 'NODATA',
    );
  }
  // wildcard
  final wc = wildcardLookup(fq, qtype);
  if (wc.isNotEmpty) {
    final additionals = <Map<String, dynamic>>[];
    addGlue(wc, additionals);
    addSvcbHints(wc, additionals);
    return ZoneAnswer(
      rcode: 0,
      answers: wc,
      authority: const [],
      additionals: additionals,
      reason: 'wildcard',
    );
  }
  final soa = findSoa();
  return ZoneAnswer(
    rcode: 3,
    answers: const [],
    authority: soa != null ? [soa] : const [],
    additionals: const [],
    reason: 'NXDOMAIN',
  );
}
