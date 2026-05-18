import 'dart:typed_data';

import 'package:ecdsa/ecdsa.dart';
import 'package:elliptic/elliptic.dart';
import 'package:hex/hex.dart';

/// Generate a fresh ECDSA keypair on [curve] (default P-256).
///
/// Returns the raw scalar (length = curve byte size) and the uncompressed
/// public key (`0x04 || X || Y`).
({List<int> privateKey, List<int> publicKey}) ecdsaGenerateKeyPair({
  Curve? curve,
}) {
  final ec = curve ?? getP256();
  final priv = ec.generatePrivateKey();
  final pub = HEX.decode(priv.publicKey.toHex());
  return (privateKey: priv.bytes, publicKey: pub);
}

/// Derive the raw `X || Y` public-key bytes (no `0x04` prefix) from a raw
/// private scalar. Output length is `2 * componentBytes`.
///
/// `componentBytes` defaults to the curve's natural size (32 for P-256,
/// 48 for P-384).
Uint8List ecdsaDerivePublicXY(
  List<int> privateKeyBytes, {
  Curve? curve,
  int? componentBytes,
}) {
  final ec = curve ?? getP256();
  final size = componentBytes ?? ((ec.bitSize + 7) >> 3);
  final priv = PrivateKey.fromBytes(ec, privateKeyBytes);
  final pub = priv.publicKey;
  final out = Uint8List(size * 2);
  _bigIntToFixed(pub.X, size, out, 0);
  _bigIntToFixed(pub.Y, size, out, size);
  return out;
}

/// Sign [hash] with [privateKeyBytes]; returns the DER-encoded signature.
List<int> ecdsaSign(List<int> privateKeyBytes, List<int> hash, {Curve? curve}) {
  final ec = curve ?? getP256();
  final priv = PrivateKey.fromBytes(ec, privateKeyBytes);
  final sig = signature(priv, hash);
  return sig.toASN1();
}

/// Sign [hash] with [privateKeyBytes]; returns a raw `r || s` signature
/// (the format DNSSEC algorithms 13/14 use).
///
/// `componentBytes` defaults to the curve's natural size (32 for P-256
/// → 64-byte sig, 48 for P-384 → 96-byte sig).
Uint8List ecdsaSignRaw(
  List<int> privateKeyBytes,
  List<int> hash, {
  Curve? curve,
  int? componentBytes,
}) {
  final ec = curve ?? getP256();
  final size = componentBytes ?? ((ec.bitSize + 7) >> 3);
  final priv = PrivateKey.fromBytes(ec, privateKeyBytes);
  final sig = signature(priv, hash);
  final out = Uint8List(size * 2);
  _bigIntToFixed(sig.R, size, out, 0);
  _bigIntToFixed(sig.S, size, out, size);
  return out;
}

void _bigIntToFixed(BigInt n, int size, Uint8List out, int offset) {
  var hex = n.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  final bytes = <int>[];
  for (var i = 0; i < hex.length; i += 2) {
    bytes.add(int.parse(hex.substring(i, i + 2), radix: 16));
  }
  if (bytes.length > size) {
    out.setRange(offset, offset + size, bytes.sublist(bytes.length - size));
    return;
  }
  final pad = size - bytes.length;
  for (var i = 0; i < pad; i++) {
    out[offset + i] = 0;
  }
  out.setRange(offset + pad, offset + size, bytes);
}

/// Verify a DER-encoded ECDSA signature on [curve] (default P-256).
bool ecdsaVerify(
  List<int> publicKeyBytes,
  List<int> hash,
  List<int> signatureBytes, {
  Curve? curve,
}) {
  final ec = curve ?? getP256();
  final pub = PublicKey.fromHex(ec, HEX.encode(publicKeyBytes));
  return verify(pub, hash, Signature.fromASN1(signatureBytes));
}

/// Verify a raw `r || s` ECDSA signature (DNSSEC alg 13/14 format).
bool ecdsaVerifyRaw(
  List<int> publicKeyBytes,
  List<int> hash,
  List<int> signatureBytes, {
  Curve? curve,
}) {
  final ec = curve ?? getP256();
  final pub = PublicKey.fromHex(ec, HEX.encode(publicKeyBytes));
  return verify(pub, hash, Signature.fromCompact(signatureBytes));
}
