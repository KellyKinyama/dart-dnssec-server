/// Ed25519 (RFC 8032) sign / verify primitives, matching the API style of
/// the rest of `lib/src/cipher/`.
///
/// This is the form needed by DNSSEC algorithm 15 (RFC 8080):
///   * DNSKEY public-key field  : raw 32-byte compressed point.
///   * RRSIG signature field    : raw 64-byte (R || S).
///   * Sign / verify input      : the canonical RRSIG payload (NOT a digest;
///     Ed25519 hashes the message internally with SHA-512).
library;

import 'dart:typed_data';

import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;

/// Generate a fresh Ed25519 keypair.
///
/// Returns:
///  * `seed`       — 32-byte RFC 8032 seed (the canonical "private key").
///  * `privateKey` — 64-byte expanded private key (`seed || publicKey`),
///    the form expected by [ed25519Sign].
///  * `publicKey`  — 32-byte compressed public key.
({Uint8List seed, Uint8List privateKey, Uint8List publicKey})
ed25519GenerateKeyPair() {
  final pair = ed.generateKey();
  final priv = Uint8List.fromList(pair.privateKey.bytes);
  final pub = Uint8List.fromList(pair.publicKey.bytes);
  final s = Uint8List.fromList(priv.sublist(0, 32));
  return (seed: s, privateKey: priv, publicKey: pub);
}

/// Expand a 32-byte RFC 8032 [seed] into the 64-byte private key the
/// underlying signer expects.
Uint8List ed25519ExpandSeed(List<int> seed) {
  final s = Uint8List.fromList(seed);
  return Uint8List.fromList(ed.newKeyFromSeed(s).bytes);
}

/// Derive the 32-byte public key from a 32-byte seed.
Uint8List ed25519PublicFromSeed(List<int> seed) {
  final priv = ed25519ExpandSeed(seed);
  return Uint8List.fromList(priv.sublist(32, 64));
}

/// Sign [message] with [privateKey].
///
/// [privateKey] may be either:
///   * 32 bytes — interpreted as an RFC 8032 seed and expanded internally.
///   * 64 bytes — already-expanded `seed || publicKey` form.
///
/// Returns a raw 64-byte Ed25519 signature.
Uint8List ed25519Sign(List<int> privateKey, List<int> message) {
  late Uint8List priv;
  if (privateKey.length == 32) {
    priv = ed25519ExpandSeed(privateKey);
  } else if (privateKey.length == 64) {
    priv = Uint8List.fromList(privateKey);
  } else {
    throw ArgumentError(
      'ed25519Sign: privateKey must be 32 or 64 bytes, got ${privateKey.length}',
    );
  }
  return ed.sign(ed.PrivateKey(priv), Uint8List.fromList(message));
}

/// Verify a raw 64-byte Ed25519 signature against [message] and the 32-byte
/// [publicKey].
bool ed25519Verify(
  List<int> publicKey,
  List<int> message,
  List<int> signature,
) {
  if (publicKey.length != 32) {
    throw ArgumentError(
      'ed25519Verify: publicKey must be 32 bytes, got ${publicKey.length}',
    );
  }
  if (signature.length != 64) return false;
  try {
    return ed.verify(
      ed.PublicKey(Uint8List.fromList(publicKey)),
      Uint8List.fromList(message),
      Uint8List.fromList(signature),
    );
  } catch (_) {
    return false;
  }
}
