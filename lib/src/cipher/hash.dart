import 'dart:typed_data';
import 'package:crypto/crypto.dart';

/// SHA-256 of [message].
Uint8List createHash(Uint8List message) {
  return Uint8List.fromList(sha256.convert(message).bytes);
}

/// SHA-1 of [message].
Uint8List sha1Hash(Uint8List message) =>
    Uint8List.fromList(sha1.convert(message).bytes);

/// SHA-256 of [message].
Uint8List sha256Hash(Uint8List message) =>
    Uint8List.fromList(sha256.convert(message).bytes);

/// SHA-384 of [message].
Uint8List sha384Hash(Uint8List message) =>
    Uint8List.fromList(sha384.convert(message).bytes);

/// SHA-512 of [message].
Uint8List sha512Hash(Uint8List message) =>
    Uint8List.fromList(sha512.convert(message).bytes);

/// Computes HMAC-SHA256
Uint8List hmacSha256({required Uint8List key, required Uint8List data}) {
  var hmac = Hmac(sha256, key);
  return Uint8List.fromList(hmac.convert(data).bytes);
}

/// Computes HMAC-SHA1.
Uint8List hmacSha1({required Uint8List key, required Uint8List data}) =>
    Uint8List.fromList(Hmac(sha1, key).convert(data).bytes);

/// Computes HMAC-SHA384.
Uint8List hmacSha384({required Uint8List key, required Uint8List data}) =>
    Uint8List.fromList(Hmac(sha384, key).convert(data).bytes);

/// Computes HMAC-SHA512.
Uint8List hmacSha512({required Uint8List key, required Uint8List data}) =>
    Uint8List.fromList(Hmac(sha512, key).convert(data).bytes);
