/*
 * dnssec-server: DNS server (Dart port)
 * Copyright 2025 colocohen
 * Licensed under the Apache License, Version 2.0
 */

Map<int, String> _invert(Map<String, int> m) {
  final out = <int, String>{};
  m.forEach((k, v) => out[v] = k);
  return out;
}

/// Resource Record (RR) TYPEs
const Map<String, int> typeToCode = {
  'A': 1,
  'NS': 2,
  'MD': 3,
  'MF': 4,
  'CNAME': 5,
  'SOA': 6,
  'MB': 7,
  'MG': 8,
  'MR': 9,
  'NULL': 10,
  'WKS': 11,
  'PTR': 12,
  'HINFO': 13,
  'MINFO': 14,
  'MX': 15,
  'TXT': 16,
  'RP': 17,
  'AFSDB': 18,
  'X25': 19,
  'ISDN': 20,
  'RT': 21,
  'NSAP': 22,
  'NSAP_PTR': 23,
  'SIG': 24,
  'KEY': 25,
  'PX': 26,
  'GPOS': 27,
  'AAAA': 28,
  'LOC': 29,
  'NXT': 30,
  'EID': 31,
  'NIMLOC': 32,
  'SRV': 33,
  'ATMA': 34,
  'NAPTR': 35,
  'KX': 36,
  'CERT': 37,
  'A6': 38,
  'DNAME': 39,
  'SINK': 40,
  'OPT': 41,
  'APL': 42,
  'DS': 43,
  'SSHFP': 44,
  'IPSECKEY': 45,
  'RRSIG': 46,
  'NSEC': 47,
  'DNSKEY': 48,
  'DHCID': 49,
  'NSEC3': 50,
  'NSEC3PARAM': 51,
  'TLSA': 52,
  'SMIMEA': 53,
  'HIP': 55,
  'NINFO': 56,
  'RKEY': 57,
  'TALINK': 58,
  'CDS': 59,
  'CDNSKEY': 60,
  'OPENPGPKEY': 61,
  'CSYNC': 62,
  'ZONEMD': 63,
  'SVCB': 64,
  'HTTPS': 65,
  'NID': 104,
  'L32': 105,
  'L64': 106,
  'LP': 107,
  'EUI48': 108,
  'EUI64': 109,
  'TKEY': 249,
  'TSIG': 250,
  'IXFR': 251,
  'AXFR': 252,
  'MAILB': 253,
  'MAILA': 254,
  'ANY': 255,
  'URI': 256,
  'CAA': 257,
  'TA': 32768,
  'DLV': 32769,
};

/// RCODEs (including EDNS extended). Note BADVERS == BADSIG == 16.
const Map<String, int> rcodeToCode = {
  'NOERROR': 0,
  'FORMERR': 1,
  'SERVFAIL': 2,
  'NXDOMAIN': 3,
  'NOTIMP': 4,
  'REFUSED': 5,
  'YXDOMAIN': 6,
  'YXRRSET': 7,
  'NXRRSET': 8,
  'NOTAUTH': 9,
  'NOTZONE': 10,
  'DSOTYPENI': 11,
  'RCODE_12': 12,
  'RCODE_13': 13,
  'RCODE_14': 14,
  'RCODE_15': 15,
  'BADVERS': 16,
  'BADSIG': 16,
  'BADKEY': 17,
  'BADTIME': 18,
  'BADMODE': 19,
  'BADNAME': 20,
  'BADALG': 21,
  'BADTRUNC': 22,
  'BADCOOKIE': 23,
};

/// OPCODEs
const Map<String, int> opcodeToCode = {
  'QUERY': 0,
  'IQUERY': 1,
  'STATUS': 2,
  'OPCODE_3': 3,
  'NOTIFY': 4,
  'UPDATE': 5,
  'DSO': 6,
  'OPCODE_7': 7,
  'OPCODE_8': 8,
  'OPCODE_9': 9,
  'OPCODE_10': 10,
  'OPCODE_11': 11,
  'OPCODE_12': 12,
  'OPCODE_13': 13,
  'OPCODE_14': 14,
  'OPCODE_15': 15,
};

/// Classes
const Map<String, int> classToCode = {
  'IN': 1,
  'CS': 2,
  'CH': 3,
  'HS': 4,
  'NONE': 254,
  'ANY': 255,
};

/// EDNS Option Codes (per IANA)
class EdnsOpt {
  static const int LLQ = 1;
  static const int UL = 2;
  static const int NSID = 3;
  static const int DAU = 5;
  static const int DHU = 6;
  static const int N3U = 7;
  static const int ECS = 8;
  static const int EXPIRE = 9;
  static const int COOKIE = 10;
  static const int KEEPALIVE = 11;
  static const int PADDING = 12;
  static const int CHAIN = 13;
  static const int KEYTAG = 14;
  static const int EDE = 15;
}

/// SVCB/HTTPS SvcParamKeys (RFC 9460)
class SvcParamKeys {
  static const int mandatory = 0;
  static const int alpn = 1;
  static const int noDefaultAlpn = 2;
  static const int port = 3;
  static const int ipv4hint = 4;
  static const int ech = 5;
  static const int ipv6hint = 6;
  static const int dohpath = 7;
  static const int ohttp = 8;
  static const int tlsSupportedGroups = 9;
}

final Map<int, String> codeToType = _invert(typeToCode);
final Map<int, String> codeToRcode = _invert(rcodeToCode);
final Map<int, String> codeToOpcode = _invert(opcodeToCode);
final Map<int, String> codeToClass = _invert(classToCode);
