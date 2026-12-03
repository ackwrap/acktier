import 'dart:convert';

import 'center.dart';

typedef ParsedJoinInput = ({
  String? serverUrl,
  String? authKey,
  String? trustJson,
  bool hasBundledTrust,
});

extension JoinInputFields on ParsedJoinInput {
  bool get isEmpty => serverUrl == null && authKey == null && trustJson == null;
}

const ParsedJoinInput _emptyJoinInput = (
  serverUrl: null,
  authKey: null,
  trustJson: null,
  hasBundledTrust: false,
);

/// Formats a readable short fingerprint for a nodeKey or Ed25519 hex public key.
String shortKeyFingerprint(String? raw) {
  if (raw == null) return '—';
  final trimmed = raw.trim();
  if (trimmed.isEmpty) return '—';
  final body = trimmed.startsWith('nodekey:')
      ? trimmed.substring('nodekey:'.length)
      : trimmed;
  if (body.length <= 16) return trimmed;
  final prefix = trimmed.startsWith('nodekey:') ? 'nodekey:' : '';
  return '$prefix${body.substring(0, 8)}…${body.substring(body.length - 8)}';
}

/// Formats hex key material in 4-character blocks for visual side-by-side verification.
String groupedKeyBlocks(String raw) {
  final trimmed = raw.trim();
  final body = trimmed.startsWith('nodekey:')
      ? trimmed.substring('nodekey:'.length)
      : trimmed;
  final groups = <String>[];
  for (var i = 0; i < body.length; i += 4) {
    final end = i + 4 > body.length ? body.length : i + 4;
    groups.add(body.substring(i, end));
  }
  return groups.join(' ');
}

bool hasEmbeddedTrustSuffix(String code) => code.trim().contains('.trust1.');

/// Packages server URL, enrollment code, and optional public trust.json into a
/// single copy-pasteable client invite JSON string.
String formatClientInvite({
  required String serverUrl,
  required String authKey,
  String? trustJson,
}) {
  Object? parsedTrust;
  if (trustJson != null && trustJson.trim().isNotEmpty) {
    try {
      parsedTrust = jsonDecode(trustJson);
    } on FormatException {
      parsedTrust = null;
    }
  }
  final map = <String, dynamic>{
    'acktierInvite': 1,
    'serverUrl': serverUrl.trim(),
    'authKey': authKey.trim(),
    if (parsedTrust is Map) 'trust': parsedTrust,
  };
  return const JsonEncoder.withIndent('  ').convert(map);
}

/// Parses clipboard or pasted text from an AckTier invite bundle, CLI join command,
/// enrollment code, trust.json document, or server URL.
ParsedJoinInput parseSmartJoinInput(String raw) {
  final text = raw.trim();
  if (text.isEmpty) return _emptyJoinInput;

  // 1. JSON invite bundle or standalone trust.json
  if (text.startsWith('{')) {
    try {
      final decoded = jsonDecode(text);
      if (decoded is! Json) return _emptyJoinInput;
      if (decoded.containsKey('acktierInvite') ||
          decoded.containsKey('authKey') ||
          decoded.containsKey('serverUrl')) {
        final version = decoded['acktierInvite'];
        final server = decoded['serverUrl'];
        final authKey = decoded['authKey'];
        final trust = decoded['trust'];
        if ((version != null && version != 1) ||
            (server != null && server is! String) ||
            (authKey != null && authKey is! String) ||
            (trust != null && !_looksLikeTrust(trust))) {
          return _emptyJoinInput;
        }
        final url = server is String && server.trim().isNotEmpty
            ? centerOrigin(server).toString()
            : null;
        final key = authKey is String && authKey.trim().isNotEmpty
            ? authKey.trim()
            : null;
        return (
          serverUrl: url,
          authKey: key,
          trustJson: trust == null ? null : jsonEncode(trust),
          hasBundledTrust:
              trust != null || (key != null && hasEmbeddedTrustSuffix(key)),
        );
      }
      if (_looksLikeTrust(decoded)) {
        return (
          serverUrl: null,
          authKey: null,
          trustJson: jsonEncode(decoded),
          hasBundledTrust: false,
        );
      }
    } on FormatException {
      return _emptyJoinInput;
    } on AppFailure {
      return _emptyJoinInput;
    }
    return _emptyJoinInput;
  }

  // 2. CLI command line, e.g. acktierd up --server "https://..." --auth-key "ackkey-..."
  String? url;
  String? key;
  final serverMatch = RegExp(
    r'''(?:--server|-server)(?:=|\s+)(?:"([^"]+)"|'([^']+)'|(\S+))''',
  ).firstMatch(text);
  if (serverMatch != null) {
    url = (serverMatch.group(1) ?? serverMatch.group(2) ?? serverMatch.group(3))
        ?.trim();
  }
  final keyMatch = RegExp(
    r'''(?:--auth-key|-auth-key)(?:=|\s+)(?:"([^"]+)"|'([^']+)'|(\S+))''',
  ).firstMatch(text);
  if (keyMatch != null) {
    key = (keyMatch.group(1) ?? keyMatch.group(2) ?? keyMatch.group(3))?.trim();
  }

  // Fallback token extraction
  if (key == null) {
    final tokenMatch = RegExp(r'ackkey-[A-Za-z0-9._-]+').firstMatch(text);
    if (tokenMatch != null) key = tokenMatch.group(0);
  }
  if (url == null) {
    final urlMatch = RegExp(
      r'https?://[^\s"'
      "'"
      r']+',
    ).firstMatch(text);
    if (urlMatch != null) url = urlMatch.group(0);
  }

  if (url != null || key != null) {
    return (
      serverUrl: url,
      authKey: key,
      trustJson: null,
      hasBundledTrust: key != null && hasEmbeddedTrustSuffix(key),
    );
  }

  // 3. Raw single-line enrollment secret
  if (!text.contains('\n') && !text.contains(' ')) {
    return (
      serverUrl: null,
      authKey: text,
      trustJson: null,
      hasBundledTrust: hasEmbeddedTrustSuffix(text),
    );
  }

  return _emptyJoinInput;
}

bool _looksLikeTrust(Object? value) =>
    value is Json &&
    value['publicKey'] is String &&
    (value['publicKey'] as String).trim().isNotEmpty &&
    value['minimumVersion'] is int &&
    (value['minimumVersion'] as int) > 0;
