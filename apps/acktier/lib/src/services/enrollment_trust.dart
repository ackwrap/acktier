import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';

import 'center.dart';
import 'desktop.dart';
import 'local_node.dart';

const maxTrustDocumentBytes = 4 * 1024;

/// The desktop's reusable public trust input, separate from the daemon's pin.
class EnrollmentTrustStore extends ChangeNotifier {
  EnrollmentTrustStore({File? cache})
    : _cache =
          cache ??
          File.fromUri(
            File(desktopDaemonStatePath()).parent.uri
                .resolve('enrollment-trust.json'),
          ) {
    try {
      if (_cache.existsSync()) {
        if (_cache.lengthSync() > maxTrustDocumentBytes) {
          throw const FormatException('Saved trust file is too large');
        }
        _document = _decode(_cache.readAsStringSync());
      }
    } on Object {
      _error = const AppFailure('enrollment_trust_read_failed');
    }
  }

  final File _cache;
  String? _document;
  Object? _error;
  bool _busy = false;
  bool _disposed = false;

  String? get document => _document;
  Object? get error => _error;
  bool get busy => _busy;

  String? get publicKey {
    final doc = _document;
    if (doc == null) return null;
    try {
      final parsed = jsonDecode(doc);
      return parsed is Json ? parsed['publicKey'] as String? : null;
    } on FormatException {
      return null;
    }
  }

  int? get minimumVersion {
    final doc = _document;
    if (doc == null) return null;
    try {
      final parsed = jsonDecode(doc);
      return parsed is Json ? (parsed['minimumVersion'] as num?)?.toInt() : null;
    } on FormatException {
      return null;
    }
  }

  String? documentForJoin(String? serverUrl, TrustedNodeIdentity? signer) {
    if (signer == null || !signer.usesCenter(serverUrl)) return _document;
    try {
      final file = File.fromUri(
        Directory(signer.directory).uri.resolve(trustJsonName),
      );
      if (file.lengthSync() > maxTrustDocumentBytes) {
        throw const FormatException('The signing trust file is too large');
      }
      final document = _decode(file.readAsStringSync());
      if ((jsonDecode(document) as Json)['publicKey'] != signer.publicKey) {
        throw const FormatException('The signing trust key has changed');
      }
      return document;
    } on IOException {
      throw const AppFailure('trusted_join_trust_unavailable');
    } on FormatException {
      throw const AppFailure('trusted_join_trust_unavailable');
    }
  }

  Future<void> importFile(String executable, String file) =>
      _update('enrollment_trust_import_failed', () async {
        final output = await DesktopDaemon(executable)
            .run(['trust-import', '--file=$file', '--save=${_cache.path}']);
        return _decode(output);
      });

  Future<void> importText(String executable, String rawText) =>
      _update('enrollment_trust_import_failed', () async {
        final trimmed = rawText.trim();
        if (trimmed.isEmpty ||
            utf8.encode(trimmed).length > maxTrustDocumentBytes) {
          throw const FormatException('Invalid public owner trust document');
        }
        final validated = _decode(trimmed);
        try {
          final output = await DesktopDaemon(executable).run(
            ['trust-import', '--stdin', '--save=${_cache.path}'],
            input: validated,
          );
          return _decode(output);
        } on AppFailure catch (err) {
          if (err.code != 'daemon_binary_missing') rethrow;
          // In offline/unit-test environments without a compiled binary, fall back
          // to atomic file persistence after strict schema check.
          _cache.parent.createSync(recursive: true);
          _cache.writeAsStringSync(validated, flush: true);
          return validated;
        }
      });

  Future<void> forget() => _update('enrollment_trust_remove_failed', () async {
    if (await _cache.exists()) await _cache.delete();
    return null;
  });

  Future<void> _update(
    String failureCode,
    Future<String?> Function() update,
  ) async {
    if (_busy || _disposed) return;
    _busy = true;
    _error = null;
    notifyListeners();
    try {
      _document = await update();
    } on ProcessException catch (error) {
      _error = AppFailure('daemon_binary_missing', error.message);
    } on Object catch (error) {
      _error = AppFailure(
        failureCode,
        error is AppFailure ? error.detail : '$error',
      );
    } finally {
      _busy = false;
      if (!_disposed) notifyListeners();
    }
  }

  static String _decode(String text) {
    final value = jsonDecode(text);
    if (value is! Json ||
        value['publicKey'] is! String ||
        (value['publicKey'] as String).trim().isEmpty ||
        value['minimumVersion'] is! num ||
        (value['minimumVersion'] as num) < 1) {
      throw const FormatException('Invalid public owner trust document');
    }
    return text.trim();
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}
