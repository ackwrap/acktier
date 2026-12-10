import 'dart:convert';
import 'dart:io';

import 'center.dart';
import 'desktop_node_config.dart';
import 'local_node.dart';

/// Preferences for the current desktop user, separate from daemon enrollment
/// and signer state. The desktop instance lock serializes app writers.
class DesktopSettings {
  DesktopSettings({File? file})
    : _file =
          file ??
          File.fromUri(
            File(desktopDaemonStatePath()).parent.uri
                .resolve('desktop-settings.json'),
          );

  final File _file;

  bool get automaticUpdates => _read()['automaticUpdateChecks'] != false;

  void saveAutomaticUpdates(bool enabled) =>
      _write({..._read(), 'automaticUpdateChecks': enabled});

  Json? get lastReleaseCheck => switch (_read()['lastReleaseCheck']) {
    final Json value => value,
    _ => null,
  };

  void saveReleaseCheck(Json result) =>
      _write({..._read(), 'lastReleaseCheck': result});

  String? get language => switch (_read()['language']) {
    'en' => 'en',
    'zh' => 'zh',
    _ => null,
  };

  void saveLanguage(String? language) {
    final settings = _read();
    if (language == null) {
      settings.remove('language');
    } else {
      settings['language'] = language;
    }
    _write(settings);
  }

  String? get themeMode => switch (_read()['themeMode']) {
    'light' => 'light',
    'dark' => 'dark',
    'system' => 'system',
    _ => null,
  };

  void saveThemeMode(String? mode) {
    final settings = _read();
    if (mode == null || mode == 'system') {
      settings.remove('themeMode');
    } else {
      settings['themeMode'] = mode;
    }
    _write(settings);
  }

  TrustedNodeIdentity? detectTrustedNode({String? explicitDir}) {
    final stored = _read()['trustedNode'];
    final connection = stored is Json ? stored : const <String, dynamic>{};
    final directory = connection['directory'];
    final identity = detectLocalTrustedNode(
      explicitDir: explicitDir ?? (directory is String ? directory : null),
    );
    final center = connection['centerUrl'];
    if (identity == null ||
        identity.directory != directory ||
        identity.publicKey == null ||
        identity.publicKey != connection['publicKey'] ||
        center is! String) {
      return identity;
    }
    try {
      final executable = connection['daemonExecutable'];
      return identity.withConnection(
        centerOrigin(center),
        executable: executable is String ? executable : null,
      );
    } on AppFailure {
      return identity;
    }
  }

  void saveTrustedNode(TrustedNodeIdentity identity) => _write({
    ..._read(),
    'trustedNode': {
      'directory': identity.directory,
      'publicKey': identity.publicKey,
      'centerUrl': identity.centerUrl,
      'daemonExecutable': ?identity.daemonExecutable,
    },
  });

  void clearTrustedNode() {
    final settings = _read();
    if (settings.remove('trustedNode') != null) _write(settings);
  }

  DesktopNodeConfig get nodeConfig =>
      savedNodeConfig ?? const DesktopNodeConfig();

  DesktopNodeConfig? get savedNodeConfig {
    final raw = _read()['nodeConfig'];
    if (raw is! Json) return null;
    // Earlier versions mirrored daemon-owned protection flags here.
    raw.remove('blockDirectBypass');
    raw.remove('exitNoFallback');
    return DesktopNodeConfig.fromJson(raw);
  }

  void saveNodeConfig(DesktopNodeConfig config) => _write({
    ..._read(),
    'nodeConfig': config.toJson(includeExitProtection: false),
  });

  Json _read() {
    try {
      if (!_file.existsSync() || _file.lengthSync() > 65536) return {};
      final value = jsonDecode(_file.readAsStringSync());
      return value is Json ? value : {};
    } on IOException {
      return {};
    } on FormatException {
      return {};
    }
  }

  void _write(Json value) {
    final parent = _file.parent..createSync(recursive: true);
    final staging = parent.createTempSync('.desktop-settings-');
    try {
      File.fromUri(staging.uri.resolve('settings.json'))
        ..writeAsStringSync(jsonEncode(value), flush: true)
        ..renameSync(_file.path);
    } finally {
      staging.deleteSync(recursive: true);
    }
  }
}
