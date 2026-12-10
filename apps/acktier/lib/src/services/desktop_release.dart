import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

const _repository = '/ackwrap/acktier';
final _stableTag = RegExp(r'^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$');

class DesktopRelease {
  DesktopRelease.fromJson(Map<String, dynamic> data)
    : tag = data['tag_name'] as String,
      assets = {
        for (final asset in data['assets'] as List)
          if (asset is Map && asset['name'] is String) asset['name'] as String,
      } {
    if (data['draft'] != false ||
        data['prerelease'] != false ||
        !_stableTag.hasMatch(tag)) {
      throw const FormatException('Expected a stable AckTier release');
    }
  }

  final String tag;
  final Set<String> assets;

  Map<String, dynamic> toJson() => {
    'tag_name': tag,
    'draft': false,
    'prerelease': false,
    'assets': [
      for (final name in assets)
        if (name.startsWith('acktier-desktop-$tag-')) {'name': name},
    ],
  };

  bool newerThan(String installed) {
    final version = installed.split('+').first;
    final base = _stableTag.firstMatch('v${version.split('-').first}');
    if (base == null) throw const FormatException('Invalid installed version');
    final remote = _stableTag.firstMatch(tag)!;
    for (var i = 1; i <= 3; i++) {
      final diff = int.parse(remote[i]!).compareTo(int.parse(base[i]!));
      if (diff != 0) return diff > 0;
    }
    return version.contains('-');
  }

  Map<String, Uri> downloads(Abi abi) {
    final suffixes = switch (abi) {
      Abi.linuxX64 => [
        'linux-amd64.deb',
        'linux-amd64.rpm',
        'linux-amd64.tar.gz',
      ],
      Abi.windowsX64 => ['windows-amd64.exe', 'windows-amd64.zip'],
      Abi.macosArm64 => ['macos-arm64.pkg', 'macos-arm64.zip'],
      Abi.macosX64 => ['macos-amd64.pkg', 'macos-amd64.zip'],
      _ => <String>[],
    };
    return {
      for (final suffix in suffixes)
        if (assets.contains('acktier-desktop-$tag-$suffix'))
          suffix.substring(suffix.indexOf('.') + 1).toUpperCase(): Uri.https(
            'github.com',
            '$_repository/releases/download/$tag/acktier-desktop-$tag-$suffix',
          ),
    };
  }

  Uri get releasePage =>
      Uri.https('github.com', '$_repository/releases/tag/$tag');
}

Future<DesktopRelease> fetchDesktopRelease() async {
  final client = HttpClient()..userAgent = 'AckTier-desktop/update-check';
  try {
    return await _latest(client).timeout(const Duration(seconds: 12));
  } finally {
    client.close(force: true);
  }
}

Future<DesktopRelease> _latest(HttpClient client) async {
  final request = await client.getUrl(
    Uri.https('api.github.com', '/repos$_repository/releases/latest'),
  );
  request.followRedirects = false;
  request.headers.set(HttpHeaders.acceptHeader, 'application/vnd.github+json');
  final response = await request.close();
  if (response.statusCode != HttpStatus.ok) {
    throw HttpException('Release check returned HTTP ${response.statusCode}');
  }
  final bytes = BytesBuilder(copy: false);
  await for (final chunk in response) {
    if (bytes.length + chunk.length > 1024 * 1024) {
      throw const FormatException('Release response too large');
    }
    bytes.add(chunk);
  }
  return DesktopRelease.fromJson(
    jsonDecode(utf8.decode(bytes.takeBytes())) as Map<String, dynamic>,
  );
}
