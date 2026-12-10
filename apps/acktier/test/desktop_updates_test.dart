import 'dart:async';
import 'dart:ffi';
import 'dart:io';

import 'package:acktier_app/src/services/desktop_release.dart';
import 'package:acktier_app/src/services/desktop_settings.dart';
import 'package:acktier_app/src/ui/cockpit_controls.dart';
import 'package:acktier_app/src/ui/desktop_updates.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

Map<String, dynamic> releaseJson(String tag) => {
  'tag_name': tag,
  'prerelease': false,
  'draft': false,
  'assets': [
    for (final suffix in [
      'linux-amd64.deb',
      'linux-amd64.rpm',
      'macos-arm64.zip',
      'macos-arm64.pkg',
      'windows-amd64.exe',
      'windows-amd64.zip',
    ])
      {
        'name': 'acktier-desktop-$tag-$suffix',
        'browser_download_url': 'https://example.com/untrusted',
      },
    {'name': 'acktier-client-$tag-linux-amd64.tar.gz'},
  ],
};

void main() {
  final release = DesktopRelease.fromJson(releaseJson('v0.10.0'));
  test('compares release versions and lists only matching official assets', () {
    expect(release.newerThan('0.9.12+99'), isTrue);
    expect(release.newerThan('0.10.0-rc.1+9'), isTrue);
    expect(release.newerThan('0.10.0+10'), isFalse);
    expect(release.newerThan('1.0.0'), isFalse);
    expect(release.downloads(Abi.linuxX64).keys, ['DEB', 'RPM']);
    expect(release.downloads(Abi.macosX64), isEmpty);
    expect(release.downloads(Abi.macosArm64).keys, ['PKG', 'ZIP']);
    expect(release.downloads(Abi.windowsX64).keys, ['EXE', 'ZIP']);
    expect(
      release.downloads(Abi.macosArm64)['ZIP'].toString(),
      endsWith('macos-arm64.zip'),
    );
    expect(release.downloads(Abi.windowsX64)['ZIP']!.host, 'github.com');
    for (final flag in ['draft', 'prerelease']) {
      expect(
        () => DesktopRelease.fromJson({...releaseJson('v1.0.0'), flag: true}),
        throwsFormatException,
      );
    }
    expect(
      () => DesktopRelease.fromJson(releaseJson('v1.0.0-rc.1')),
      throwsFormatException,
    );
  });

  late DesktopSettings settings;
  late Directory temp;
  setUp(() {
    temp = Directory.systemTemp.createTempSync('acktier-updates-');
    settings = DesktopSettings(file: File('${temp.path}/settings.json'));
  });
  tearDown(() => temp.deleteSync(recursive: true));

  test('standalone build supplies its desktop version', () {
    final updates = DesktopUpdates(settings: settings, child: const SizedBox());
    expect(updates.version, matches(RegExp(r'^\d+\.\d+\.\d+')));
  });

  Future<void> open(
    WidgetTester tester,
    Future<DesktopRelease> Function() fetch,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: DesktopUpdates(
          settings: settings,
          version: '0.2.6',
          fetch: fetch,
          child: Scaffold(
            body: Builder(
              builder: (context) => AppUpdatePreferences.of(context)!,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
  }

  testWidgets(
    'automatic discovery is cached across restarts; manual check refreshes',
    (tester) async {
      var calls = 0;
      Future<DesktopRelease> fetch() async {
        calls++;
        return release;
      }

      await open(tester, fetch);
      expect(calls, 1);
      expect(find.text('Update available: v0.10.0'), findsOneWidget);
      await tester.tap(find.text('View update'));
      await tester.pumpAndSettle();
      expect(find.text('Installed version: 0.2.6'), findsOneWidget);
      expect(find.text('Release notes'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
      await open(tester, fetch);
      expect(calls, 1);
      await tester.tap(find.text('Check for updates'));
      await tester.pumpAndSettle();
      expect(calls, 2);
      await tester.pump(const Duration(hours: 23));
      expect(calls, 2);
      await tester.pump(const Duration(hours: 1));
      await tester.pumpAndSettle();
      expect(calls, 3);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'turning off during a request ignores its result and persists on restart',
    (tester) async {
      final pending = Completer<DesktopRelease>();
      await open(tester, () => pending.future);
      await tester.tap(find.byType(SwitchListTile));
      await tester.pump();
      pending.complete(release);
      await tester.pumpAndSettle();
      expect(settings.automaticUpdates, isFalse);
      expect(settings.lastReleaseCheck, isNull);
      expect(find.text('Update available: v0.10.0'), findsNothing);
      await tester.pumpWidget(const SizedBox());
      var calls = 0;
      await open(tester, () async {
        if (++calls == 1) throw const SocketException('offline');
        return release;
      });
      expect(calls, 0);
      await tester.tap(find.text('Check for updates'));
      await tester.pumpAndSettle();
      expect(
        find.text('Update check failed. Try again later.'),
        findsOneWidget,
      );
      await tester.tap(find.text('Check for updates'));
      await tester.pumpAndSettle();
      expect(find.text('Update available: v0.10.0'), findsOneWidget);
      expect(settings.automaticUpdates, isFalse);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('expired or corrupt cached release is fetched again', (
    tester,
  ) async {
    for (final cache in [
      {...release.toJson(), 'checkedAt': '2020-01-01T00:00:00Z'},
      {'checkedAt': DateTime.now().toUtc().toIso8601String(), 'tag_name': 10},
    ]) {
      settings.saveReleaseCheck(cache);
      var calls = 0;
      await open(tester, () async {
        calls++;
        return DesktopRelease.fromJson(releaseJson('v0.2.6'));
      });
      expect(calls, 1);
      expect(find.text('Up to date: 0.2.6'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    }
  });
}
