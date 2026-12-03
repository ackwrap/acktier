import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'desktop instance activates the lock holder and recovers after a crash',
    () async {
      const deadline = Duration(seconds: 10);
      final directory = await Directory.systemTemp.createTemp(
        'acktier-instance-',
      );
      final processes = <Process>[];
      addTearDown(() async {
        for (final process in processes) {
          process.kill();
          await process.exitCode.timeout(deadline);
        }
        await directory.delete(recursive: true);
      });

      final executable = _dartExecutable();
      Future<Process> start() async {
        final process = await Process.start(executable, [
          'test/fixtures/desktop_instance_probe.dart',
          directory.path,
        ]);
        processes.add(process);
        return process;
      }

      final first = await start();
      final firstStatus = StreamIterator(
        utf8.decoder.bind(first.stdout).transform(const LineSplitter()),
      );
      addTearDown(firstStatus.cancel);
      unawaited(first.stderr.drain<void>());
      expect(await firstStatus.moveNext().timeout(deadline), isTrue);
      expect(firstStatus.current, 'primary');

      final second = await start();
      final secondOutput = utf8.decoder.bind(second.stdout).join();
      final secondError = utf8.decoder.bind(second.stderr).join();
      await second.stdin.close();
      expect(
        await second.exitCode.timeout(deadline),
        0,
        reason: await secondError,
      );
      expect((await secondOutput).trim(), 'secondary');
      expect(await firstStatus.moveNext().timeout(deadline), isTrue);
      expect(firstStatus.current, 'activate');

      expect(first.kill(), isTrue);
      await first.exitCode.timeout(deadline);
      final replacement = await start();
      final replacementOutput = utf8.decoder.bind(replacement.stdout).join();
      final replacementError = utf8.decoder.bind(replacement.stderr).join();
      await replacement.stdin.close();
      expect(
        await replacement.exitCode.timeout(deadline),
        0,
        reason: await replacementError,
      );
      expect((await replacementOutput).trim(), 'primary');
    },
  );
}

String _dartExecutable() {
  final name = Platform.isWindows ? 'dart.exe' : 'dart';
  // The Flutter tester normally lives under the Flutter SDK's engine cache.
  var directory = File(Platform.resolvedExecutable).parent;
  while (directory.parent.path != directory.path) {
    final candidate = File.fromUri(directory.uri.resolve('dart-sdk/bin/$name'));
    if (candidate.existsSync()) return candidate.path;
    directory = directory.parent;
  }
  return name;
}
