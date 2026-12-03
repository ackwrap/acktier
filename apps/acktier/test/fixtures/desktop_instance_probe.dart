import 'dart:io';

import 'package:acktier_app/src/services/desktop_instance.dart';

Future<void> main(List<String> args) async {
  final instance = await DesktopInstance.acquire(
    Directory(args.single),
    onActivate: () => stdout.writeln('activate'),
  );
  if (instance == null) {
    stdout.writeln('secondary');
    return;
  }
  stdout.writeln('primary');
  await stdin.drain<void>();
  await instance.close();
}
