import 'dart:async';
import 'dart:io';

/// Holds an OS file lock for the life of the desktop app. The activation file
/// contains no credentials or arguments; a write asks the owner to show itself.
final class DesktopInstance {
  DesktopInstance._(
    this._lock,
    Directory directory,
    this._activation,
    this._show,
  ) {
    _watch = directory
        .watch(events: FileSystemEvent.create | FileSystemEvent.modify)
        .listen(
          _onEvent,
          onError: (Object error) {
            stderr.writeln('AckTier desktop activation watch: $error');
          },
        );
  }

  final RandomAccessFile _lock;
  final File _activation;
  final void Function() _show;
  late final StreamSubscription<FileSystemEvent> _watch;
  Timer? _installedUpdateCheck;

  /// A package manager cannot relaunch a desktop in the correct user session.
  /// The running app hands over its instance lock after installation completes.
  void watchLinuxPackageUpgrade(List<String> arguments) {
    const executable = '/usr/lib/acktier-desktop/acktier_app';
    if (!Platform.isLinux || Platform.resolvedExecutable != executable) return;
    const marker = '/usr/lib/acktier-desktop/.install-complete';
    _installedUpdateCheck = Timer.periodic(const Duration(seconds: 3), (timer) async {
      try {
        if (Link('/proc/self/exe').targetSync() != '$executable (deleted)') return;
        final binary = FileStat.statSync(executable);
        final installed = FileStat.statSync(marker);
        if (binary.type != FileSystemEntityType.file ||
            installed.type != FileSystemEntityType.file ||
            installed.modified.isBefore(binary.changed)) {
          return;
        }
        timer.cancel();
        await close();
        await Process.start(executable, arguments, mode: ProcessStartMode.detached);
        exit(0);
      } on FileSystemException catch (error) {
        stderr.writeln('Could not check the installed AckTier desktop: $error');
      } on ProcessException catch (error) {
        stderr.writeln('Could not reopen the installed AckTier desktop: $error');
        exit(1);
      }
    });
  }

  /// Returns null after asking the existing instance to show its window.
  static Future<DesktopInstance?> acquire(
    Directory directory, {
    required void Function() onActivate,
  }) async {
    directory = await directory.absolute.create(recursive: true);
    final lock = await File.fromUri(directory.uri.resolve('instance.lock'))
        .open(mode: FileMode.append);
    final activation = File.fromUri(directory.uri.resolve('activate'));
    try {
      await lock.lock(FileLock.exclusive);
    } on FileSystemException catch (error) {
      await lock.close();
      if (!_isLocked(error)) rethrow;
      await activation.writeAsBytes(const [1], flush: true);
      return null;
    }
    try {
      return DesktopInstance._(lock, directory, activation, onActivate);
    } catch (_) {
      await lock.close();
      rethrow;
    }
  }

  static bool _isLocked(FileSystemException error) {
    final code = error.osError?.errorCode;
    if (Platform.isWindows) return code == 33; // ERROR_LOCK_VIOLATION
    // Non-blocking fcntl can report EACCES or EAGAIN (35 on macOS).
    return code == 13 || code == (Platform.isMacOS ? 35 : 11);
  }

  void _onEvent(FileSystemEvent event) {
    if (event.path == _activation.path) _show();
  }

  Future<void> close() async {
    _installedUpdateCheck?.cancel();
    try {
      await _watch.cancel();
    } finally {
      // Closing releases the kernel lock. Keep the lock file so every process
      // continues to contend on the same file, including during shutdown.
      await _lock.close();
    }
  }
}
