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
    try {
      await _watch.cancel();
    } finally {
      // Closing releases the kernel lock. Keep the lock file so every process
      // continues to contend on the same file, including during shutdown.
      await _lock.close();
    }
  }
}
