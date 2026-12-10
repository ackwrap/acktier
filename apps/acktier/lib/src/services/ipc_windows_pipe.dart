import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'ipc_http_wire.dart';

const int _genericRead = 0x80000000;
const int _genericWrite = 0x40000000;
const int _openExisting = 3;
const int _securitySqosPresent = 0x00100000;
const int _securityIdentification = 0x00010000;
const int _invalidHandleValue = -1;
const int _lptrZeroInit = 0x0040;
const int _snapshotProcesses = 0x00000002;
const int _maxExecutableName = 260;

final class _ProcessEntry32 extends Struct {
  @Uint32()
  external int size;

  @Uint32()
  external int usageCount;

  @Uint32()
  external int processId;

  @UintPtr()
  external int defaultHeapId;

  @Uint32()
  external int moduleId;

  @Uint32()
  external int threadCount;

  @Uint32()
  external int parentProcessId;

  @Int32()
  external int basePriority;

  @Uint32()
  external int flags;

  @Array(_maxExecutableName)
  external Array<Uint16> executableName;
}

class UnverifiedPipeServer implements Exception {
  const UnverifiedPipeServer();
}

typedef _LocalAllocNative = Pointer<Void> Function(
  Uint32 uFlags,
  IntPtr uBytes,
);
typedef _LocalAllocDart = Pointer<Void> Function(int uFlags, int uBytes);

typedef _LocalFreeNative = Pointer<Void> Function(Pointer<Void> hMem);
typedef _LocalFreeDart = Pointer<Void> Function(Pointer<Void> hMem);

typedef _CreateFileWNative = IntPtr Function(
  Pointer<Uint16> lpFileName,
  Uint32 dwDesiredAccess,
  Uint32 dwShareMode,
  Pointer<Void> lpSecurityAttributes,
  Uint32 dwCreationDisposition,
  Uint32 dwFlagsAndAttributes,
  IntPtr hTemplateFile,
);
typedef _CreateFileWDart = int Function(
  Pointer<Uint16> lpFileName,
  int dwDesiredAccess,
  int dwShareMode,
  Pointer<Void> lpSecurityAttributes,
  int dwCreationDisposition,
  int dwFlagsAndAttributes,
  int hTemplateFile,
);

typedef _WaitNamedPipeWNative = Int32 Function(
  Pointer<Uint16> lpNamedPipeName,
  Uint32 nTimeOut,
);
typedef _WaitNamedPipeWDart = int Function(
  Pointer<Uint16> lpNamedPipeName,
  int nTimeOut,
);

typedef _WriteFileNative = Int32 Function(
  IntPtr hFile,
  Pointer<Uint8> lpBuffer,
  Uint32 nNumberOfBytesToWrite,
  Pointer<Uint32> lpNumberOfBytesWritten,
  Pointer<Void> lpOverlapped,
);
typedef _WriteFileDart = int Function(
  int hFile,
  Pointer<Uint8> lpBuffer,
  int nNumberOfBytesToWrite,
  Pointer<Uint32> lpNumberOfBytesWritten,
  Pointer<Void> lpOverlapped,
);

typedef _ReadFileNative = Int32 Function(
  IntPtr hFile,
  Pointer<Uint8> lpBuffer,
  Uint32 nNumberOfBytesToRead,
  Pointer<Uint32> lpNumberOfBytesRead,
  Pointer<Void> lpOverlapped,
);
typedef _ReadFileDart = int Function(
  int hFile,
  Pointer<Uint8> lpBuffer,
  int nNumberOfBytesToRead,
  Pointer<Uint32> lpNumberOfBytesRead,
  Pointer<Void> lpOverlapped,
);

typedef _PeekNamedPipeNative = Int32 Function(
  IntPtr hNamedPipe,
  Pointer<Void> lpBuffer,
  Uint32 nBufferSize,
  Pointer<Uint32> lpBytesRead,
  Pointer<Uint32> lpTotalBytesAvail,
  Pointer<Uint32> lpBytesLeftThisMessage,
);
typedef _PeekNamedPipeDart = int Function(
  int hNamedPipe,
  Pointer<Void> lpBuffer,
  int nBufferSize,
  Pointer<Uint32> lpBytesRead,
  Pointer<Uint32> lpTotalBytesAvail,
  Pointer<Uint32> lpBytesLeftThisMessage,
);

typedef _CloseHandleNative = Int32 Function(IntPtr hObject);
typedef _CloseHandleDart = int Function(int hObject);

typedef _GetLastErrorNative = Uint32 Function();
typedef _GetLastErrorDart = int Function();

class _Kernel32 {
  _Kernel32() : _lib = DynamicLibrary.open('kernel32.dll');

  final DynamicLibrary _lib;

  late final _LocalAllocDart localAlloc = _lib
      .lookupFunction<_LocalAllocNative, _LocalAllocDart>('LocalAlloc');
  late final _LocalFreeDart localFree = _lib
      .lookupFunction<_LocalFreeNative, _LocalFreeDart>('LocalFree');
  late final _CreateFileWDart createFileW = _lib
      .lookupFunction<_CreateFileWNative, _CreateFileWDart>('CreateFileW');
  late final _WaitNamedPipeWDart waitNamedPipeW = _lib
      .lookupFunction<_WaitNamedPipeWNative, _WaitNamedPipeWDart>(
        'WaitNamedPipeW',
      );
  late final _WriteFileDart writeFile = _lib
      .lookupFunction<_WriteFileNative, _WriteFileDart>('WriteFile');
  late final _ReadFileDart readFile = _lib
      .lookupFunction<_ReadFileNative, _ReadFileDart>('ReadFile');
  late final _PeekNamedPipeDart peekNamedPipe = _lib
      .lookupFunction<_PeekNamedPipeNative, _PeekNamedPipeDart>(
        'PeekNamedPipe',
      );
  late final _CloseHandleDart closeHandle = _lib
      .lookupFunction<_CloseHandleNative, _CloseHandleDart>('CloseHandle');
  late final _GetLastErrorDart getLastError = _lib
      .lookupFunction<_GetLastErrorNative, _GetLastErrorDart>('GetLastError');
  late final _getNamedPipeServerProcessId = _lib
      .lookupFunction<
        Int32 Function(IntPtr, Pointer<Uint32>),
        int Function(int, Pointer<Uint32>)
      >('GetNamedPipeServerProcessId');
  late final _createToolhelp32Snapshot = _lib
      .lookupFunction<IntPtr Function(Uint32, Uint32), int Function(int, int)>(
        'CreateToolhelp32Snapshot',
      );
  late final _process32First = _lib
      .lookupFunction<
        Int32 Function(IntPtr, Pointer<_ProcessEntry32>),
        int Function(int, Pointer<_ProcessEntry32>)
      >('Process32FirstW');
  late final _process32Next = _lib
      .lookupFunction<
        Int32 Function(IntPtr, Pointer<_ProcessEntry32>),
        int Function(int, Pointer<_ProcessEntry32>)
      >('Process32NextW');

  Pointer<Uint16> allocUtf16(String text) {
    final units = text.codeUnits;
    final ptr = localAlloc(
      _lptrZeroInit,
      (units.length + 1) * 2,
    ).cast<Uint16>();
    final view = ptr.asTypedList(units.length + 1);
    view.setAll(0, units);
    view[units.length] = 0;
    return ptr;
  }

  int openPipeClient(
    String pipePath,
    String? daemonExecutable,
    int? servicePid,
  ) {
    final pathPtr = allocUtf16(pipePath);
    try {
      for (var attempt = 0; attempt < 6; attempt++) {
        final handle = createFileW(
          pathPtr,
          _genericRead | _genericWrite,
          0,
          nullptr,
          _openExisting,
          _securitySqosPresent | _securityIdentification,
          0,
        );
        if (handle != _invalidHandleValue) {
          try {
            _verifyPipeServer(handle, daemonExecutable, servicePid);
            return handle;
          } catch (_) {
            closeHandle(handle);
            rethrow;
          }
        }
        // WaitNamedPipeW returns 0 immediately when the named pipe does not exist,
        // and non-zero when an instance exists and is ready for connection.
        final ready = waitNamedPipeW(pathPtr, 80);
        if (ready == 0) {
          throw SocketException('Named pipe $pipePath unavailable');
        }
      }
      throw SocketException('Named pipe $pipePath busy');
    } finally {
      localFree(pathPtr.cast());
    }
  }

  void _verifyPipeServer(
    int handle,
    String? daemonExecutable,
    int? servicePid,
  ) {
    final pid = localAlloc(_lptrZeroInit, sizeOf<Uint32>()).cast<Uint32>();
    if (pid == nullptr) throw const UnverifiedPipeServer();
    try {
      if (_getNamedPipeServerProcessId(handle, pid) == 0) {
        throw const UnverifiedPipeServer();
      }
      if (servicePid != null && pid.value != servicePid) {
        throw const UnverifiedPipeServer();
      }
      final actual = _processExecutableName(pid.value);
      final configured = daemonExecutable
          ?.split(RegExp(r'[/\\]'))
          .last
          .toLowerCase();
      if (actual != 'acktierd.exe' &&
          (actual == null || actual != configured)) {
        throw const UnverifiedPipeServer();
      }
    } finally {
      localFree(pid.cast());
    }
  }

  String? _processExecutableName(int pid) {
    // Enumerating process names also works for an acktierd running as LocalSystem.
    final snapshot = _createToolhelp32Snapshot(_snapshotProcesses, 0);
    if (snapshot == _invalidHandleValue) return null;
    final entry = localAlloc(
      _lptrZeroInit,
      sizeOf<_ProcessEntry32>(),
    ).cast<_ProcessEntry32>();
    try {
      if (entry == nullptr) return null;
      entry.ref.size = sizeOf<_ProcessEntry32>();
      for (
        var found = _process32First(snapshot, entry);
        found != 0;
        found = _process32Next(snapshot, entry)
      ) {
        if (entry.ref.processId != pid) continue;
        final name = entry.ref.executableName;
        final units = <int>[];
        for (var i = 0; i < _maxExecutableName && name[i] != 0; i++) {
          units.add(name[i]);
        }
        return String.fromCharCodes(units).toLowerCase();
      }
      return null;
    } finally {
      localFree(entry.cast());
      closeHandle(snapshot);
    }
  }

  void writeAll(int handle, Uint8List bytes) {
    if (bytes.isEmpty) return;
    final bufPtr = localAlloc(_lptrZeroInit, bytes.length).cast<Uint8>();
    final writtenPtr = localAlloc(_lptrZeroInit, 4).cast<Uint32>();
    try {
      bufPtr.asTypedList(bytes.length).setAll(0, bytes);
      var offset = 0;
      while (offset < bytes.length) {
        final ok = writeFile(
          handle,
          bufPtr + offset,
          bytes.length - offset,
          writtenPtr,
          nullptr,
        );
        if (ok == 0) {
          throw const SocketException('Named pipe write failed');
        }
        final n = writtenPtr.value;
        if (n <= 0) break;
        offset += n;
      }
    } finally {
      localFree(writtenPtr.cast());
      localFree(bufPtr.cast());
    }
  }
}

/// Executes a single HTTP/1.1 request over a Windows Named Pipe in a short-lived worker Isolate.
Future<IpcHttpResponse> sendWindowsPipeRequest({
  required String pipePath,
  required Uint8List requestBytes,
  String? daemonExecutable,
  int? servicePid,
  Duration timeout = const Duration(seconds: 15),
}) async {
  final rawResponse = await Isolate.run<Uint8List>(() {
    final k32 = _Kernel32();
    final handle = k32.openPipeClient(pipePath, daemonExecutable, servicePid);
    const chunkCap = 32 * 1024;
    final readBuf = k32.localAlloc(_lptrZeroInit, chunkCap).cast<Uint8>();
    final readCount = k32.localAlloc(_lptrZeroInit, 4).cast<Uint32>();
    try {
      k32.writeAll(handle, requestBytes);
      final out = BytesBuilder(copy: false);
      while (true) {
        final ok = k32.readFile(handle, readBuf, chunkCap, readCount, nullptr);
        final n = readCount.value;
        if (n > 0) {
          out.add(Uint8List.fromList(readBuf.asTypedList(n)));
          if (out.length > 8 * 1024 * 1024) {
            throw const SocketException('IPC response exceeded 8 MiB limit');
          }
          if (isCompleteIpcHttpResponse(out.toBytes())) {
            break;
          }
        }
        if (ok == 0) {
          if (out.length > 0) break;
          throw const SocketException('Named pipe closed before response');
        }
        if (n == 0) break;
      }
      return out.takeBytes();
    } finally {
      k32.localFree(readCount.cast());
      k32.localFree(readBuf.cast());
      k32.closeHandle(handle);
    }
  }).timeout(timeout);

  return decodeIpcHttpResponse(rawResponse);
}

/// Opens a persistent non-blocking NDJSON stream (`GET /local/v1/watch`) over a Windows Named Pipe.
Stream<String> watchWindowsPipeNdjson({
  required String pipePath,
  required Uint8List requestBytes,
  String? daemonExecutable,
  int? servicePid,
}) {
  late final StreamController<String> controller;
  ReceivePort? receivePort;
  SendPort? workerControlPort;
  Isolate? workerIsolate;
  final decoder = IpcHttpNdjsonStreamDecoder();
  StreamSubscription<String>? decodedSub;

  Future<void> cleanup() async {
    workerControlPort?.send('cancel');
    workerControlPort = null;
    await decodedSub?.cancel();
    decodedSub = null;
    decoder.close();
    receivePort?.close();
    receivePort = null;
    Future<void>.delayed(const Duration(milliseconds: 120), () {
      workerIsolate?.kill(priority: Isolate.immediate);
      workerIsolate = null;
    });
  }

  controller = StreamController<String>(
    onListen: () async {
      decodedSub = decoder.lines.listen(
        (line) {
          if (!controller.isClosed) controller.add(line);
        },
        onError: (Object err, StackTrace st) {
          if (!controller.isClosed) controller.addError(err, st);
          unawaited(cleanup().then((_) => controller.close()));
        },
        onDone: () {
          if (!controller.isClosed) unawaited(controller.close());
        },
      );

      final rp = ReceivePort();
      receivePort = rp;
      rp.listen((message) {
        if (message is SendPort) {
          workerControlPort = message;
        } else if (message is Uint8List) {
          decoder.addChunk(message);
        } else if (message == 'eof') {
          decoder.close();
          unawaited(cleanup().then((_) => controller.close()));
        } else if (message is UnverifiedPipeServer) {
          if (!controller.isClosed) controller.addError(message);
          unawaited(cleanup().then((_) => controller.close()));
        } else if (message is List &&
            message.length == 2 &&
            message[0] == 'err') {
          if (!controller.isClosed) {
            controller.addError(SocketException('${message[1]}'));
          }
          unawaited(cleanup().then((_) => controller.close()));
        }
      });

      try {
        workerIsolate = await Isolate.spawn<_PipeWatchArgs>(
          _pipeWatchWorker,
          _PipeWatchArgs(
            rp.sendPort,
            pipePath,
            requestBytes,
            daemonExecutable,
            servicePid,
          ),
        );
      } catch (e, st) {
        if (!controller.isClosed) controller.addError(e, st);
        await cleanup();
        if (!controller.isClosed) await controller.close();
      }
    },
    onCancel: cleanup,
  );

  return controller.stream;
}

class _PipeWatchArgs {
  const _PipeWatchArgs(
    this.replyPort,
    this.pipePath,
    this.requestBytes,
    this.daemonExecutable,
    this.servicePid,
  );
  final SendPort replyPort;
  final String pipePath;
  final Uint8List requestBytes;
  final String? daemonExecutable;
  final int? servicePid;
}

Future<void> _pipeWatchWorker(_PipeWatchArgs args) async {
  final controlPort = ReceivePort();
  args.replyPort.send(controlPort.sendPort);

  var cancelled = false;
  controlPort.listen((msg) {
    if (msg == 'cancel') {
      cancelled = true;
      controlPort.close();
    }
  });

  final k32 = _Kernel32();
  int handle = _invalidHandleValue;
  const bufCap = 32 * 1024;
  final readBuf = k32.localAlloc(_lptrZeroInit, bufCap).cast<Uint8>();
  final availPtr = k32.localAlloc(_lptrZeroInit, 4).cast<Uint32>();
  final readPtr = k32.localAlloc(_lptrZeroInit, 4).cast<Uint32>();

  try {
    handle = k32.openPipeClient(
      args.pipePath,
      args.daemonExecutable,
      args.servicePid,
    );
    k32.writeAll(handle, args.requestBytes);

    while (!cancelled) {
      availPtr.value = 0;
      final peekOk = k32.peekNamedPipe(
        handle,
        nullptr,
        0,
        nullptr,
        availPtr,
        nullptr,
      );
      if (peekOk == 0) {
        args.replyPort.send('eof');
        break;
      }

      final avail = availPtr.value;
      if (avail > 0) {
        final toRead = avail < bufCap ? avail : bufCap;
        final ok = k32.readFile(handle, readBuf, toRead, readPtr, nullptr);
        final n = readPtr.value;
        if (n > 0) {
          args.replyPort.send(Uint8List.fromList(readBuf.asTypedList(n)));
        }
        if (ok == 0) {
          args.replyPort.send('eof');
          break;
        }
      } else {
        await Future<void>.delayed(const Duration(milliseconds: 40));
      }
    }
  } catch (e) {
    if (!cancelled) {
      args.replyPort.send(e is UnverifiedPipeServer ? e : ['err', '$e']);
    }
  } finally {
    k32.localFree(readPtr.cast());
    k32.localFree(availPtr.cast());
    k32.localFree(readBuf.cast());
    if (handle != _invalidHandleValue) {
      k32.closeHandle(handle);
    }
    controlPort.close();
  }
}
