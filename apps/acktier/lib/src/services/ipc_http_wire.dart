import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

/// Raw HTTP/1.1 response decoded from a kernel IPC stream (Named Pipe or Unix Domain Socket).
class IpcHttpResponse {
  const IpcHttpResponse({
    required this.statusCode,
    required this.headers,
    required this.bodyBytes,
  });

  final int statusCode;
  final Map<String, String> headers;
  final Uint8List bodyBytes;

  String get bodyText => utf8.decode(bodyBytes, allowMalformed: true);
}

/// Encodes an HTTP/1.1 request frame suitable for local Named Pipe / Unix Domain Socket transport.
Uint8List encodeIpcHttpRequest({
  required String method,
  required String pathAndQuery,
  Map<String, String>? headers,
  List<int>? bodyBytes,
  bool keepAlive = false,
}) {
  final path = pathAndQuery.startsWith('/') ? pathAndQuery : '/$pathAndQuery';
  final sb = StringBuffer()
    ..write('$method $path HTTP/1.1\r\n')
    ..write('Host: acktier-ipc\r\n')
    ..write('Connection: ${keepAlive ? 'keep-alive' : 'close'}\r\n');

  if (headers != null) {
    headers.forEach((key, value) {
      sb.write('$key: $value\r\n');
    });
  }
  if (bodyBytes != null) {
    sb.write('Content-Length: ${bodyBytes.length}\r\n');
  }
  sb.write('\r\n');

  final headBytes = utf8.encode(sb.toString());
  if (bodyBytes == null || bodyBytes.isEmpty) {
    return Uint8List.fromList(headBytes);
  }
  final out = BytesBuilder(copy: false)
    ..add(headBytes)
    ..add(bodyBytes);
  return out.takeBytes();
}

/// Decodes a complete `Connection: close` HTTP/1.1 response from raw socket bytes.
IpcHttpResponse decodeIpcHttpResponse(Uint8List raw) {
  final headerEnd = _indexOfHeaderEnd(raw);
  if (headerEnd < 0) {
    throw const FormatException('Incomplete HTTP/1.1 IPC response header');
  }
  final headerText = ascii.decode(raw.sublist(0, headerEnd), allowInvalid: true);
  final parsed = _parseStatusAndHeaders(headerText);
  final payload = Uint8List.sublistView(raw, headerEnd + 4);

  final te = parsed.headers['transfer-encoding']?.toLowerCase() ?? '';
  if (te.contains('chunked')) {
    return IpcHttpResponse(
      statusCode: parsed.statusCode,
      headers: parsed.headers,
      bodyBytes: _decodeChunkedBody(payload),
    );
  }
  final clText = parsed.headers['content-length'];
  if (clText != null) {
    final cl = int.tryParse(clText.trim());
    if (cl != null && cl >= 0 && cl <= payload.length) {
      return IpcHttpResponse(
        statusCode: parsed.statusCode,
        headers: parsed.headers,
        bodyBytes: Uint8List.fromList(payload.sublist(0, cl)),
      );
    }
  }
  return IpcHttpResponse(
    statusCode: parsed.statusCode,
    headers: parsed.headers,
    bodyBytes: Uint8List.fromList(payload),
  );
}

/// Reports whether [raw] already contains a complete HTTP/1.1 response (headers + full body)
/// according to `Content-Length` or `Transfer-Encoding: chunked`, allowing IPC callers to
/// finish without waiting for OS pipe teardown.
bool isCompleteIpcHttpResponse(Uint8List raw) {
  final headerEnd = _indexOfHeaderEnd(raw);
  if (headerEnd < 0) return false;
  final headerText = ascii.decode(raw.sublist(0, headerEnd), allowInvalid: true);
  final parsed = _parseStatusAndHeaders(headerText);
  final bodyLen = raw.length - (headerEnd + 4);

  final clText = parsed.headers['content-length'];
  if (clText != null) {
    final cl = int.tryParse(clText.trim());
    if (cl != null && cl >= 0) {
      return bodyLen >= cl;
    }
  }
  final te = parsed.headers['transfer-encoding']?.toLowerCase() ?? '';
  if (te.contains('chunked')) {
    return _hasCompleteChunkedTerminator(
      Uint8List.sublistView(raw, headerEnd + 4),
    );
  }
  return false;
}

bool _hasCompleteChunkedTerminator(Uint8List payload) {
  var offset = 0;
  while (offset < payload.length) {
    final crlf = _indexOfCrlfFrom(payload, offset);
    if (crlf < 0) return false;
    var sizeLine = ascii.decode(
      payload.sublist(offset, crlf),
      allowInvalid: true,
    );
    final semi = sizeLine.indexOf(';');
    if (semi >= 0) sizeLine = sizeLine.substring(0, semi);
    final len = int.tryParse(sizeLine.trim(), radix: 16);
    if (len == null || len < 0) return false;
    if (len == 0) {
      return payload.length >= crlf + 4;
    }
    final next = crlf + 2 + len + 2;
    if (payload.length < next) return false;
    offset = next;
  }
  return false;
}

/// Incremental HTTP/1.1 response stream decoder that strips HTTP headers and
/// `Transfer-Encoding: chunked` framing, yielding UTF-8 NDJSON lines as they arrive.
class IpcHttpNdjsonStreamDecoder {
  final List<int> _buf = <int>[];
  bool _headersParsed = false;
  bool _isChunked = false;
  bool _eof = false;
  int _statusCode = 0;
  Map<String, String> _headers = const {};

  late final StreamController<String> _lineController =
      StreamController<String>(sync: true);
  late final ByteConversionSink _utf8Sink;

  IpcHttpNdjsonStreamDecoder() {
    final lineSink = const LineSplitter().startChunkedConversion(
      _CallbackStringSink((line) {
        final trimmed = line.trim();
        if (trimmed.isNotEmpty && !_lineController.isClosed) {
          _lineController.add(trimmed);
        }
      }),
    );
    _utf8Sink = utf8.decoder.startChunkedConversion(lineSink);
  }

  int get statusCode => _statusCode;
  Map<String, String> get headers => _headers;
  bool get headersParsed => _headersParsed;
  bool get isDone => _eof;
  Stream<String> get lines => _lineController.stream;

  void addChunk(List<int> bytes) {
    if (_eof || bytes.isEmpty) return;
    _buf.addAll(bytes);

    if (!_headersParsed) {
      final headerEnd = _indexOfHeaderEnd(_buf);
      if (headerEnd < 0) return;
      final headerText = ascii.decode(
        _buf.sublist(0, headerEnd),
        allowInvalid: true,
      );
      final parsed = _parseStatusAndHeaders(headerText);
      _statusCode = parsed.statusCode;
      _headers = parsed.headers;
      _isChunked = (_headers['transfer-encoding']?.toLowerCase() ?? '')
          .contains('chunked');
      _headersParsed = true;
      _buf.removeRange(0, headerEnd + 4);

      if (_statusCode < 200 || _statusCode >= 300) {
        final errBody = utf8.decode(_buf, allowMalformed: true).trim();
        _eof = true;
        _lineController.addError(
          IpcHttpStatusException(_statusCode, errBody),
        );
        return;
      }
    }

    if (!_isChunked) {
      if (_buf.isNotEmpty) {
        _utf8Sink.add(Uint8List.fromList(_buf));
        _buf.clear();
      }
      return;
    }

    while (_buf.isNotEmpty) {
      final crlf = _indexOfCrlf(_buf);
      if (crlf < 0) return;
      var sizeLine = ascii.decode(_buf.sublist(0, crlf), allowInvalid: true);
      final semi = sizeLine.indexOf(';');
      if (semi >= 0) sizeLine = sizeLine.substring(0, semi);
      final chunkLen = int.tryParse(sizeLine.trim(), radix: 16);
      if (chunkLen == null || chunkLen < 0) {
        _eof = true;
        _lineController.addError(
          const FormatException('Invalid HTTP chunk length'),
        );
        return;
      }
      if (chunkLen == 0) {
        _eof = true;
        close();
        return;
      }
      final totalNeeded = crlf + 2 + chunkLen + 2;
      if (_buf.length < totalNeeded) return;
      final data = Uint8List.fromList(
        _buf.sublist(crlf + 2, crlf + 2 + chunkLen),
      );
      _buf.removeRange(0, totalNeeded);
      _utf8Sink.add(data);
    }
  }

  void close() {
    if (!_lineController.isClosed) {
      _utf8Sink.close();
      unawaited(_lineController.close());
    }
  }
}

class IpcHttpStatusException implements Exception {
  const IpcHttpStatusException(this.statusCode, this.body);
  final int statusCode;
  final String body;

  @override
  String toString() => 'HTTP $statusCode: $body';
}

class _CallbackStringSink implements Sink<String> {
  const _CallbackStringSink(this.onValue);
  final void Function(String) onValue;

  @override
  void add(String data) => onValue(data);

  @override
  void close() {}
}

({int statusCode, Map<String, String> headers}) _parseStatusAndHeaders(
  String headerText,
) {
  final lines = headerText.split('\r\n');
  if (lines.isEmpty) {
    throw const FormatException('Empty HTTP status line');
  }
  final statusParts = lines.first.split(' ');
  if (statusParts.length < 2) {
    throw FormatException('Malformed HTTP status line: ${lines.first}');
  }
  final code = int.tryParse(statusParts[1]);
  if (code == null) {
    throw FormatException('Invalid HTTP status code: ${lines.first}');
  }
  final headers = <String, String>{};
  for (var i = 1; i < lines.length; i++) {
    final line = lines[i];
    final colon = line.indexOf(':');
    if (colon > 0) {
      final k = line.substring(0, colon).trim().toLowerCase();
      final v = line.substring(colon + 1).trim();
      headers[k] = v;
    }
  }
  return (statusCode: code, headers: headers);
}

Uint8List _decodeChunkedBody(Uint8List payload) {
  final out = BytesBuilder(copy: false);
  var offset = 0;
  while (offset < payload.length) {
    final crlf = _indexOfCrlfFrom(payload, offset);
    if (crlf < 0) break;
    var sizeLine = ascii.decode(
      payload.sublist(offset, crlf),
      allowInvalid: true,
    );
    final semi = sizeLine.indexOf(';');
    if (semi >= 0) sizeLine = sizeLine.substring(0, semi);
    final len = int.tryParse(sizeLine.trim(), radix: 16);
    if (len == null || len <= 0) break;
    final start = crlf + 2;
    if (start + len > payload.length) {
      out.add(payload.sublist(start));
      break;
    }
    out.add(payload.sublist(start, start + len));
    offset = start + len + 2;
  }
  return out.takeBytes();
}

int _indexOfHeaderEnd(List<int> b) {
  for (var i = 0; i <= b.length - 4; i++) {
    if (b[i] == 13 && b[i + 1] == 10 && b[i + 2] == 13 && b[i + 3] == 10) {
      return i;
    }
  }
  return -1;
}

int _indexOfCrlf(List<int> b) => _indexOfCrlfFrom(b, 0);

int _indexOfCrlfFrom(List<int> b, int start) {
  for (var i = start; i <= b.length - 2; i++) {
    if (b[i] == 13 && b[i + 1] == 10) return i;
  }
  return -1;
}
