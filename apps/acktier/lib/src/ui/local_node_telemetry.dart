import '../services/center.dart';
import '../services/local_node.dart';
import 'cockpit_widgets.dart';

typedef LogEntryRecord = ({
  String time,
  String level,
  String tag,
  String message,
});

class NodeTelemetryBuffer {
  final List<double> rxSeries = [];
  final List<double> txSeries = [];
  final List<LogEntryRecord> logs = [];
  final Set<String> _seenDaemonLogKeys = <String>{};
  Map<String, ({int rx, int tx})>? _lastPeerCounters;
  final Stopwatch _sampleClock = Stopwatch()..start();
  int? _lastSampleAtMs;
  bool paused = false;

  void resetTelemetry() {
    rxSeries.clear();
    txSeries.clear();
    _lastPeerCounters = null;
    _lastSampleAtMs = null;
  }

  void clearLogs() {
    logs.clear();
    _seenDaemonLogKeys.clear();
  }

  void appendLog(String level, String tag, String message) {
    if (paused) return;
    final now = DateTime.now();
    final t =
        '${now.hour.toString().padLeft(2, '0')}:${now.minute.toString().padLeft(2, '0')}:${now.second.toString().padLeft(2, '0')}';
    logs.insert(0, (time: t, level: level, tag: tag, message: message));
    if (logs.length > 200) logs.removeLast();
  }

  void ingestDaemonLogs(Iterable<Json> items) {
    if (paused) return;
    for (final item in items) {
      final rawTime = '${item['time'] ?? ''}';
      final rawLevel = '${item['level'] ?? 'INFO'}'.toUpperCase();
      final level = rawLevel == 'ERROR' ? 'ERR' : rawLevel;
      final source = '${item['source'] ?? 'daemon'}';
      final message = '${item['message'] ?? ''}'.trim();
      if (message.isEmpty) continue;

      final dedupKey = '$rawTime|$source|$message';
      if (!_seenDaemonLogKeys.add(dedupKey)) continue;
      if (_seenDaemonLogKeys.length > 600) {
        _seenDaemonLogKeys.remove(_seenDaemonLogKeys.first);
      }

      var formattedTime = rawTime;
      final parsed = DateTime.tryParse(rawTime)?.toLocal();
      if (parsed != null) {
        formattedTime =
            '${parsed.hour.toString().padLeft(2, '0')}:${parsed.minute.toString().padLeft(2, '0')}:${parsed.second.toString().padLeft(2, '0')}';
      } else if (formattedTime.isEmpty) {
        final now = DateTime.now();
        formattedTime =
            '${now.hour.toString().padLeft(2, '0')}:${now.minute.toString().padLeft(2, '0')}:${now.second.toString().padLeft(2, '0')}';
      }
      logs.insert(0, (
        time: formattedTime,
        level: level,
        tag: source,
        message: message,
      ));
      if (logs.length > 200) logs.removeLast();
    }
  }

  void recordSample(Json status) {
    if (!hasCenterAuthorization(status) || !status.containsKey('peers')) {
      resetTelemetry();
      return;
    }
    final counters = <String, ({int rx, int tx})>{};
    for (final peer in status['peers'] as List? ?? const []) {
      if (peer
          case {
            'nodeKey': final String key,
            'rxBytes': final num rx,
            'txBytes': final num tx,
          }
          when key.isNotEmpty && rx >= 0 && tx >= 0) {
        counters[key] = (rx: rx.toInt(), tx: tx.toInt());
      } else {
        resetTelemetry();
        return;
      }
    }
    if (counters.isEmpty) {
      resetTelemetry();
      return;
    }
    final previous = _lastPeerCounters;
    final now = _sampleClock.elapsedMilliseconds;
    final lastSampleAt = _lastSampleAtMs;
    if (previous != null && lastSampleAt != null) {
      final continuous =
          previous.length == counters.length &&
          counters.entries.every((entry) {
            final old = previous[entry.key];
            return old != null &&
                old.rx <= entry.value.rx &&
                old.tx <= entry.value.tx;
          });
      final elapsedMs = now - lastSampleAt;
      if (!continuous) {
        resetTelemetry();
      } else if (elapsedMs > 200) {
        var received = 0;
        var sent = 0;
        for (final entry in counters.entries) {
          final old = previous[entry.key]!;
          received += entry.value.rx - old.rx;
          sent += entry.value.tx - old.tx;
        }
        rxSeries.add(received * 8 / elapsedMs / 1000);
        txSeries.add(sent * 8 / elapsedMs / 1000);
        if (rxSeries.length > 16) {
          rxSeries.removeAt(0);
          txSeries.removeAt(0);
        }
      } else {
        return;
      }
    }
    _lastPeerCounters = counters;
    _lastSampleAtMs = now;
  }

  List<({String badge, String message, String time, PillTone tone})>
  recentOverviewEvents() => logs
      .take(4)
      .map(
        (e) => (
          badge: '[${e.tag}] ${e.level}',
          message: e.message,
          time: e.time,
          tone: switch (e.level) {
            'ERR' => PillTone.danger,
            'WARN' => PillTone.warn,
            _ => PillTone.ok,
          },
        ),
      )
      .toList(growable: false);
}
