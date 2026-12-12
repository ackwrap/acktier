import 'package:acktier_app/acktier.dart';
import 'package:material_ui/material_ui.dart';

import 'host_strings.dart';

/// A desktop host owns navigation and feeds the pages without a runtime or watch.
class DesktopPages extends StatefulWidget {
  const DesktopPages({super.key});

  @override
  State<DesktopPages> createState() => _DesktopPagesState();
}

const demoCapabilities = {NodeCapability.nodes, NodeCapability.ping};

const demoStatus = <String, dynamic>{
  'state': 'Running',
  'networkAuthorized': true,
  'selfName': 'example-desktop',
  'ipv4': '192.0.2.10',
  'exitNode': 'example-peer',
  'exitNodeWarning': 'Synthetic exit warning',
  'exitNodePublicKey': 'example-peer-key',
  'exitConflictCleared': 'example-peer',
  'selfIsExitNode': true,
  'exitSystemRoutes': false,
  'peers': <Json>[
    {
      'nodeKey': 'example-peer-key',
      'name': 'example-peer',
      'ipv4': '192.0.2.11',
      'online': true,
      'rxBytes': 100,
      'txBytes': 20,
      'approvedRoutes': ['0.0.0.0/0', '::/0', '192.168.8.0/24'],
    },
  ],
};

class DemoPagesBackend extends LocalNodeBackend {
  @override
  Future<Json> status() async => demoStatus;

  @override
  Future<Json> ping(String target, {int timeoutMs = 3000}) async => {
    'targetName': target,
    'rttMillis': 12.5,
    'via': 'direct',
  };
}

class _DesktopPagesState extends State<DesktopPages> {
  final _backend = DemoPagesBackend();
  final _telemetry = NodeTelemetryBuffer();
  Json? _status;
  String _page = 'Overview';

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  Future<void> _refresh() async {
    final status = await _backend.status();
    if (!mounted) return;
    setState(() {
      _status = status;
      _telemetry.recordSample(status);
      _telemetry.ingestDaemonLogs(const [
        {'time': '2026-01-01T00:00:00Z', 'message': 'Host supplied a snapshot'},
      ]);
    });
  }

  void _select(String page) => setState(() => _page = page);

  String _label(String text) =>
      Localizations.localeOf(context).languageCode == 'zh'
      ? hostLabelsZh[text] ?? text
      : text;

  @override
  Widget build(BuildContext context) => Column(
    children: [
      Wrap(
        children: [
          for (final page in [
            'Overview',
            'Nodes',
            'Diagnostics',
            'Logs',
            'Join',
          ])
            TextButton(
              onPressed: () => _select(page),
              child: Text(_label(page)),
            ),
        ],
      ),
      Expanded(
        child: switch (_page) {
          'Nodes' => LocalNodePeersTab(
            status: _status,
            mesh: null,
            client: _backend,
            capabilities: demoCapabilities,
            showExitInfo: false,
            onRefresh: _refresh,
          ),
          'Diagnostics' => LocalNodeDiagnosticsTab(
            status: _status,
            client: _backend,
            capabilities: demoCapabilities,
            onRefresh: _refresh,
          ),
          'Logs' => LocalNodeLogsTab(
            entries: _telemetry.logs,
            paused: _telemetry.paused,
            onTogglePause: () =>
                setState(() => _telemetry.paused = !_telemetry.paused),
            onClear: () => setState(_telemetry.clearLogs),
          ),
          'Join' => Center(
            child: SingleChildScrollView(
              child: SizedBox(
                width: 480,
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: LocalNodeJoinForm(
                    serverUrl: 'https://mesh.example.test',
                    suggestHostname: false,
                    helperText: _label(
                      'Start networking again after administrator approval.',
                    ),
                    onCancel: () => _select('Overview'),
                    onSubmit: (_) => LocalNodeJoinResult.pendingApproval,
                  ),
                ),
              ),
            ),
          ),
          _ => LocalNodeOverview(
            status: _status,
            apiUrl: 'Host backend',
            busy: false,
            showExitInfo: false,
            onRefresh: _refresh,
            onPing: _backend.ping,
            rxSeries: _telemetry.rxSeries,
            txSeries: _telemetry.txSeries,
            events: _telemetry.recentOverviewEvents(),
          ),
        },
      ),
    ],
  );
}
