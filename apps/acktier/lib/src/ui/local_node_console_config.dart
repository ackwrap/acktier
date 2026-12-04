part of 'local_node_console.dart';

typedef NodeTabBuilder = Widget Function(BuildContext context, Json? status);
typedef DesktopNodeControls = ({
  bool canStart,
  bool canStop,
  bool canRestart,
  String summary,
  String? virtualIp,
  Future<bool> Function(DaemonAction) onAction,
});

AppDestination _transportConfigDestination(
  TransportListenerConfiguration configuration,
  Json? status,
) => AppDestination(
  'Config',
  Icons.tune_rounded,
  AppPage(
    children: [
      TransportListenersPanel(configuration: configuration, status: status),
    ],
  ),
);
