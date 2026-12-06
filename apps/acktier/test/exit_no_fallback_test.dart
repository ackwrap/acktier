import 'package:acktier_app/src/services/desktop_node_config.dart';
import 'package:acktier_app/src/ui/local_node_pages.dart';
import 'package:acktier_app/src/ui/theme.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

Widget _wrapConfigTab({
  required Map<String, Object?> status,
  Future<bool> Function(bool)? onToggleExitNoFallback,
  DesktopNodeConfig nodeConfig = const DesktopNodeConfig(),
}) {
  return MaterialApp(
    theme: ackTierTheme(Brightness.dark),
    home: Scaffold(
      body: LocalNodeConfigTab(
        apiUrl: 'auto',
        activeEndpoint: 'http://127.0.0.1:41920',
        isKernelIpc: false,
        streamingActive: true,
        serviceStatus: null,
        executable: 'acktierd',
        trustedDir: '',
        trustedIdentity: null,
        status: status,
        membershipLabel: 'Connected',
        daemonState: 'Running',
        centerUrl: 'https://center.example',
        nodeConfig: nodeConfig,
        canInstallService: false,
        busy: false,
        onApplyDaemonSettings: (_, _) {},
        onToggleExitNoFallback: onToggleExitNoFallback,
        onDetectTrustedDir: (_) {},
        onStartDaemon: null,
        onRestartDaemon: null,
        onServiceAction: (_, _) async {},
        onFinishTrustedSetup: null,
        onJoin: null,
        onDisconnect: null,
        onOpenTrustedNode: (_) {},
        onOpenTrustedPolicy: () {},
      ),
    ),
  );
}

void main() {
  testWidgets(
    'ExitNoFallback switch is disabled when no global exit node is selected',
    (tester) async {
      tester.view.physicalSize = const Size(1440, 1100);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final calls = <bool>[];
      await tester.pumpWidget(
        _wrapConfigTab(
          status: {'exitNode': '', 'exitNoFallback': false},
          onToggleExitNoFallback: (v) async {
            calls.add(v);
            return true;
          },
        ),
      );
      await tester.pumpAndSettle();

      final titleFinder = find.text('Block fallback to direct Internet');
      await tester.scrollUntilVisible(
        titleFinder,
        200,
        scrollable: find.byType(Scrollable).first,
      );
      expect(titleFinder, findsOneWidget);
      expect(
        find.text('Available only when a global exit node is selected'),
        findsOneWidget,
      );

      await tester.tap(titleFinder);
      await tester.pumpAndSettle();
      expect(
        find.text('Enable "Block fallback to direct Internet"?'),
        findsNothing,
      );
      expect(calls, isEmpty);
    },
  );

  testWidgets(
    'ExitNoFallback requires confirmation dialog on enable and disarms immediately on disable',
    (tester) async {
      tester.view.physicalSize = const Size(1440, 1100);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final calls = <bool>[];
      await tester.pumpWidget(
        _wrapConfigTab(
          status: {'exitNode': 'ccs', 'exitNoFallback': false},
          // A daemon-confirmed false supersedes a stale saved true.
          nodeConfig: const DesktopNodeConfig(exitNoFallback: true),
          onToggleExitNoFallback: (v) async {
            calls.add(v);
            return true;
          },
        ),
      );
      await tester.pumpAndSettle();

      final titleFinder = find.text('Block fallback to direct Internet');
      await tester.scrollUntilVisible(
        titleFinder,
        200,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.tap(titleFinder);
      await tester.pumpAndSettle();

      // Confirmation modal appears with detailed explanation and active exit.
      expect(
        find.text('Enable "Block fallback to direct Internet"?'),
        findsOneWidget,
      );
      expect(find.textContaining('ccs'), findsWidgets);

      // Canceling keeps it OFF and sends no toggle call.
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(calls, isEmpty);

      // Tapping again and confirming enables it.
      await tester.tap(titleFinder);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Confirm enable'));
      await tester.pumpAndSettle();
      expect(calls, [true]);

      // Toggling OFF disarms directly without showing the modal again.
      await tester.tap(titleFinder);
      await tester.pumpAndSettle();
      expect(
        find.text('Enable "Block fallback to direct Internet"?'),
        findsNothing,
      );
      expect(calls, [true, false]);
    },
  );
}
