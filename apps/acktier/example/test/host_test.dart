import 'package:acktier_app/acktier.dart';
import 'package:acktier_host_example/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('desktop host composes public pages without a local daemon', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(const EmbeddedHostApp(mobile: false));
    await tester.pumpAndSettle();

    expect(find.byType(LocalNodeOverview), findsOneWidget);
    expect(find.text('Start local daemon'), findsNothing);
    for (final (label, type) in [
      ('Nodes', LocalNodePeersTab),
      ('Diagnostics', LocalNodeDiagnosticsTab),
      ('Logs', LocalNodeLogsTab),
      ('Join', LocalNodeJoinForm),
    ]) {
      await tester.tap(find.widgetWithText(TextButton, label).first);
      await tester.pumpAndSettle();
      expect(find.byType(type), findsOneWidget);
      expect(find.text('Synthetic exit warning'), findsNothing);
      if (type == LocalNodePeersTab) {
        expect(find.text('Exit capable'), findsNothing);
        expect(find.byTooltip('192.168.8.0/24'), findsOneWidget);
      }
      expect(tester.takeException(), isNull);
    }
    expect(
      find.text('Start networking again after administrator approval.'),
      findsOneWidget,
    );
    await tester.tap(find.byType(CockpitLanguageButton));
    await tester.pumpAndSettle();
    expect(find.text('管理员批准后，请再次启动组网'), findsOneWidget);
    await tester.tap(find.byType(FilledButton));
    await tester.pumpAndSettle();
    expect(find.text('等待审批'), findsOneWidget);
    expect(find.textContaining('自动启动服务'), findsNothing);
    await tester.tap(find.byType(CockpitLanguageButton));
    await tester.pumpAndSettle();
    expect(find.text('Pending approval'), findsOneWidget);
  });

  testWidgets('mobile console delegates explicit connect and disconnect', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(390, 844));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(const EmbeddedHostApp(mobile: true));
    await tester.pumpAndSettle();

    expect(find.byType(MobileNodePage), findsOneWidget);
    await tester.tap(find.text('Connect VPN'));
    await tester.pumpAndSettle();
    expect(find.text('IPv4: 192.0.2.10'), findsOneWidget);
    await tester.tap(find.text('Disconnect'));
    await tester.pumpAndSettle();
    expect(find.text('Connect VPN'), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
