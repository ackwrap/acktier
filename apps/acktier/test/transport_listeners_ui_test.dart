import 'package:acktier_app/acktier.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('listener intent is saved separately from live results', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    TransportListeners? saved;
    const status = {
      'activeProtocols': {'udp': '127.0.0.1:41234'},
      'transportListenErrors': {'anytls': '127.0.0.1:41235: address in use'},
    };
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: Column(
              children: [
                TransportListenersPanel(
                  configuration: TransportListenerConfiguration(
                    load: () async =>
                        const TransportListeners(udp: '127.0.0.1:41234'),
                    save: (value) async {
                      saved = value;
                    },
                  ),
                  status: status,
                ),
                const TransportListenerStatus(status: status),
              ],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('UDP :41234'), findsOneWidget);
    expect(find.text('AnyTLS Listen failed'), findsOneWidget);
    expect(find.textContaining('address in use'), findsOneWidget);

    Finder tile(String protocol) =>
        find.widgetWithText(SwitchListTile, protocol);
    double row(String protocol) => tester.getTopLeft(tile(protocol)).dy;
    expect(row('UDP'), row('TCP'));

    tester.view.physicalSize = const Size(620, 900);
    await tester.pumpAndSettle();
    expect(row('UDP'), row('HY2'));
    expect(row('AnyTLS'), greaterThan(row('HY2')));

    tester.view.physicalSize = const Size(390, 844);
    await tester.pumpAndSettle();
    expect(row('HY2'), greaterThan(row('UDP')));

    await tester.tap(find.widgetWithText(SwitchListTile, 'UDP'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(SwitchListTile, 'HY2'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save transport protocols'));
    await tester.pumpAndSettle();

    expect(saved?.toJson(), {
      'udp': '',
      'hy2': '0.0.0.0:0',
      'anytls': '',
      'tcp': '',
    });
    expect(find.text('Saved for the next node start.'), findsOneWidget);
    expect(find.text('UDP :41234'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
