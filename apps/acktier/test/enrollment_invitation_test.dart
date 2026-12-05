import 'package:acktier_app/src/ui/cockpit_widgets.dart';
import 'package:acktier_app/src/ui/enrollment.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('only managed enrollment offers direct invitations', (
    tester,
  ) async {
    const requestType = 'Enrollment request code (approval required)';
    const inviteType = 'One-time invitation (direct join)';
    String? issuedLabel;
    int? issuedHours;
    Future<void> transition() async {
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 350));
    }

    Future<void> openForm({required bool managed}) async {
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: EnrollmentPage(
              key: ValueKey(managed),
              list: () async => [],
              create: (label, hours, reusable) async {
                fail('Expected the direct invitation API');
              },
              createDirect: !managed
                  ? null
                  : (label, hours) async {
                      issuedLabel = label;
                      issuedHours = hours;
                      return {'key': 'test-invite'};
                    },
              revoke: (id) async {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Create enrollment code'));
      await transition();
    }

    await openForm(managed: false);
    expect(find.byType(DropdownButtonFormField<bool>), findsNothing);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();

    await openForm(managed: true);
    expect(find.text(requestType), findsOneWidget);
    await tester.tap(find.text(requestType));
    await transition();
    await tester.tap(find.text(inviteType).last);
    await transition();
    expect(find.byType(CockpitSwitchTile), findsNothing);
    expect(find.text('Hours (1–24)'), findsOneWidget);
    final fields = find.descendant(
      of: find.byType(AlertDialog),
      matching: find.byType(TextFormField),
    );
    await tester.enterText(fields.first, 'Home router');
    await tester.tap(find.text('Continue'));
    await transition();
    expect(issuedLabel, 'Home router');
    expect(issuedHours, 24);
    expect(find.text('test-invite'), findsOneWidget);
  });
}
