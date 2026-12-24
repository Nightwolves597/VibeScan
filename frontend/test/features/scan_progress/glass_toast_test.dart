import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/scan_progress/glass_toast.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

const String _why = 'Use query parameters instead of f-strings.';

FindingEvent toastEvent(int id) {
  return FindingEvent(
    findingId: id,
    title: 'Finding $id',
    severity: 'high',
    file: 'app.py',
    line: id,
  );
}

void main() {
  final loadFinding = findingProvider.overrideWith(
    (ref, id) async => fakeFinding(id: id),
  );

  testWidgets('four newest toasts, +N more, dismiss, expand', (tester) async {
    final events = [for (var i = 1; i <= 6; i++) toastEvent(i)];
    await pumpHost(
      tester,
      ToastStack(events: events),
      overrides: [loadFinding],
    );
    for (var i = 6; i >= 3; i--) {
      expect(find.text('Finding $i'), findsOneWidget);
    }
    expect(find.text('Finding 2'), findsNothing);
    expect(find.text('+2 more'), findsOneWidget);
    expect(find.text('app.py · line 6 · High'), findsOneWidget);
    final top6 = tester.getTopLeft(find.text('Finding 6')).dy;
    final top5 = tester.getTopLeft(find.text('Finding 5')).dy;
    expect(top6, lessThan(top5));
    await tester.tap(find.byTooltip('Dismiss').first);
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('Finding 6'), findsNothing);
    expect(find.text('Finding 2'), findsOneWidget);
    expect(find.text('+1 more'), findsOneWidget);
    await tester.tap(find.text('+1 more'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('Finding 1'), findsOneWidget);
    expect(find.text('Show fewer'), findsOneWidget);
    await tester.tap(find.text('Finding 5'));
    await tester.pump();
    await tester.pump();
    expect(find.text(_why), findsOneWidget);
  });

  testWidgets('one toast is expanded at a time', (tester) async {
    final events = [for (var i = 1; i <= 2; i++) toastEvent(i)];
    await pumpHost(
      tester,
      ToastStack(events: events),
      overrides: [loadFinding],
    );
    await tester.tap(find.text('Finding 2'));
    await tester.pump();
    await tester.pump();
    expect(find.text(_why), findsOneWidget);
    await tester.tap(find.text('Finding 1'));
    await tester.pump();
    await tester.pump();
    expect(find.text(_why), findsOneWidget);
    await tester.tap(find.text('Finding 1'));
    await tester.pump();
    expect(find.text(_why), findsNothing);
  });

  testWidgets('an unstored finding explains the wait', (tester) async {
    final failing = findingProvider.overrideWith(
      (ref, id) async => throw StateError('not stored yet'),
    );
    await pumpHost(
      tester,
      ToastStack(events: [toastEvent(1)]),
      overrides: [failing],
    );
    await tester.tap(find.text('Finding 1'));
    await tester.pump();
    await tester.pump();
    expect(find.text('Details appear when the scan finishes.'), findsOneWidget);
  });

  testWidgets('toast text is escaped', (tester) async {
    const event = FindingEvent(
      findingId: 1,
      title: 'x\u202Ey',
      severity: 'high',
      file: 'a\u0000.py',
      line: 1,
    );
    await pumpHost(tester, const ToastStack(events: [event]));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('x\\u202Ey'), findsOneWidget);
    expect(find.text('a\\u0000.py · line 1 · High'), findsOneWidget);
    expect(find.textContaining('\u202E'), findsNothing);
  });

  testWidgets('toasts slide in from the right', (tester) async {
    await pumpHost(tester, ToastStack(events: [toastEvent(1)]));
    final start = tester.getTopLeft(find.text('Finding 1'));
    await tester.pump(const Duration(milliseconds: 300));
    final end = tester.getTopLeft(find.text('Finding 1'));
    expect(start.dx - end.dx, closeTo(24, 0.5));
  });

  testWidgets('reduce motion: toasts appear without sliding', (tester) async {
    await pumpHost(
      tester,
      ToastStack(events: [toastEvent(1)]),
      disableAnimations: true,
    );
    final start = tester.getTopLeft(find.text('Finding 1'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(tester.getTopLeft(find.text('Finding 1')), start);
  });
}
