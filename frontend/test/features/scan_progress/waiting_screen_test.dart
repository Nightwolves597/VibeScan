import 'dart:async';

import 'package:flutter/gestures.dart' show PointerDeviceKind;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/scan_progress/glass_toast.dart';
import 'package:vibescan_frontend/features/scan_progress/scan_page.dart';
import 'package:vibescan_frontend/features/scan_progress/sonar_loader.dart';
import 'package:vibescan_frontend/features/scan_progress/step_log.dart';
import 'package:vibescan_frontend/features/scan_progress/waiting_screen.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

late List<http.Request> log;
late StreamController<ScanSummary> scans;

ScanSummary running(int pct, {List<ScanEvent> events = const []}) {
  return fakeScan(
    status: 'running',
    phase: 'extract',
    progress: pct,
    events: events,
  );
}

ScanSummary doneScan() {
  return fakeScan(
    status: 'done',
    phase: 'done',
    progress: 100,
    summary: fakeSummary(),
  );
}

ScanSummary failedScan() {
  return fakeScan(
    status: 'failed',
    phase: 'extract',
    progress: 5,
    error: 'archive_rejected: too_many_files',
  );
}

Future<GoRouter> pumpScan(
  WidgetTester t,
  ScanSummary first, {
  String initial = '/scans/abc',
  double width = 1200,
  double height = 900,
  bool disableAnimations = false,
}) {
  log = <http.Request>[];
  scans = StreamController<ScanSummary>();
  scans.add(first);
  addTearDown(scans.close);
  final client = recordingClient(log, (_) => <String, Object?>{});
  return pumpRouted(
    t,
    initial: initial,
    routes: [
      stubRoute('/', 'HOME'),
      GoRoute(
        path: '/scans/:id',
        builder: (_, s) => ScanPage(scanId: s.pathParameters['id']!),
      ),
      stubRoute('/scans/:id/findings', 'RESULTS'),
    ],
    overrides: [
      apiClientProvider.overrideWithValue(apiWith(client)),
      // Glass surfaces read the appearance; keep /api/settings out of `log`.
      appearanceProvider.overrideWithValue(const Appearance()),
      scanProvider.overrideWith((ref, id) => scans.stream),
    ],
    width: width,
    height: height,
    disableAnimations: disableAnimations,
  );
}

Future<TestGesture> hover(WidgetTester t, Offset at) async {
  final g = await t.createGesture(kind: PointerDeviceKind.mouse);
  await g.addPointer(location: at);
  await g.moveTo(at);
  return g;
}

Offset loader(WidgetTester t) {
  return t.getCenter(find.byKey(const Key('sonar-loader')));
}

Future<void> frames(WidgetTester t, int count) async {
  for (var i = 0; i < count; i++) {
    await t.pump(const Duration(milliseconds: 16));
  }
}

void main() {
  testWidgets('loader trails the cursor, then drifts home', (tester) async {
    await pumpScan(tester, running(40));
    final home = loader(tester);
    final g = await hover(tester, const Offset(600, 400));
    const target = Offset(670, 440);
    await tester.pump(const Duration(milliseconds: 16));
    final before = (target - home).distance;
    final after = (target - loader(tester)).distance;
    expect(after / before, closeTo(0.88, 0.01));
    await frames(tester, 120);
    expect((loader(tester) - target).distance, lessThan(1));
    await g.removePointer();
    await frames(tester, 120);
    expect((loader(tester) - home).distance, lessThan(1));
  });

  testWidgets('Cancel stays tappable under the loader', (tester) async {
    await pumpScan(tester, running(40));
    final cancel = tester.getCenter(find.byKey(const Key('scan-cancel')));
    await hover(tester, cancel - kLoaderCursorOffset);
    await frames(tester, 120);
    final mark = tester.getRect(find.byKey(const Key('sonar-loader')));
    final button = tester.getRect(find.byKey(const Key('scan-cancel')));
    expect(mark.overlaps(button), isTrue);
    await tester.tap(find.byKey(const Key('scan-cancel')));
    await tester.pump();
    expect(log.single.method, 'POST');
    expect(log.single.url.path, '/api/scans/abc/cancel');
  });

  testWidgets('done seen live: hold 600 ms, then replace', (tester) async {
    final r = await pumpScan(tester, running(90), initial: '/');
    r.push('/scans/abc');
    await tester.pump();
    scans.add(doneScan());
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 599));
    expect(find.byType(WaitingScreen), findsOneWidget);
    expect(find.text('RESULTS'), findsNothing);
    expect(find.text('100 %'), findsOneWidget);
    expect(find.byKey(const Key('scan-cancel')), findsNothing);
    await tester.pump(const Duration(milliseconds: 2));
    expect(find.text('RESULTS'), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.byType(WaitingScreen), findsNothing);
    r.pop();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text('HOME'), findsOneWidget);
    expect(find.text('RESULTS'), findsNothing);
    expect(r.canPop(), isFalse);
  });

  testWidgets('failed seen live replaces at once', (tester) async {
    final r = await pumpScan(tester, running(30), initial: '/');
    r.push('/scans/abc');
    await tester.pump();
    scans.add(failedScan());
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));
    expect(find.text('RESULTS'), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.byType(WaitingScreen), findsNothing);
    r.pop();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text('HOME'), findsOneWidget);
    expect(r.canPop(), isFalse);
  });

  testWidgets('a finished scan shows the log, no forward', (tester) async {
    await pumpScan(tester, doneScan());
    await tester.pump(const Duration(milliseconds: 700));
    expect(find.text('RESULTS'), findsNothing);
    expect(find.byKey(const Key('scan-show-log')), findsNothing);
    expect(find.byKey(const Key('log-view-results')), findsOneWidget);
  });

  testWidgets('reduce motion: loader stays centred', (tester) async {
    await pumpScan(tester, running(40), disableAnimations: true);
    final home = loader(tester);
    await hover(tester, const Offset(300, 200));
    await frames(tester, 30);
    expect(loader(tester), home);
  });

  testWidgets('shows the phase caption and a percentage pill', (tester) async {
    final handle = tester.ensureSemantics();
    await pumpScan(tester, running(40));
    expect(find.text('Unpacking your project…'), findsOneWidget);
    expect(find.text('40 %'), findsOneWidget);
    expect(find.bySemanticsLabel('Scanning 40 percent'), findsOneWidget);
    handle.dispose();
  });

  testWidgets('finding events become toasts under Cancel', (tester) async {
    final events = [
      findingEvent(1, title: 'Hardcoded password'),
      findingEvent(2, title: 'SQL injection'),
    ];
    await pumpScan(tester, running(40, events: events));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('Hardcoded password'), findsOneWidget);
    expect(find.text('SQL injection'), findsOneWidget);
    final cancel = tester.getRect(find.byKey(const Key('scan-cancel')));
    final toast = tester.getRect(find.byType(GlassToast).first);
    expect(toast.top, greaterThanOrEqualTo(cancel.bottom));
    expect(toast.right, closeTo(cancel.right, 0.01));
  });

  testWidgets('12 finding events: four toasts and +8 more, none in the log', (
    tester,
  ) async {
    final events = [
      for (var i = 1; i <= 12; i++) findingEvent(i, title: 'Hit $i'),
    ];
    await pumpScan(tester, running(60, events: events));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byType(GlassToast), findsNWidgets(4));
    expect(find.text('+8 more'), findsOneWidget);
    await tester.tap(find.byKey(const Key('scan-show-log')));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump(const Duration(milliseconds: 16));
    expect(find.byType(EventList), findsOneWidget);
    expect(
      find.descendant(
        of: find.byType(EventList),
        matching: find.textContaining('Hit '),
      ),
      findsNothing,
    );
  });

  testWidgets('799 px: controls tappable, loader clamped', (tester) async {
    final events = [for (var i = 1; i <= 2; i++) findingEvent(i)];
    await pumpScan(
      tester,
      running(40, events: events),
      width: 799,
      height: 600,
    );
    final body = tester.getRect(find.byType(WaitingScreen));
    final logButton = tester.getCenter(find.byKey(const Key('scan-show-log')));
    await hover(tester, logButton - kLoaderCursorOffset);
    await frames(tester, 120);
    final mark = tester.getRect(find.byKey(const Key('sonar-loader')));
    expect(body.contains(mark.topLeft), isTrue);
    expect(body.contains(mark.bottomRight), isTrue);
    final logRect = tester.getRect(find.byKey(const Key('scan-show-log')));
    expect(mark.overlaps(logRect), isTrue);
    expect(find.text('40 %'), findsOneWidget);
    await tester.tap(find.byKey(const Key('scan-show-log')));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump(const Duration(milliseconds: 16));
    expect(find.text('Extract'), findsOneWidget);
    await tester.tap(find.byKey(const Key('scan-cancel')));
    await tester.pump();
    expect(log.single.url.path, '/api/scans/abc/cancel');
    final toastWidth = tester.getSize(find.byType(GlassToast).first).width;
    expect(toastWidth, lessThanOrEqualTo(799 - 32));
  });
}
