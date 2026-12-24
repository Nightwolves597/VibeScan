import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/results/results_page.dart';
import 'package:vibescan_frontend/features/results/routes_view.dart';
import 'package:vibescan_frontend/features/results/segments.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';
import '../../support/routes_fakes.dart';

const SegmentCounts _counts = SegmentCounts(
  all: 3,
  fixSoon: 2,
  worthALook: 1,
  done: 0,
);

const FindingsPage _noFindings = FindingsPage(total: 0, items: <Finding>[]);

/// Pumps the results page of [scan] at [initial]; `/scans/:id/routes` builds
/// the Routes view. Requests (the routes pages) land in [log].
Future<GoRouter> pumpSwitch(
  WidgetTester tester,
  ScanSummary scan,
  List<http.Request> log, {
  String initial = '/scans/s1/findings',
}) {
  final page = routesPageJson(items: [routeJson()]);
  final client = apiWith(recordingClient(log, (_) => page));
  return pumpRouted(
    tester,
    initial: initial,
    routes: [
      stubRoute('/', 'HOME'),
      GoRoute(
        path: '/scans/:id/findings',
        builder: (_, s) => ResultsPage(scanId: s.pathParameters['id']!),
      ),
      GoRoute(
        path: '/scans/:id/routes',
        builder: (_, s) => ResultsPage(
          scanId: s.pathParameters['id']!,
          view: ResultsView.routes,
        ),
      ),
      stubRoute('/scans/:id', 'LOG'),
    ],
    overrides: [
      appearanceProvider.overrideWithValue(const Appearance()),
      healthProvider.overrideWith((ref) async => fakeHealth()),
      scanProvider.overrideWith((ref, id) => Stream.value(scan)),
      segmentCountsProvider.overrideWith((ref, id) async => _counts),
      findingsProvider.overrideWith((ref, key) async => _noFindings),
      apiClientProvider.overrideWithValue(client),
    ],
  );
}

/// The `GET /api/scans/<id>/routes` requests in [log].
int routesCalls(List<http.Request> log) {
  return log.where((r) => r.url.path.endsWith('/routes')).length;
}

/// The segment of the Findings/Routes switch labelled [label].
Finder segment(String label) {
  final view = find.byKey(const Key('results-view'));
  return find.descendant(of: view, matching: find.text(label));
}

Future<void> settle(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 500));
  await tester.pump(const Duration(milliseconds: 500));
}

void main() {
  testWidgets('the switch appears with a routes summary and keeps the URL', (
    tester,
  ) async {
    final log = <http.Request>[];
    final routes = <String, Object?>{'status': 'ran', 'total': 49, 'apps': 5};
    final scan = scanWithRoutes(routes: routes);
    final router = await pumpSwitch(tester, scan, log);
    expect(find.byKey(const Key('results-view')), findsOneWidget);
    expect(segment('Routes (49)'), findsOneWidget);
    expect(find.byType(RoutesView), findsNothing);
    expect(routesCalls(log), 0);
    await tester.tap(segment('Routes (49)'));
    await settle(tester);
    expect(locationOf(router), '/scans/s1/routes');
    expect(find.byType(RoutesView), findsOneWidget);
    expect(routesCalls(log), 1);
    expect(log.last.url.path, '/api/scans/s1/routes');
    expect(find.byKey(const Key('results-search')), findsNothing);
    await tester.tap(segment('Findings'));
    await settle(tester);
    expect(locationOf(router), '/scans/s1/findings');
    expect(find.byType(RoutesView), findsNothing);
  });

  testWidgets('no switch when the routes did not run', (tester) async {
    final log = <http.Request>[];
    final routes = <String, Object?>{'status': 'not_run'};
    await pumpSwitch(tester, scanWithRoutes(routes: routes), log);
    expect(find.byKey(const Key('results-view')), findsNothing);
  });

  testWidgets('no switch for a scan without a routes summary', (tester) async {
    final log = <http.Request>[];
    await pumpSwitch(tester, scanWithRoutes(), log);
    expect(find.byKey(const Key('results-view')), findsNothing);
  });
}
