import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme.dart';
import 'package:vibescan_frontend/features/results/routes_view.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';
import '../../support/routes_fakes.dart';

/// Pumps [RoutesView] for scan `s1` behind a recording client that answers
/// [pages] in order (the last one again once they run out).
Future<GoRouter> pumpRoutes(
  WidgetTester tester,
  List<http.Request> log, {
  required List<Map<String, Object?>> pages,
  String? expandRouteId,
}) async {
  var served = 0;
  Object? respond(http.Request _) {
    final page = pages[served < pages.length ? served : pages.length - 1];
    served++;
    return page;
  }

  final client = apiWith(recordingClient(log, respond));
  final scan = fakeScan(id: 's1', status: 'done', phase: 'done');
  final router = GoRouter(
    initialLocation: '/scans/s1/routes',
    routes: [
      GoRoute(
        path: '/scans/:id/routes',
        builder: (_, s) => Scaffold(
          body: SingleChildScrollView(
            padding: const EdgeInsets.all(16),
            child: RoutesView(
              scanId: s.pathParameters['id']!,
              scan: scan,
              expandRouteId: expandRouteId,
            ),
          ),
        ),
      ),
      GoRoute(
        path: '/scans/:id/findings/:fid',
        builder: (_, s) {
          final id = s.pathParameters['id'];
          final fid = s.pathParameters['fid'];
          return Scaffold(body: Text('FINDING $id/$fid'));
        },
      ),
    ],
  );
  await tester.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [
        appearanceProvider.overrideWithValue(const Appearance()),
        apiClientProvider.overrideWithValue(client),
      ],
      child: MaterialApp.router(
        theme: buildTheme(Brightness.light),
        routerConfig: router,
      ),
    ),
  );
  await tester.pumpAndSettle();
  return router;
}

/// [count] unprotected sign-in routes `/r<start>`..., ids `rt_<12 digits>`.
List<Map<String, Object?>> manyRoutes(int start, int count) {
  return List.generate(count, (n) {
    final i = start + n;
    final id = 'rt_${i.toString().padLeft(12, '0')}';
    return routeJson(id: id, path: '/r$i');
  });
}

/// A page of [items] whose filtered total is [total].
Map<String, Object?> pageOf(List<Map<String, Object?>> items, int total) {
  return routesPageJson(items: items)..['total'] = total;
}

void main() {
  testWidgets('summary, filters, grouping, paging and the phone width', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(360 * 3, 800 * 3);
    tester.view.devicePixelRatio = 3;
    addTearDown(tester.view.reset);
    final log = <http.Request>[];
    final first = pageOf(manyRoutes(0, 200), 250);
    final rest = pageOf(manyRoutes(200, 50), 250);
    await pumpRoutes(tester, log, pages: [first, first, rest]);
    expect(find.textContaining('routes in'), findsOneWidget);
    expect(find.text('Flask · .'), findsOneWidget);
    expect(log.single.url.queryParameters['offset'], '0');
    await tester.tap(find.byKey(const Key('routes-flag-no_rate_limit')));
    await tester.pumpAndSettle();
    expect(log.last.url.queryParameters['flag'], 'no_rate_limit');
    final more = find.byKey(const Key('routes-more'));
    await tester.ensureVisible(more);
    await tester.pumpAndSettle();
    await tester.tap(more);
    await tester.pumpAndSettle();
    expect(log.last.url.queryParameters['offset'], '200');
    expect(log.last.url.queryParameters['flag'], 'no_rate_limit');
    expect(find.byKey(const Key('routes-more')), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('a deep-linked route is expanded and its finding opens', (
    tester,
  ) async {
    final log = <http.Request>[];
    final finding = <String, Object?>{
      'id': 7,
      'rule_id': 'vibescan.api_auth.unprotected_admin',
      'title': 'Admin route without a sign-in check',
      'severity': 'high',
      'status': 'open',
    };
    final linked = routeJson(
      id: 'rt_000000000042',
      path: '/admin',
      auth: 'explicit',
      classes: ['admin'],
      findings: [finding],
    );
    final auth = linked['auth']! as Map<String, Object?>;
    auth['evidence'] = <Object?>[
      <String, Object?>{
        'marker': 'login_required',
        'scope': 'route',
        'strength': 'explicit',
        'file': 'app.py',
        'line': 12,
      },
    ];
    final page = routesPageJson(items: [routeJson(), linked]);
    await pumpRoutes(
      tester,
      log,
      pages: [page],
      expandRouteId: 'rt_000000000042',
    );
    expect(find.text('login_required at app.py:12'), findsOneWidget);
    final open = find.byKey(const Key('route-finding-7'));
    await tester.ensureVisible(open);
    await tester.pumpAndSettle();
    await tester.tap(open);
    await tester.pumpAndSettle();
    // A push: the router's base location stays, the pushed page is on top.
    expect(find.text('FINDING s1/7'), findsOneWidget);
  });

  testWidgets('an upload without a known framework has an empty state', (
    tester,
  ) async {
    final log = <http.Request>[];
    await pumpRoutes(tester, log, pages: [routesPageJson()]);
    expect(find.byKey(const Key('routes-empty')), findsOneWidget);
    expect(find.byKey(const Key('routes-search')), findsNothing);
  });

  testWidgets('unsupported frameworks and proxy checks are named', (
    tester,
  ) async {
    final log = <http.Request>[];
    final page = routesPageJson(
      items: [routeJson()],
      status: 'partial',
      edgeAuth: true,
    );
    await pumpRoutes(tester, log, pages: [page]);
    expect(find.text('Not analysed: PHP'), findsOneWidget);
    expect(
      find.text('Some results may be enforced at the proxy'),
      findsOneWidget,
    );
  });
}
