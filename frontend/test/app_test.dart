import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/testing.dart';
import 'package:vibescan_frontend/app.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/honeypot/honeypot_alerts.dart';
import 'package:vibescan_frontend/features/dashboard/dashboard_page.dart';
import 'package:vibescan_frontend/features/scan_progress/scan_page.dart';

import 'support/fakes.dart';

final neverCalled = MockClient((_) async => fail('no HTTP call expected'));

ApiClient apiWith(MockClient mock) {
  return ApiClient(base: Uri.parse('http://127.0.0.1:8000'), inner: mock);
}

/// A fresh [UniqueKey] per call remounts the app, so each router (and its
/// initial location) is used instead of the previous one's state.
Widget app(String initialLocation, WidgetTester tester) {
  tester.view.physicalSize = const Size(1200, 900);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  return ProviderScope(
    key: UniqueKey(),
    retry: (_, _) => null,
    overrides: [
      apiClientProvider.overrideWithValue(apiWith(neverCalled)),
      // Keep the background honeypot watcher idle so it makes no HTTP call.
      honeypotWatchIntervalProvider.overrideWithValue(Duration.zero),
      healthProvider.overrideWith((ref) async => fakeHealth()),
      scansProvider.overrideWith((ref) async => <ScanSummary>[]),
      projectsProvider.overrideWith((ref) async => <Project>[]),
      statsOverviewProvider.overrideWith((ref) async => const StatsOverview()),
      categoriesProvider.overrideWith((ref) async => fakeCategories),
      settingsProvider.overrideWith((ref) async => fakeSettings()),
      scanProvider.overrideWith((ref, id) => Stream.value(fakeScan(id: id))),
    ],
    child: VibeScanApp(router: buildRouter(initialLocation: initialLocation)),
  );
}

void main() {
  testWidgets('/ shows the dashboard inside the shell', (tester) async {
    await tester.pumpWidget(app('/', tester));
    await tester.pump();
    await tester.pump();
    expect(find.byType(DashboardPage), findsOneWidget);
    expect(find.byKey(const Key('shell-rail')), findsOneWidget);
  });

  testWidgets('router shows ScanPage and NotFoundPage', (tester) async {
    await tester.pumpWidget(app('/scans/abc', tester));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byType(ScanPage), findsOneWidget);

    await tester.pumpWidget(app('/definitely/not/here', tester));
    await tester.pump();
    expect(find.byType(NotFoundPage), findsOneWidget);
    expect(find.textContaining('/definitely/not/here'), findsOneWidget);

    await tester.pumpWidget(app('/findings/7', tester));
    await tester.pump();
    expect(find.byType(NotFoundPage), findsOneWidget);

    await tester.pumpWidget(app('/scans/abc/findings/not-a-number', tester));
    await tester.pump();
    expect(find.byType(NotFoundPage), findsOneWidget);
  });

  testWidgets('NotFoundPage renders the location control-char escaped', (
    tester,
  ) async {
    await tester.pumpWidget(
      const MaterialApp(home: NotFoundPage(location: '/a\u202Eb')),
    );
    expect(find.textContaining('\u202E'), findsNothing);
    expect(find.textContaining(r'/a\u202Eb'), findsOneWidget);
  });

  test('web/index.html is CSP-compatible and offline', () {
    final html = File('web/index.html').readAsStringSync();
    expect(html, contains('<base href="/">'));
    expect(html, contains('name="viewport"'));
    const script = '<script src="flutter_bootstrap.js" async></script>';
    expect(html, contains(script));
    final inline = RegExp(r'<script(?![^>]*\bsrc=)[^>]*>');
    expect(inline.hasMatch(html), isFalse, reason: 'inline script vs CSP');
    expect(html, isNot(contains('flutter.js"')));
    expect(html.toLowerCase(), isNot(contains('http://')));
    expect(html.toLowerCase(), isNot(contains('https://')));
    expect(html, isNot(contains('gstatic')));
  });

  test('web/flutter_bootstrap.js has the build tokens and local CanvasKit', () {
    final js = File('web/flutter_bootstrap.js').readAsStringSync();
    expect(js, contains('{{flutter_js}}'));
    expect(js, contains('{{flutter_build_config}}'));
    expect(js, contains('canvasKitBaseUrl: "/canvaskit/"'));
    expect(js, contains('fontFallbackBaseUrl: "/fonts/fallback/"'));
    expect(js, isNot(contains('gstatic')));
  });

  test('dev proxy config and path URL strategy', () {
    final yaml = File('web_dev_config.yaml').readAsStringSync();
    expect(yaml, contains('/api/'));
    expect(yaml, contains('http://127.0.0.1:8000/api/'));
    final main = File('lib/main.dart').readAsStringSync();
    expect(main, contains('usePathUrlStrategy();'));
    expect(main, contains("import 'package:web/web.dart'"));
    expect(main, isNot(contains('dart:html')));
  });
}
