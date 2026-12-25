import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/theme.dart';
import 'package:vibescan_frontend/features/honeypot/honeypot_alerts.dart';

/// Keeps the background honeypot watcher idle in tests so mounting the shell
/// starts no live poll or timer. A test that wants it live overrides the
/// interval itself (and drops this).
final kQuietHoneypotWatch = honeypotWatchIntervalProvider.overrideWithValue(
  Duration.zero,
);

/// A route whose page is just `Scaffold(body: Text(label))`.
GoRoute stubRoute(String path, String label) {
  return GoRoute(
    path: path,
    builder: (_, _) => Scaffold(body: Text(label)),
  );
}

/// The router's current location, e.g. `/scans/abc?x=1`.
String locationOf(GoRouter r) {
  return r.routerDelegate.currentConfiguration.uri.toString();
}

/// An [ApiClient] backed by [mock] (base `http://127.0.0.1:8000`).
ApiClient apiWith(MockClient mock) {
  return ApiClient(base: Uri.parse('http://127.0.0.1:8000'), inner: mock);
}

/// Records every request in [log]; the response is `respond(req)` encoded as
/// JSON (200), or 204 with no body when it returns null.
MockClient recordingClient(
  List<http.Request> log,
  Object? Function(http.Request req) respond,
) {
  return MockClient((req) async {
    log.add(req);
    final body = respond(req);
    if (body == null) return http.Response('', 204);
    return http.Response.bytes(
      utf8.encode(jsonEncode(body)),
      200,
      headers: const {'content-type': 'application/json; charset=utf-8'},
    );
  });
}

void _sizeView(
  WidgetTester tester,
  double width,
  double height,
  bool disableAnimations,
) {
  tester.view.physicalSize = Size(width, height);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  if (disableAnimations) {
    tester.platformDispatcher.accessibilityFeaturesTestValue =
        const FakeAccessibilityFeatures(disableAnimations: true);
    addTearDown(tester.platformDispatcher.clearAccessibilityFeaturesTestValue);
  }
}

/// Pumps a [MaterialApp.router] with the real themes inside a [ProviderScope]
/// whose retries are off, at a [width] x [height] view (device pixel ratio 1).
Future<GoRouter> pumpRouted(
  WidgetTester tester, {
  required String initial,
  required List<RouteBase> routes,
  List<Override> overrides = const [],
  double width = 1200,
  double height = 900,
  ThemeMode themeMode = ThemeMode.light,
  bool disableAnimations = false,
}) async {
  _sizeView(tester, width, height, disableAnimations);
  final router = GoRouter(initialLocation: initial, routes: routes);
  await tester.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [kQuietHoneypotWatch, ...overrides],
      child: MaterialApp.router(
        theme: buildTheme(Brightness.light),
        darkTheme: buildTheme(Brightness.dark),
        themeMode: themeMode,
        routerConfig: router,
      ),
    ),
  );
  await tester.pump();
  await tester.pump();
  return router;
}

/// [child] inside a [ProviderScope] and a themed [MaterialApp].
Widget host(Widget child, {ThemeMode themeMode = ThemeMode.light}) {
  return ProviderScope(
    retry: (_, _) => null,
    overrides: [kQuietHoneypotWatch],
    child: MaterialApp(
      theme: buildTheme(Brightness.light),
      darkTheme: buildTheme(Brightness.dark),
      themeMode: themeMode,
      home: Scaffold(body: child),
    ),
  );
}

/// Sizes the view, pumps [child] through [host] (with [overrides]) once.
Future<void> pumpHost(
  WidgetTester tester,
  Widget child, {
  List<Override> overrides = const [],
  double width = 1200,
  double height = 900,
  bool disableAnimations = false,
}) async {
  _sizeView(tester, width, height, disableAnimations);
  await tester.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [kQuietHoneypotWatch, ...overrides],
      child: MaterialApp(
        theme: buildTheme(Brightness.light),
        darkTheme: buildTheme(Brightness.dark),
        home: Scaffold(body: child),
      ),
    ),
  );
  await tester.pump();
}
