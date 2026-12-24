import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/app.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';

import '../support/fakes.dart';

const Key _probe = Key('probe');

/// The real app theme wiring with a one-page router; returns the theme that
/// menus under it will see.
Future<ThemeData> menuTheme(
  WidgetTester tester, {
  required String glass,
  bool reduceTransparency = false,
}) async {
  final router = GoRouter(
    routes: [
      GoRoute(
        path: '/',
        builder: (_, _) => const Scaffold(body: SizedBox(key: _probe)),
      ),
    ],
  );
  addTearDown(router.dispose);
  await tester.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [
        settingsProvider.overrideWith(
          (ref) async => fakeSettings(glass: glass, theme: 'light'),
        ),
        reduceTransparencyProvider.overrideWithValue(reduceTransparency),
      ],
      child: VibeScanApp(router: router),
    ),
  );
  await tester.pump();
  await tester.pump();
  await tester.pump();
  return Theme.of(tester.element(find.byKey(_probe)));
}

Color? _menuStyleColor(ThemeData t) {
  return t.menuTheme.style!.backgroundColor!.resolve(<WidgetState>{});
}

void main() {
  const vs = VsColors.light;

  test('buildTheme: menus are glass fill by default, solid on request', () {
    for (final b in Brightness.values) {
      final c = b == Brightness.dark ? VsColors.dark : VsColors.light;
      final glass = buildTheme(b);
      expect(glass.popupMenuTheme.color, c.glassFill);
      expect(_menuStyleColor(glass), c.glassFill);
      final solid = buildTheme(b, true);
      expect(solid.popupMenuTheme.color, c.surface);
      expect(_menuStyleColor(solid), c.surface);
      expect(solid.popupMenuTheme.color!.a, 1.0);
    }
  });

  testWidgets('Glass floating keeps translucent menus', (tester) async {
    final t = await menuTheme(tester, glass: 'floating');
    expect(t.popupMenuTheme.color, vs.glassFill);
    expect(_menuStyleColor(t), vs.glassFill);
  });

  testWidgets('Glass everywhere keeps translucent menus', (tester) async {
    final t = await menuTheme(tester, glass: 'everywhere');
    expect(t.popupMenuTheme.color, vs.glassFill);
  });

  testWidgets('Glass Off makes menus solid', (tester) async {
    final t = await menuTheme(tester, glass: 'off');
    expect(t.popupMenuTheme.color, vs.surface);
    expect(_menuStyleColor(t), vs.surface);
  });

  testWidgets('reduce-transparency makes menus solid even with glass on', (
    tester,
  ) async {
    final t = await menuTheme(
      tester,
      glass: 'everywhere',
      reduceTransparency: true,
    );
    expect(t.popupMenuTheme.color, vs.surface);
    expect(_menuStyleColor(t), vs.surface);
  });
}
