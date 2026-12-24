import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/app.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/providers.dart';

import '../support/fakes.dart';

GoRouter routerSeeing(void Function(Brightness b) see) {
  return GoRouter(
    routes: [
      GoRoute(
        path: '/',
        builder: (c, _) {
          see(Theme.of(c).brightness);
          return const SizedBox();
        },
      ),
    ],
  );
}

void main() {
  test('settings strings map to ThemeMode and GlassLevel', () {
    final modes = [
      themeModeFrom('system'),
      themeModeFrom('light'),
      themeModeFrom('dark'),
      themeModeFrom('neon'),
      themeModeFrom(null),
    ];
    const expectedModes = [
      ThemeMode.system,
      ThemeMode.light,
      ThemeMode.dark,
      ThemeMode.system,
      ThemeMode.system,
    ];
    expect(modes, expectedModes);
    final levels = [
      glassLevelFrom('off'),
      glassLevelFrom('floating'),
      glassLevelFrom('everywhere'),
      glassLevelFrom('x'),
    ];
    const expectedLevels = [
      GlassLevel.off,
      GlassLevel.floating,
      GlassLevel.everywhere,
      GlassLevel.floating,
    ];
    expect(levels, expectedLevels);
    expect(themeModeValue(ThemeMode.dark), 'dark');
    expect(glassLevelValue(GlassLevel.everywhere), 'everywhere');
  });

  test('Appearance compares by value', () {
    expect(const Appearance(), const Appearance());
    expect(const Appearance(displayName: 'Ali'), isNot(const Appearance()));
  });

  testWidgets('the app follows settings.theme', (tester) async {
    Brightness? seen;
    final router = routerSeeing((b) => seen = b);
    final settings = fakeSettings(theme: 'dark');
    await tester.pumpWidget(
      ProviderScope(
        overrides: [settingsProvider.overrideWith((ref) async => settings)],
        child: VibeScanApp(router: router),
      ),
    );
    await tester.pump();
    await tester.pump();
    expect(seen, Brightness.dark);
  });

  testWidgets('settings failure falls back to system theme', (tester) async {
    tester.platformDispatcher.platformBrightnessTestValue = Brightness.light;
    addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);
    Brightness? seen;
    final router = routerSeeing((b) => seen = b);
    const error = ApiException(500, 'x', 'down', '');
    await tester.pumpWidget(
      ProviderScope(
        retry: (_, _) => null,
        overrides: [settingsProvider.overrideWith((ref) async => throw error)],
        child: VibeScanApp(router: router),
      ),
    );
    await tester.pump();
    await tester.pump();
    expect(seen, Brightness.light);
  });
}
