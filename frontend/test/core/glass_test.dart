import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/theme/glass.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';
import 'package:vibescan_frontend/core/theme/vs_panel.dart';

import '../support/harness.dart';

Color fillOf(WidgetTester t, Finder f) {
  final box = t.widget<DecoratedBox>(
    find.descendant(of: f, matching: find.byType(DecoratedBox)).first,
  );
  return (box.decoration as BoxDecoration).color!;
}

void main() {
  test('glass truth table', () {
    for (final p in GlassPlacement.values) {
      expect(
        glassEnabled(GlassLevel.off, p, reduceTransparency: false),
        isFalse,
      );
      expect(
        glassEnabled(GlassLevel.everywhere, p, reduceTransparency: false),
        isTrue,
      );
      expect(
        glassEnabled(GlassLevel.everywhere, p, reduceTransparency: true),
        isFalse,
      );
      expect(
        glassEnabled(GlassLevel.floating, p, reduceTransparency: true),
        isFalse,
      );
    }
    expect(
      glassEnabled(
        GlassLevel.floating,
        GlassPlacement.floating,
        reduceTransparency: false,
      ),
      isTrue,
    );
    expect(
      glassEnabled(
        GlassLevel.floating,
        GlassPlacement.structural,
        reduceTransparency: false,
      ),
      isFalse,
    );
  });

  test('saturation matrix', () {
    expect(saturationMatrix(1), [
      1,
      0,
      0,
      0,
      0,
      0,
      1,
      0,
      0,
      0,
      0,
      0,
      1,
      0,
      0,
      0,
      0,
      0,
      1,
      0,
    ]);
    final grey = saturationMatrix(0);
    expect(grey.sublist(0, 3), [0.2126, 0.7152, 0.0722]);
    expect(saturationMatrix(1.8)[0], closeTo(1.62992, 1e-9));
    expect(saturationMatrix(1.8)[6], closeTo(1.22784, 1e-9));
  });

  test('blur and saturation constants', () {
    expect(kGlassBlurSigma, 18);
    expect(kGlassSaturation, 1.8);
  });

  for (final (level, reduce, floatingGlass, panelGlass) in [
    (GlassLevel.off, false, false, false),
    (GlassLevel.floating, false, true, false),
    (GlassLevel.everywhere, false, true, true),
    (GlassLevel.everywhere, true, false, false),
  ]) {
    testWidgets('$level (reduce transparency: $reduce): '
        'toast glass=$floatingGlass, panel glass=$panelGlass', (tester) async {
      await pumpHost(
        tester,
        const Column(
          children: [
            VsPanel(key: Key('toast'), floating: true, child: Text('t')),
            VsPanel(key: Key('panel'), child: Text('p')),
          ],
        ),
        overrides: [
          appearanceProvider.overrideWithValue(Appearance(glass: level)),
          reduceTransparencyProvider.overrideWithValue(reduce),
        ],
      );
      expect(
        fillOf(tester, find.byKey(const Key('toast'))),
        floatingGlass ? VsColors.light.glassFill : VsColors.light.surface,
      );
      expect(
        fillOf(tester, find.byKey(const Key('panel'))),
        panelGlass ? VsColors.light.glassFill : VsColors.light.surface,
      );
      expect(
        find.descendant(
          of: find.byKey(const Key('toast')),
          matching: find.byType(BackdropFilter),
        ),
        floatingGlass ? findsOneWidget : findsNothing,
      );
      expect(
        find.descendant(
          of: find.byKey(const Key('panel')),
          matching: find.byType(BackdropFilter),
        ),
        panelGlass ? findsOneWidget : findsNothing,
      );
    });
  }

  testWidgets('the solid fallback keeps the radius and the separator edge', (
    tester,
  ) async {
    await pumpHost(
      tester,
      const VsPanel(key: Key('panel'), child: Text('p')),
      overrides: [
        appearanceProvider.overrideWithValue(
          const Appearance(glass: GlassLevel.off),
        ),
        reduceTransparencyProvider.overrideWithValue(false),
      ],
    );
    final deco =
        tester
                .widget<DecoratedBox>(
                  find
                      .descendant(
                        of: find.byKey(const Key('panel')),
                        matching: find.byType(DecoratedBox),
                      )
                      .first,
                )
                .decoration
            as BoxDecoration;
    expect(deco.borderRadius, BorderRadius.circular(14));
    expect(deco.border, Border.all(color: VsColors.light.separator));
  });

  testWidgets('dialogs float on glass at the default level', (tester) async {
    await pumpHost(
      tester,
      Builder(
        builder: (context) => TextButton(
          onPressed: () => showVsDialog<void>(
            context,
            builder: (_) => const Text('DIALOG BODY', key: Key('dialog-body')),
          ),
          child: const Text('open'),
        ),
      ),
      overrides: [reduceTransparencyProvider.overrideWithValue(false)],
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    expect(find.text('DIALOG BODY'), findsOneWidget);
    final surface = find.ancestor(
      of: find.byKey(const Key('dialog-body')),
      matching: find.byType(GlassSurface),
    );
    expect(surface, findsOneWidget);
    expect(fillOf(tester, surface), VsColors.light.glassFill);
    expect(
      find.descendant(of: surface, matching: find.byType(BackdropFilter)),
      findsOneWidget,
    );
  });

  testWidgets('dialogs fall back to a solid surface when transparency is '
      'reduced', (tester) async {
    await pumpHost(
      tester,
      Builder(
        builder: (context) => TextButton(
          onPressed: () => showVsDialog<void>(
            context,
            builder: (_) => const Text('DIALOG BODY', key: Key('dialog-body')),
          ),
          child: const Text('open'),
        ),
      ),
      overrides: [reduceTransparencyProvider.overrideWithValue(true)],
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    final surface = find.ancestor(
      of: find.byKey(const Key('dialog-body')),
      matching: find.byType(GlassSurface),
    );
    expect(fillOf(tester, surface), VsColors.light.surface);
    expect(find.byType(BackdropFilter), findsNothing);
  });
}
