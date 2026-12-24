import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/brand/sonar_mark.dart';
import 'package:vibescan_frontend/features/shell/app_shell.dart';

import '../support/harness.dart';

Future<Uint8List> paintMark(
  WidgetTester tester, {
  required double progress,
}) async {
  final bytes = await tester.runAsync(() async {
    final rec = ui.PictureRecorder();
    final painter = SonarPainter(
      tone: SonarTone.light,
      unlit: const Color(0xFF999999),
      progress: progress,
    );
    painter.paint(Canvas(rec), const Size(64, 64));
    final img = await rec.endRecording().toImage(64, 64);
    const format = ui.ImageByteFormat.rawRgba;
    final data = await img.toByteData(format: format);
    return data!.buffer.asUint8List();
  });
  return bytes!;
}

Color px(Uint8List b, int x, int y) {
  final i = (y * 64 + x) * 4;
  return Color.fromARGB(b[i + 3], b[i], b[i + 1], b[i + 2]);
}

void main() {
  test('fill order: near 0–33 %, middle 33–66 %, far 66–100 %', () {
    expect(sonarLitFractions(0), [0, 0, 0]);
    expect(sonarLitFractions(1 / 3)[0], closeTo(1, 1e-9));
    expect(sonarLitFractions(1 / 3).sublist(1), [0, 0]);
    final half = sonarLitFractions(0.5);
    expect(half[0], 1);
    expect(half[1], closeTo(0.5, 1e-9));
    expect(half[2], 0);
    expect(sonarLitFractions(1), [1, 1, 1]);
    expect(sonarLitFractions(-3), [0, 0, 0]);
    expect(sonarLitFractions(7), [1, 1, 1]);
  });

  testWidgets(
    'full mark paints brackets and shield in full teal and the slash in '
    'light teal',
    (tester) async {
      final b = await paintMark(tester, progress: 1);
      expect(px(b, 18, 32), const Color(0xFF0C9A86)); // left bracket tip
      expect(px(b, 46, 32), const Color(0xFF0C9A86)); // right bracket tip
      expect(px(b, 32, 32), const Color(0xFF8DD3C8)); // slash
      expect(px(b, 11, 20), const Color(0xFF0C9A86)); // shield side
      expect(px(b, 2, 2).a, 0);
    },
  );

  testWidgets('progress 0 paints every part unlit', (tester) async {
    final b = await paintMark(tester, progress: 0);
    for (final (x, y) in [(18, 32), (32, 32), (11, 20)]) {
      expect(px(b, x, y), const Color(0xFF999999));
    }
  });

  testWidgets('half progress lights brackets, half the slash', (tester) async {
    final b = await paintMark(tester, progress: 0.5);
    expect(px(b, 18, 32), const Color(0xFF0C9A86));
    expect(px(b, 34, 24), const Color(0xFF8DD3C8));
    // The shield is still unlit.
    expect(px(b, 11, 20), const Color(0xFF999999));
  });

  test('assets/brand/sonar.svg is the spec source', () {
    final svg = File('assets/brand/sonar.svg').readAsStringSync();
    expect(svg, contains('viewBox="0 0 64 64"'));
    expect(svg, contains('<path d="M32 6 C40 10 46 11 53 11 V30'));
    expect(svg, contains('<path d="M25 24 L18 32 L25 40"'));
    expect(svg, contains('<path d="M39 24 L46 32 L39 40"'));
    expect(svg, contains('<path d="M35 21 L29 43"'));
    expect(svg, isNot(contains('opacity')));
  });

  test('no Icons.radar placeholder is left in lib/', () {
    final hits = <String>[];
    for (final f in Directory('lib').listSync(recursive: true)) {
      if (f is File && f.readAsStringSync().contains('Icons.radar')) {
        hits.add(f.path);
      }
    }
    expect(hits, isEmpty);
  });

  testWidgets('SonarMark exposes its semantic label', (tester) async {
    final handle = tester.ensureSemantics();
    await pumpHost(tester, const SonarMark());
    final node = tester.getSemantics(find.byType(SonarMark));
    expect(node.label, 'VibeScan');
    handle.dispose();
  });

  testWidgets('rail lockup shows the mark and the wordmark', (tester) async {
    await pumpHost(
      tester,
      const AppShell(location: '/', child: SizedBox.shrink()),
    );
    expect(find.byType(SonarMark), findsOneWidget);
    expect(tester.widget<SonarMark>(find.byType(SonarMark)).size, 28);
    expect(find.text('VibeScan'), findsOneWidget);
  });
}
