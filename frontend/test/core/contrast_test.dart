import 'package:flutter/painting.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/theme/contrast.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';

void main() {
  test('relative luminance follows WCAG 2.x', () {
    const white = Color(0xFFFFFFFF);
    const black = Color(0xFF000000);
    expect(relativeLuminance(white), closeTo(1.0, 1e-9));
    expect(relativeLuminance(black), closeTo(0.0, 1e-9));
    expect(contrastRatio(white, black), closeTo(21.0, 1e-9));
    const tint = Color(0xFF0A7CFF);
    expect(relativeLuminance(tint), closeTo(tint.computeLuminance(), 1e-6));
    // Why tintText exists.
    const bg = Color(0xFFF2F2F7);
    expect(contrastRatio(tint, bg), closeTo(3.52, 0.01));
  });

  final palettes = [('light', VsColors.light), ('dark', VsColors.dark)];
  for (final (name, c) in palettes) {
    final glass = Color.alphaBlend(c.glassFill, c.background);
    final foregrounds = [
      ('label', c.label),
      ('secondaryLabel', c.secondaryLabel),
      ('tertiaryText', c.tertiaryText),
      ('tintText', c.tintText),
      ('fixText', c.fixText),
      ('amberText', c.amberText),
    ];
    final backgrounds = [
      ('background', c.background),
      ('surface', c.surface),
      ('glass', glass),
    ];
    final text = <(String, Color, Color)>[];
    for (final (fgName, fg) in foregrounds) {
      for (final (bgName, bg) in backgrounds) {
        text.add(('$fgName on $bgName', fg, bg));
      }
    }
    text.addAll([
      ('codeText on codeBackground', c.codeText, c.codeBackground),
      ('fixText on fixBackground', c.fixText, c.fixBackground),
      ('amberText on amberBackground', c.amberText, c.amberBackground),
      ('criticalText on failedBg', c.criticalText, c.failedBackground),
      ('onTint on tintFill', c.onTint, c.tintFill),
      ('label on fixBackground', c.label, c.fixBackground),
      ('label on amberBackground', c.label, c.amberBackground),
      ('label on failedBackground', c.label, c.failedBackground),
    ]);
    for (final s in ['critical', 'high', 'medium', 'low', 'info']) {
      final onSeverity = [
        ('background', c.background),
        ('surface', c.surface),
        ('pill', c.pillBackground(s)),
      ];
      for (final (bgName, bg) in onSeverity) {
        text.add(('${s}Text on $bgName', c.severityText(s), bg));
      }
    }
    for (final (label, fg, bg) in text) {
      test('$name: $label passes AA (4.5:1)', () {
        expect(contrastRatio(fg, bg), greaterThanOrEqualTo(4.5));
      });
    }
    final glyphs = <(String, Color, Color)>[
      ('amber glyph on amberBackground', c.amber, c.amberBackground),
      ('critical glyph on failedBg', c.critical, c.failedBackground),
      ('ok glyph on fixBackground', c.ok, c.fixBackground),
      ('tint icon on surface', c.tint, c.surface),
    ];
    for (final (label, fg, bg) in glyphs) {
      test('$name: $label passes 3:1', () {
        expect(contrastRatio(fg, bg), greaterThanOrEqualTo(3.0));
      });
    }
  }
}
