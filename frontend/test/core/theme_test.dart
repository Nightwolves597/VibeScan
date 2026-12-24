import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/theme.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';
import 'package:vibescan_frontend/core/theme/vs_shapes.dart';
import 'package:vibescan_frontend/core/theme/vs_text.dart';

List<Color> _spec(VsColors c) {
  return [
    c.background,
    c.surface,
    c.separator,
    c.label,
    c.secondaryLabel,
    c.tertiaryLabel,
    c.tint,
    c.codeBackground,
    c.codeText,
    c.fixBackground,
    c.fixText,
    c.glassFill,
    c.glassHairline,
  ];
}

List<Color> _severities(VsColors c) {
  return [c.critical, c.high, c.medium, c.low, c.info];
}

void main() {
  test('light and Graphite roles carry the spec hex values', () {
    const l = VsColors.light, d = VsColors.dark;
    const light = [
      Color(0xFFF2F2F7),
      Color(0xFFFFFFFF),
      Color(0x1F3C3C43),
      Color(0xFF1C1C1E),
      Color(0xFF6D6D72),
      Color(0xFF8E8E93),
      Color(0xFF0A7CFF),
      Color(0xFF1C1C1E),
      Color(0xFFF2F2F7),
      Color(0xFFE8F7EE),
      Color(0xFF1B7A3D),
      Color(0x8CFFFFFF),
      Color(0xBFFFFFFF),
    ];
    const dark = [
      Color(0xFF141416),
      Color(0xFF1F1F23),
      Color(0x14FFFFFF),
      Color(0xFFECECF1),
      Color(0xFFA9A9B3),
      Color(0xFF7D7D87),
      Color(0xFF6FA8FF),
      Color(0xFF0F0F11),
      Color(0xFFE3E3EA),
      Color(0xFF173125),
      Color(0xFF7BD49A),
      Color(0x8C28282E),
      Color(0x1FFFFFFF),
    ];
    expect(_spec(l), light);
    expect(_spec(d), dark);
    const lightSeverity = [
      Color(0xFFD70015),
      Color(0xFFE8590C),
      Color(0xFFC98A00),
      Color(0xFF3A7BD5),
      Color(0xFF8E8E93),
    ];
    const darkSeverity = [
      Color(0xFFEF6B6B),
      Color(0xFFF0995C),
      Color(0xFFE0C264),
      Color(0xFF78AEF5),
      Color(0xFF8D8D96),
    ];
    expect(_severities(l), lightSeverity);
    expect(_severities(d), darkSeverity);
    final status = [
      l.amber,
      l.amberBackground,
      l.failedBackground,
      d.amber,
      d.amberBackground,
      d.failedBackground,
    ];
    const expectedStatus = [
      Color(0xFFB7791F),
      Color(0xFFFFF4DC),
      Color(0xFFFFE5E5),
      Color(0xFFE0C264),
      Color(0xFF3A3217),
      Color(0xFF3D1C1C),
    ];
    expect(status, expectedStatus);
    expect(l.ok, l.fixText);
    expect(l.failed, l.critical);
    expect(l.failedText, l.criticalText);
  });

  test('AA text roles (plan decision 1)', () {
    const l = VsColors.light, d = VsColors.dark;
    final light = [
      l.tintText,
      l.tintFill,
      l.onTint,
      l.tertiaryText,
      l.amberText,
      l.criticalText,
      l.highText,
      l.mediumText,
      l.lowText,
      l.infoText,
    ];
    const expectedLight = [
      Color(0xFF0869D9),
      Color(0xFF0971E8),
      Color(0xFFFFFFFF),
      Color(0xFF6D6D71),
      Color(0xFF946219),
      Color(0xFFCE0014),
      Color(0xFFB74609),
      Color(0xFF916300),
      Color(0xFF326BB9),
      Color(0xFF6C6C70),
    ];
    expect(light, expectedLight);
    final dark = [
      d.tintText,
      d.tintFill,
      d.onTint,
      d.tertiaryText,
      d.amberText,
      d.infoText,
    ];
    const expectedDark = [
      Color(0xFF6FA8FF),
      Color(0xFF6FA8FF),
      Color(0xFF141416),
      Color(0xFF878791),
      Color(0xFFE0C264),
      Color(0xFF94949C),
    ];
    expect(dark, expectedDark);
  });

  test('severity helpers map every severity and fall back to info', () {
    const c = VsColors.light;
    expect(c.severity('critical'), c.critical);
    expect(c.severity('low'), c.low);
    expect(c.severity('weird'), c.info);
    expect(c.severityText('high'), c.highText);
    expect(c.severityText('weird'), c.infoText);
    final tinted = c.critical.withValues(alpha: 0.12);
    expect(c.pillBackground('critical'), Color.alphaBlend(tinted, c.surface));
  });

  test('VsColors copyWith and lerp behave like a ThemeExtension', () {
    const a = VsColors.light;
    final b = a.copyWith(tint: const Color(0xFF000000));
    expect(b.tint, const Color(0xFF000000));
    expect(b.surface, a.surface);
    expect(a.lerp(VsColors.dark, 0).background, a.background);
    expect(a.lerp(VsColors.dark, 1).background, VsColors.dark.background);
    expect(a.lerp(null, 0.5), same(a));
  });

  test('type ramp: five sizes, tracking on headings only', () {
    expect(VsText.title.fontSize, 22);
    expect(VsText.title.fontWeight, FontWeight.w700);
    expect(VsText.heading.fontSize, 17);
    expect(VsText.heading.fontWeight, FontWeight.w600);
    expect(VsText.body.fontSize, 14);
    expect(VsText.secondary.fontSize, 13);
    expect(VsText.caption.fontSize, 12);
    expect(VsText.caption.fontWeight, FontWeight.w500);
    expect(VsText.groupLabel.fontWeight, FontWeight.w600);
    // .06em at 12 px
    expect(VsText.groupLabel.letterSpacing, closeTo(0.72, 1e-9));
    // -0.01em to -0.03em
    expect(VsText.title.letterSpacing!, inInclusiveRange(-0.66, -0.22));
    expect(VsText.heading.letterSpacing!, inInclusiveRange(-0.51, -0.17));
    expect(VsText.body.letterSpacing ?? 0, 0);
    for (final b in Brightness.values) {
      final t = buildTheme(b).textTheme;
      final styles = [
        t.displayLarge,
        t.displayMedium,
        t.displaySmall,
        t.headlineLarge,
        t.headlineMedium,
        t.headlineSmall,
        t.titleLarge,
        t.titleMedium,
        t.titleSmall,
        t.bodyLarge,
        t.bodyMedium,
        t.bodySmall,
        t.labelLarge,
        t.labelMedium,
        t.labelSmall,
      ];
      for (final s in styles) {
        expect(const [22.0, 17.0, 14.0, 13.0, 12.0], contains(s!.fontSize));
        expect(s.fontFamily, 'Inter');
      }
    }
  });

  test('buildTheme wires the roles per brightness', () {
    final light = buildTheme(), dark = buildTheme(Brightness.dark);
    expect(light.extension<VsColors>(), VsColors.light);
    expect(dark.extension<VsColors>(), VsColors.dark);
    expect(light.scaffoldBackgroundColor, const Color(0xFFF2F2F7));
    expect(dark.scaffoldBackgroundColor, const Color(0xFF141416));
    expect(light.colorScheme.primary, VsColors.light.tintFill);
    expect(light.colorScheme.onPrimary, VsColors.light.onTint);
    expect(dark.colorScheme.surface, const Color(0xFF1F1F23));
    expect(VsShapes.ease, const Cubic(0.2, 0.8, 0.2, 1.0));
  });
}
