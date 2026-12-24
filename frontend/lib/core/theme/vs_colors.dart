import 'package:flutter/material.dart';

Color _mix(Color a, Color b, double t) => Color.lerp(a, b, t)!;

/// Semantic colour roles (spec section 4.1) plus the AA text roles of plan
/// decision 1. Spec roles keep their hex for fills, edges, rings, icons and
/// the logo; text uses the `*Text` roles, which are darkened or lightened
/// until they reach 4.5:1 on background, surface and the 12 % pill.
@immutable
class VsColors extends ThemeExtension<VsColors> {
  const VsColors({
    required this.background,
    required this.surface,
    required this.separator,
    required this.label,
    required this.secondaryLabel,
    required this.tertiaryLabel,
    required this.tint,
    required this.codeBackground,
    required this.codeText,
    required this.fixBackground,
    required this.fixText,
    required this.glassFill,
    required this.glassHairline,
    required this.critical,
    required this.high,
    required this.medium,
    required this.low,
    required this.info,
    required this.amber,
    required this.amberBackground,
    required this.failedBackground,
    required this.tintText,
    required this.tintFill,
    required this.onTint,
    required this.tertiaryText,
    required this.amberText,
    required this.criticalText,
    required this.highText,
    required this.mediumText,
    required this.lowText,
    required this.infoText,
  });

  final Color background;
  final Color surface;
  final Color separator;
  final Color label;
  final Color secondaryLabel;
  final Color tertiaryLabel;
  final Color tint;
  final Color codeBackground;
  final Color codeText;
  final Color fixBackground;
  final Color fixText;
  final Color glassFill;
  final Color glassHairline;
  final Color critical;
  final Color high;
  final Color medium;
  final Color low;
  final Color info;
  final Color amber;
  final Color amberBackground;
  final Color failedBackground;
  final Color tintText;
  final Color tintFill;
  final Color onTint;
  final Color tertiaryText;
  final Color amberText;
  final Color criticalText;
  final Color highText;
  final Color mediumText;
  final Color lowText;
  final Color infoText;

  static const VsColors light = VsColors(
    background: Color(0xFFF2F2F7),
    surface: Color(0xFFFFFFFF),
    separator: Color(0x1F3C3C43),
    label: Color(0xFF1C1C1E),
    secondaryLabel: Color(0xFF6D6D72),
    tertiaryLabel: Color(0xFF8E8E93),
    tint: Color(0xFF0A7CFF),
    codeBackground: Color(0xFF1C1C1E),
    codeText: Color(0xFFF2F2F7),
    fixBackground: Color(0xFFE8F7EE),
    fixText: Color(0xFF1B7A3D),
    glassFill: Color(0x8CFFFFFF),
    glassHairline: Color(0xBFFFFFFF),
    critical: Color(0xFFD70015),
    high: Color(0xFFE8590C),
    medium: Color(0xFFC98A00),
    low: Color(0xFF3A7BD5),
    info: Color(0xFF8E8E93),
    amber: Color(0xFFB7791F),
    amberBackground: Color(0xFFFFF4DC),
    failedBackground: Color(0xFFFFE5E5),
    tintText: Color(0xFF0869D9),
    tintFill: Color(0xFF0971E8),
    onTint: Color(0xFFFFFFFF),
    tertiaryText: Color(0xFF6D6D71),
    amberText: Color(0xFF946219),
    criticalText: Color(0xFFCE0014),
    highText: Color(0xFFB74609),
    mediumText: Color(0xFF916300),
    lowText: Color(0xFF326BB9),
    infoText: Color(0xFF6C6C70),
  );

  static const VsColors dark = VsColors(
    background: Color(0xFF141416),
    surface: Color(0xFF1F1F23),
    separator: Color(0x14FFFFFF),
    label: Color(0xFFECECF1),
    secondaryLabel: Color(0xFFA9A9B3),
    tertiaryLabel: Color(0xFF7D7D87),
    tint: Color(0xFF6FA8FF),
    codeBackground: Color(0xFF0F0F11),
    codeText: Color(0xFFE3E3EA),
    fixBackground: Color(0xFF173125),
    fixText: Color(0xFF7BD49A),
    glassFill: Color(0x8C28282E),
    glassHairline: Color(0x1FFFFFFF),
    critical: Color(0xFFEF6B6B),
    high: Color(0xFFF0995C),
    medium: Color(0xFFE0C264),
    low: Color(0xFF78AEF5),
    info: Color(0xFF8D8D96),
    amber: Color(0xFFE0C264),
    amberBackground: Color(0xFF3A3217),
    failedBackground: Color(0xFF3D1C1C),
    tintText: Color(0xFF6FA8FF),
    tintFill: Color(0xFF6FA8FF),
    onTint: Color(0xFF141416),
    tertiaryText: Color(0xFF878791),
    amberText: Color(0xFFE0C264),
    criticalText: Color(0xFFEF6B6B),
    highText: Color(0xFFF0995C),
    mediumText: Color(0xFFE0C264),
    lowText: Color(0xFF78AEF5),
    infoText: Color(0xFF94949C),
  );

  /// The colours of the nearest [Theme]; falls back to [light] outside one.
  static VsColors of(BuildContext context) =>
      Theme.of(context).extension<VsColors>() ?? light;

  /// "Fixed / done" green.
  Color get ok => fixText;

  /// "Scan failed" red (glyphs, rings).
  Color get failed => critical;

  /// "Scan failed" red as text.
  Color get failedText => criticalText;

  /// Severity fill colour; an unknown severity reads as info.
  Color severity(String s) => switch (s) {
    'critical' => critical,
    'high' => high,
    'medium' => medium,
    'low' => low,
    _ => info,
  };

  /// Severity colour that passes AA as text; unknown reads as info.
  Color severityText(String s) => switch (s) {
    'critical' => criticalText,
    'high' => highText,
    'medium' => mediumText,
    'low' => lowText,
    _ => infoText,
  };

  /// The severity colour at 12 % over [surface].
  Color pillBackground(String s) =>
      Color.alphaBlend(severity(s).withValues(alpha: 0.12), surface);

  @override
  VsColors copyWith({
    Color? background,
    Color? surface,
    Color? separator,
    Color? label,
    Color? secondaryLabel,
    Color? tertiaryLabel,
    Color? tint,
    Color? codeBackground,
    Color? codeText,
    Color? fixBackground,
    Color? fixText,
    Color? glassFill,
    Color? glassHairline,
    Color? critical,
    Color? high,
    Color? medium,
    Color? low,
    Color? info,
    Color? amber,
    Color? amberBackground,
    Color? failedBackground,
    Color? tintText,
    Color? tintFill,
    Color? onTint,
    Color? tertiaryText,
    Color? amberText,
    Color? criticalText,
    Color? highText,
    Color? mediumText,
    Color? lowText,
    Color? infoText,
  }) {
    return VsColors(
      background: background ?? this.background,
      surface: surface ?? this.surface,
      separator: separator ?? this.separator,
      label: label ?? this.label,
      secondaryLabel: secondaryLabel ?? this.secondaryLabel,
      tertiaryLabel: tertiaryLabel ?? this.tertiaryLabel,
      tint: tint ?? this.tint,
      codeBackground: codeBackground ?? this.codeBackground,
      codeText: codeText ?? this.codeText,
      fixBackground: fixBackground ?? this.fixBackground,
      fixText: fixText ?? this.fixText,
      glassFill: glassFill ?? this.glassFill,
      glassHairline: glassHairline ?? this.glassHairline,
      critical: critical ?? this.critical,
      high: high ?? this.high,
      medium: medium ?? this.medium,
      low: low ?? this.low,
      info: info ?? this.info,
      amber: amber ?? this.amber,
      amberBackground: amberBackground ?? this.amberBackground,
      failedBackground: failedBackground ?? this.failedBackground,
      tintText: tintText ?? this.tintText,
      tintFill: tintFill ?? this.tintFill,
      onTint: onTint ?? this.onTint,
      tertiaryText: tertiaryText ?? this.tertiaryText,
      amberText: amberText ?? this.amberText,
      criticalText: criticalText ?? this.criticalText,
      highText: highText ?? this.highText,
      mediumText: mediumText ?? this.mediumText,
      lowText: lowText ?? this.lowText,
      infoText: infoText ?? this.infoText,
    );
  }

  @override
  VsColors lerp(ThemeExtension<VsColors>? other, double t) {
    if (other is! VsColors) return this;
    return VsColors(
      background: _mix(background, other.background, t),
      surface: _mix(surface, other.surface, t),
      separator: _mix(separator, other.separator, t),
      label: _mix(label, other.label, t),
      secondaryLabel: _mix(secondaryLabel, other.secondaryLabel, t),
      tertiaryLabel: _mix(tertiaryLabel, other.tertiaryLabel, t),
      tint: _mix(tint, other.tint, t),
      codeBackground: _mix(codeBackground, other.codeBackground, t),
      codeText: _mix(codeText, other.codeText, t),
      fixBackground: _mix(fixBackground, other.fixBackground, t),
      fixText: _mix(fixText, other.fixText, t),
      glassFill: _mix(glassFill, other.glassFill, t),
      glassHairline: _mix(glassHairline, other.glassHairline, t),
      critical: _mix(critical, other.critical, t),
      high: _mix(high, other.high, t),
      medium: _mix(medium, other.medium, t),
      low: _mix(low, other.low, t),
      info: _mix(info, other.info, t),
      amber: _mix(amber, other.amber, t),
      amberBackground: _mix(amberBackground, other.amberBackground, t),
      failedBackground: _mix(failedBackground, other.failedBackground, t),
      tintText: _mix(tintText, other.tintText, t),
      tintFill: _mix(tintFill, other.tintFill, t),
      onTint: _mix(onTint, other.onTint, t),
      tertiaryText: _mix(tertiaryText, other.tertiaryText, t),
      amberText: _mix(amberText, other.amberText, t),
      criticalText: _mix(criticalText, other.criticalText, t),
      highText: _mix(highText, other.highText, t),
      mediumText: _mix(mediumText, other.mediumText, t),
      lowText: _mix(lowText, other.lowText, t),
      infoText: _mix(infoText, other.infoText, t),
    );
  }
}
