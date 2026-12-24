import 'package:flutter/material.dart';

import 'vs_colors.dart';

/// The type ramp (spec section 4.2): only 22 / 17 / 14 / 13 / 12, Inter,
/// negative tracking on headings only. Colour comes from the theme; widgets
/// apply `copyWith(color: ...)`. The group label is upper-cased by the widget.
abstract final class VsText {
  static const TextStyle title = TextStyle(
    fontFamily: 'Inter',
    fontSize: 22,
    fontWeight: FontWeight.w700,
    letterSpacing: -0.44,
  );
  static const TextStyle heading = TextStyle(
    fontFamily: 'Inter',
    fontSize: 17,
    fontWeight: FontWeight.w600,
    letterSpacing: -0.17,
  );
  static const TextStyle body = TextStyle(
    fontFamily: 'Inter',
    fontSize: 14,
    fontWeight: FontWeight.w400,
  );
  static const TextStyle secondary = TextStyle(
    fontFamily: 'Inter',
    fontSize: 13,
    fontWeight: FontWeight.w400,
  );
  static const TextStyle caption = TextStyle(
    fontFamily: 'Inter',
    fontSize: 12,
    fontWeight: FontWeight.w500,
  );
  static const TextStyle groupLabel = TextStyle(
    fontFamily: 'Inter',
    fontSize: 12,
    fontWeight: FontWeight.w600,
    letterSpacing: 0.72,
  );
}

/// Maps every Material text slot onto the ramp.
TextTheme textThemeFor(VsColors c) {
  final title = VsText.title.copyWith(color: c.label);
  final heading = VsText.heading.copyWith(color: c.label);
  final body = VsText.body.copyWith(color: c.label);
  final secondary = VsText.secondary.copyWith(color: c.secondaryLabel);
  final caption = VsText.caption.copyWith(color: c.secondaryLabel);
  return TextTheme(
    displayLarge: title,
    displayMedium: title,
    displaySmall: title,
    headlineLarge: title,
    headlineMedium: title,
    headlineSmall: title,
    titleLarge: title,
    titleMedium: heading,
    titleSmall: heading,
    bodyLarge: body,
    bodyMedium: body,
    bodySmall: secondary,
    labelLarge: body,
    labelMedium: caption,
    labelSmall: caption,
  );
}
