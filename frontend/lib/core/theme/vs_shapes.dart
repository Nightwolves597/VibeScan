import 'package:flutter/material.dart';

/// Radii, elevation and motion constants (spec sections 4.3 and 4.4).
abstract final class VsShapes {
  static const double panelRadius = 14.0;
  static const double innerRadius = 10.0;
  static const double pillRadius = 999.0;
  static const double minTarget = 44.0;

  static const List<BoxShadow> lightShadow = [
    BoxShadow(color: Color(0x0D000000), offset: Offset(0, 1), blurRadius: 2),
  ];

  static const Cubic ease = Cubic(0.2, 0.8, 0.2, 1.0);
  static const Duration fast = Duration(milliseconds: 200);
  static const Duration normal = Duration(milliseconds: 250);
  static const Duration slow = Duration(milliseconds: 350);
}
