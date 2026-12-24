import 'dart:math' as math;
import 'dart:ui' show Color;

double _linear(int channel8bit) {
  final c = channel8bit / 255;
  if (c <= 0.03928) return c / 12.92;
  return math.pow((c + 0.055) / 1.055, 2.4).toDouble();
}

/// WCAG 2.x relative luminance of the sRGB colour (alpha is ignored).
double relativeLuminance(Color c) {
  final r = _linear((c.r * 255).round());
  final g = _linear((c.g * 255).round());
  final b = _linear((c.b * 255).round());
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/// WCAG 2.x contrast ratio, 1.0 (identical) to 21.0 (black on white).
double contrastRatio(Color a, Color b) {
  final l1 = relativeLuminance(a);
  final l2 = relativeLuminance(b);
  return (math.max(l1, l2) + 0.05) / (math.min(l1, l2) + 0.05);
}
