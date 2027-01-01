import 'dart:ui' as ui;

import 'package:flutter/material.dart';

import '../theme/vs_colors.dart';

/// One arc of the Sonar mark in the 64-unit viewBox (spec section 12.9).
typedef SonarArc = ({Offset start, Offset end, double radius});

/// The three arcs, ordered near to far.
const List<SonarArc> kSonarArcs = <SonarArc>[
  (start: Offset(26, 38), end: Offset(38, 38), radius: 8),
  (start: Offset(20, 30), end: Offset(44, 30), radius: 16),
  (start: Offset(14, 22), end: Offset(50, 22), radius: 24),
];

const double kSonarStroke = 5.5;
const Offset kSonarDot = Offset(32, 50);
const double kSonarDotRadius = 4.5;
const double _kViewBox = 64;

/// Stroke width of the shield mark in the 64-unit viewBox.
const double kShieldStroke = 5;

/// The two-tone palette of the mark: [near] is the near arc and the dot,
/// [far] the two outer arcs. Both are opaque (spec section 4.5).
@immutable
class SonarTone {
  const SonarTone({required this.near, required this.far});

  static const light = SonarTone(
    near: Color(0xFF0C9A86),
    far: Color(0xFF8DD3C8),
  );
  static const dark = SonarTone(
    near: Color(0xFF7FE0D0),
    far: Color(0xFF3F8F84),
  );

  /// On the app-icon tile: the near arc and dot are white, the outer arcs an
  /// opaque light teal, so the three strokes stay apart where they touch.
  static const onGradient = SonarTone(
    near: Color(0xFFFFFFFF),
    far: Color(0xFFBFEDE6),
  );

  final Color near;
  final Color far;

  static SonarTone of(BuildContext context) {
    return Theme.of(context).brightness == Brightness.dark ? dark : light;
  }

  @override
  bool operator ==(Object other) =>
      other is SonarTone && other.near == near && other.far == far;

  @override
  int get hashCode => Object.hash(near, far);
}

/// How much of the near, middle and far arc is lit for [progress] (0..1).
List<double> sonarLitFractions(double progress) {
  final p = progress.clamp(0.0, 1.0).toDouble();
  return [
    for (var i = 0; i < 3; i++) ((p - i / 3) * 3).clamp(0.0, 1.0).toDouble(),
  ];
}

class SonarPainter extends CustomPainter {
  const SonarPainter({
    required this.tone,
    required this.unlit,
    this.progress = 1.0,
    this.dotScale = 1.0,
  });

  final SonarTone tone;
  final Color unlit;
  final double progress;
  final double dotScale;

  @override
  void paint(Canvas canvas, Size size) {
    final side = size.shortestSide;
    if (side <= 0) return;
    final k = side / _kViewBox;
    final origin = Offset((size.width - side) / 2, (size.height - side) / 2);
    Offset at(Offset p) => origin + p * k;
    // Inner glyph (</>) scales around the shield centre; the loader pulses it.
    Offset inner(Offset p) =>
        at(const Offset(32, 32) + (p - const Offset(32, 32)) * dotScale);

    Path poly(List<Offset> pts, Offset Function(Offset) map) {
      final path = Path()..moveTo(map(pts.first).dx, map(pts.first).dy);
      for (final q in pts.skip(1)) {
        path.lineTo(map(q).dx, map(q).dy);
      }
      return path;
    }

    // Part 0: the code brackets, part 1: the slash, part 2: the shield outline.
    final brackets =
        poly(const [Offset(25, 24), Offset(18, 32), Offset(25, 40)], inner)
          ..addPath(
            poly(const [Offset(39, 24), Offset(46, 32), Offset(39, 40)], inner),
            Offset.zero,
          );
    final slash = poly(const [Offset(35, 21), Offset(29, 43)], inner);
    final s0 = at(const Offset(32, 6));
    final shield = Path()
      ..moveTo(s0.dx, s0.dy)
      ..cubicTo(
        at(const Offset(40, 10)).dx,
        at(const Offset(40, 10)).dy,
        at(const Offset(46, 11)).dx,
        at(const Offset(46, 11)).dy,
        at(const Offset(53, 11)).dx,
        at(const Offset(53, 11)).dy,
      )
      ..lineTo(at(const Offset(53, 30)).dx, at(const Offset(53, 30)).dy)
      ..cubicTo(
        at(const Offset(53, 44)).dx,
        at(const Offset(53, 44)).dy,
        at(const Offset(44, 53)).dx,
        at(const Offset(44, 53)).dy,
        at(const Offset(32, 58)).dx,
        at(const Offset(32, 58)).dy,
      )
      ..cubicTo(
        at(const Offset(20, 53)).dx,
        at(const Offset(20, 53)).dy,
        at(const Offset(11, 44)).dx,
        at(const Offset(11, 44)).dy,
        at(const Offset(11, 30)).dx,
        at(const Offset(11, 30)).dy,
      )
      ..lineTo(at(const Offset(11, 11)).dx, at(const Offset(11, 11)).dy)
      ..cubicTo(
        at(const Offset(18, 11)).dx,
        at(const Offset(18, 11)).dy,
        at(const Offset(24, 10)).dx,
        at(const Offset(24, 10)).dy,
        s0.dx,
        s0.dy,
      )
      ..close();
    final parts = <Path>[brackets, slash, shield];
    final colors = <Color>[tone.near, tone.far, tone.near];

    final fractions = sonarLitFractions(progress);
    final stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = kShieldStroke * k
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;

    stroke.color = unlit;
    for (var i = 0; i < parts.length; i++) {
      if (fractions[i] < 1) canvas.drawPath(parts[i], stroke);
    }
    for (var i = 0; i < parts.length; i++) {
      final f = fractions[i];
      if (f <= 0) continue;
      stroke.color = colors[i];
      if (f >= 1) {
        canvas.drawPath(parts[i], stroke);
      } else {
        final metrics = parts[i].computeMetrics().toList();
        final total = metrics.fold<double>(0, (a, m) => a + m.length);
        var left = total * f;
        for (final m in metrics) {
          if (left <= 0) break;
          canvas.drawPath(
            m.extractPath(0, left.clamp(0, m.length).toDouble()),
            stroke,
          );
          left -= m.length;
        }
      }
    }
  }

  @override
  bool shouldRepaint(SonarPainter old) {
    return old.tone != tone ||
        old.unlit != unlit ||
        old.progress != progress ||
        old.dotScale != dotScale;
  }
}

class SonarMark extends StatelessWidget {
  const SonarMark({
    super.key,
    this.size = 28,
    this.progress = 1.0,
    this.tone,
    this.dotScale = 1.0,
    this.semanticLabel = 'VibeScan',
  });

  final double size;
  final double progress;
  final SonarTone? tone;
  final double dotScale;
  final String semanticLabel;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      label: semanticLabel,
      image: true,
      child: CustomPaint(
        size: Size.square(size),
        painter: SonarPainter(
          tone: tone ?? SonarTone.of(context),
          unlit: VsColors.of(context).separator,
          progress: progress,
          dotScale: dotScale,
        ),
      ),
    );
  }
}

/// The brand teal: the app-icon gradient's start and the waiting-screen wash.
const Color kBrandTeal = Color(0xFF0FB5A0);

const List<Color> kAppIconGradient = [kBrandTeal, Color(0xFF0A7CFF)];

/// Paints the app icon tile: gradient, rounded unless [maskable], two-tone
/// shield mark (white shield and brackets, light teal slash).
void paintAppIcon(Canvas canvas, double size, {bool maskable = false}) {
  const from = Offset.zero;
  final to = Offset(size, size);
  final shader = ui.Gradient.linear(from, to, kAppIconGradient);
  final tile = Paint()..shader = shader;
  if (maskable) {
    canvas.drawRect(from & Size.square(size), tile);
  } else {
    final radius = Radius.circular(size * 22 / 96);
    canvas.drawRRect(RRect.fromLTRBR(0, 0, size, size, radius), tile);
  }
  final box = size * (maskable ? 0.5 : 0.62);
  final inset = (size - box) / 2;
  const painter = SonarPainter(
    tone: SonarTone.onGradient,
    unlit: Color(0xFFFFFFFF),
  );
  canvas.save();
  canvas.translate(inset, inset);
  painter.paint(canvas, Size.square(box));
  canvas.restore();
}

class SonarAppIcon extends StatelessWidget {
  const SonarAppIcon({super.key, this.size = 96, this.maskable = false});

  final double size;
  final bool maskable;

  @override
  Widget build(BuildContext context) {
    return CustomPaint(
      size: Size.square(size),
      painter: _AppIconPainter(maskable),
    );
  }
}

class _AppIconPainter extends CustomPainter {
  const _AppIconPainter(this.maskable);

  final bool maskable;

  @override
  void paint(Canvas canvas, Size size) {
    paintAppIcon(canvas, size.shortestSide, maskable: maskable);
  }

  @override
  bool shouldRepaint(_AppIconPainter old) => old.maskable != maskable;
}
