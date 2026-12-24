import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/material.dart';

import '../../core/status.dart';
import '../../core/theme/vs_colors.dart';

const double _inset = 3;
const double _dotRadius = 2.5;
const double _tickRadius = 1.5;

double _xAt(int index, int count, double width) {
  if (count <= 1) return width / 2;
  return _inset + index * (width - 2 * _inset) / (count - 1);
}

double _yAt(int rank, double height) {
  return _inset + (height - 2 * _inset) * (1 - rank / 4);
}

/// Where each grade of [grades] is drawn inside [size]: x evenly spaced (a
/// single point is centred), better grades higher, 3 px from every edge. A
/// scan without a grade has no point.
List<Offset?> sparklinePoints(List<String?> grades, Size size) {
  final points = <Offset?>[];
  for (var i = 0; i < grades.length; i++) {
    final rank = gradeRank(grades[i]);
    if (rank == null) {
      points.add(null);
    } else {
      final x = _xAt(i, grades.length, size.width);
      points.add(Offset(x, _yAt(rank, size.height)));
    }
  }
  return points;
}

/// A small grade-over-time line: dots joined by a line that breaks at a scan
/// without a grade, which gets a hollow tick on the baseline instead.
class Sparkline extends StatelessWidget {
  const Sparkline({
    super.key,
    required this.grades,
    this.size = const Size(96, 28),
  });

  final List<String?> grades;
  final Size size;

  String get _label {
    if (grades.isEmpty) return 'No grades yet';
    final names = <String>[];
    for (final grade in grades) {
      names.add(gradeRank(grade) == null ? 'not graded' : grade!);
    }
    return 'Grades: ${names.join(', ')}';
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return Semantics(
      container: true,
      label: _label,
      child: CustomPaint(
        size: size,
        painter: _SparklinePainter(
          grades: grades,
          dot: c.tint,
          tick: c.tertiaryLabel,
        ),
      ),
    );
  }
}

class _SparklinePainter extends CustomPainter {
  _SparklinePainter({
    required this.grades,
    required this.dot,
    required this.tick,
  });

  final List<String?> grades;
  final Color dot;
  final Color tick;

  @override
  void paint(Canvas canvas, Size size) {
    final points = sparklinePoints(grades, size);
    final path = Path();
    var drawing = false;
    for (final point in points) {
      if (point == null) {
        drawing = false;
      } else if (drawing) {
        path.lineTo(point.dx, point.dy);
      } else {
        path.moveTo(point.dx, point.dy);
        drawing = true;
      }
    }
    final line = Paint()
      ..color = dot
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.5
      ..strokeJoin = StrokeJoin.round;
    canvas.drawPath(path, line);
    final fill = Paint()..color = dot;
    final hollow = Paint()
      ..color = tick
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1;
    for (var i = 0; i < points.length; i++) {
      final point = points[i];
      if (point == null) {
        final x = _xAt(i, points.length, size.width);
        final y = size.height - _inset;
        canvas.drawCircle(Offset(x, y), _tickRadius, hollow);
      } else {
        canvas.drawCircle(point, _dotRadius, fill);
      }
    }
  }

  @override
  bool shouldRepaint(_SparklinePainter oldDelegate) {
    return !listEquals(oldDelegate.grades, grades) ||
        oldDelegate.dot != dot ||
        oldDelegate.tick != tick;
  }
}
