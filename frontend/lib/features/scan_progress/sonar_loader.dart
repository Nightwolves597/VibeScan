import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';

import '../../core/brand/sonar_mark.dart';
import '../../core/models.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_text.dart';

/// Where the loader's centre sits relative to the pointer.
const Offset kLoaderCursorOffset = Offset(70, 40);

/// Share of the remaining distance covered per frame.
const double kLoaderLerp = 0.12;

/// Edge of the square the Sonar mark is drawn in.
const double kLoaderSize = 120;

/// Room kept free under the mark for its caption.
const double kLoaderCaptionReserve = 32;

/// One easing step from [current] toward [target].
Offset trailStep(Offset current, Offset target, {double t = kLoaderLerp}) {
  return current + (target - current) * t;
}

double _clampAxis(double v, double lo, double hi, double mid) {
  if (lo > hi) return mid;
  return v.clamp(lo, hi).toDouble();
}

/// Keeps the mark (and its caption) inside [area]; an area too small for
/// the mark clamps to its centre.
Offset clampLoaderCentre(Offset c, Size area) {
  const half = kLoaderSize / 2;
  return Offset(
    _clampAxis(c.dx, half, area.width - half, area.width / 2),
    _clampAxis(
      c.dy,
      half,
      area.height - half - kLoaderCaptionReserve,
      area.height / 2,
    ),
  );
}

/// What the loader says under the mark for a scan phase.
String phaseCaption(String phase) => switch (phase) {
  'queued' => 'Waiting to start…',
  'extract' => 'Unpacking your project…',
  'inventory' => 'Looking through your files…',
  'bandit' => 'Running Bandit…',
  'semgrep' => 'Running Semgrep…',
  'analyzers' => 'Checking routes and settings…',
  'ai_triage' => 'Double-checking with the local AI…',
  'ai_review' => 'Reviewing with the local AI…',
  'summary' => 'Adding it all up…',
  'done' => 'Done',
  _ => escapeControlChars(phase),
};

/// The Sonar mark that eases toward the pointer (plus [kLoaderCursorOffset])
/// and drifts back to the middle when the pointer leaves. It never takes
/// pointer events and is hidden from semantics; controls sit above it.
class TrailingLoaderLayer extends StatefulWidget {
  const TrailingLoaderLayer({
    super.key,
    required this.pointer,
    required this.progress,
    required this.caption,
  });

  final ValueListenable<Offset?> pointer;
  final double progress;
  final String caption;

  @override
  State<TrailingLoaderLayer> createState() => _TrailingLoaderLayerState();
}

class _TrailingLoaderLayerState extends State<TrailingLoaderLayer>
    with SingleTickerProviderStateMixin {
  Ticker? _ticker;
  Size _area = Size.zero;
  Offset? _centre;
  bool _reduce = false;

  Offset get _home => Offset(_area.width / 2, _area.height / 2);

  Offset _target() {
    final p = widget.pointer.value;
    if (p == null) return _home;
    return clampLoaderCentre(p + kLoaderCursorOffset, _area);
  }

  @override
  void initState() {
    super.initState();
    widget.pointer.addListener(_kick);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final reduce = MediaQuery.disableAnimationsOf(context);
    if (reduce == _reduce) return;
    _reduce = reduce;
    if (reduce) {
      _ticker?.stop();
      _centre = null;
    } else {
      _kick();
    }
  }

  @override
  void didUpdateWidget(TrailingLoaderLayer old) {
    super.didUpdateWidget(old);
    if (old.pointer == widget.pointer) return;
    old.pointer.removeListener(_kick);
    widget.pointer.addListener(_kick);
    _kick();
  }

  @override
  void dispose() {
    widget.pointer.removeListener(_kick);
    _ticker?.dispose();
    super.dispose();
  }

  /// Starts easing when the centre is not yet at the target.
  void _kick() {
    if (!mounted || _reduce || _area.isEmpty) return;
    final centre = _centre ?? _home;
    if ((_target() - centre).distance <= 0.5) return;
    final ticker = _ticker ??= createTicker(_onTick);
    if (!ticker.isActive) ticker.start();
  }

  void _onTick(Duration elapsed) {
    final target = _target();
    final next = trailStep(_centre ?? _home, target);
    final arrived = (target - next).distance <= 0.5;
    setState(() {
      _centre = arrived ? target : next;
    });
    if (arrived) _ticker?.stop();
  }

  void _syncArea(Size area) {
    if (area == _area) return;
    _area = area;
    if (_reduce) return;
    _centre ??= _home;
    WidgetsBinding.instance.addPostFrameCallback((_) => _kick());
  }

  @override
  Widget build(BuildContext context) {
    return IgnorePointer(
      child: ExcludeSemantics(
        child: LayoutBuilder(
          builder: (context, constraints) {
            return _layer(constraints.biggest);
          },
        ),
      ),
    );
  }

  Widget _layer(Size area) {
    _syncArea(area);
    final colors = VsColors.of(context);
    final centre = _reduce ? _home : (_centre ?? _home);
    final captionWidth = math.min(240.0, math.max(0.0, area.width - 16));
    final maxLeft = math.max(8.0, area.width - captionWidth - 8);
    final left = (centre.dx - captionWidth / 2).clamp(8.0, maxLeft);
    return Stack(
      clipBehavior: Clip.none,
      children: [
        Positioned(
          left: centre.dx - kLoaderSize / 2,
          top: centre.dy - kLoaderSize / 2,
          child: SizedBox(
            key: const Key('sonar-loader'),
            width: kLoaderSize,
            height: kLoaderSize,
            child: _PulsingMark(progress: widget.progress),
          ),
        ),
        Positioned(
          left: left.toDouble(),
          top: centre.dy + kLoaderSize / 2 + 4,
          width: captionWidth,
          child: Text(
            widget.caption,
            textAlign: TextAlign.center,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: VsText.secondary.copyWith(color: colors.secondaryLabel),
          ),
        ),
      ],
    );
  }
}

/// The mark whose probe dot pulses 1.0 to 1.25 over 1200 ms (still when
/// the platform asks to reduce motion).
class _PulsingMark extends StatefulWidget {
  const _PulsingMark({required this.progress});

  final double progress;

  @override
  State<_PulsingMark> createState() => _PulsingMarkState();
}

class _PulsingMarkState extends State<_PulsingMark>
    with SingleTickerProviderStateMixin {
  late final AnimationController _pulse = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1200),
  );

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (MediaQuery.disableAnimationsOf(context)) {
      _pulse.stop();
      _pulse.value = 0;
    } else if (!_pulse.isAnimating) {
      _pulse.repeat(reverse: true);
    }
  }

  @override
  void dispose() {
    _pulse.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: _pulse,
      builder: (context, _) {
        final eased = Curves.easeInOut.transform(_pulse.value);
        return SonarMark(
          size: kLoaderSize,
          progress: widget.progress,
          dotScale: 1 + 0.25 * eased,
        );
      },
    );
  }
}
