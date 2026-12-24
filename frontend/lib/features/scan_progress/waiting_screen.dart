import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../core/brand/sonar_mark.dart' show kBrandTeal;
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../ai/waiting_caption.dart';
import 'glass_toast.dart';
import 'sonar_loader.dart';
import 'step_log.dart';

/// How long the finished screen stays up before results open.
const Duration kCompleteHold = Duration(milliseconds: 600);

const double _kControlInset = 24;
const double _kToastTop = _kControlInset + VsShapes.minTarget + 8;
const double _kBottomBand = _kControlInset + VsShapes.minTarget + 16;

/// The screen shown while a scan runs: a Sonar mark that trails the cursor,
/// live finding notifications, a percentage pill and an optional step log.
/// Every control sits above the loader layer, which ignores the pointer.
class WaitingScreen extends StatefulWidget {
  const WaitingScreen({
    super.key,
    required this.scan,
    required this.onCancel,
    this.complete = false,
  });

  final ScanSummary scan;
  final VoidCallback onCancel;

  /// True during the short hold after the scan finished: fill at 100 %.
  final bool complete;

  @override
  State<WaitingScreen> createState() => _WaitingScreenState();
}

class _WaitingScreenState extends State<WaitingScreen> {
  final ValueNotifier<Offset?> _pointer = ValueNotifier<Offset?>(null);
  bool _showLog = false;

  @override
  void dispose() {
    _pointer.dispose();
    super.dispose();
  }

  void _toggleLog() {
    setState(() {
      _showLog = !_showLog;
    });
  }

  @override
  Widget build(BuildContext context) {
    final colors = VsColors.of(context);
    return Scaffold(
      backgroundColor: colors.background,
      appBar: AppBar(
        backgroundColor: Colors.transparent,
        surfaceTintColor: Colors.transparent,
        scrolledUnderElevation: 0,
        leading: const AppBackButton(fallback: '/'),
        title: Text(widget.scan.title),
      ),
      body: LayoutBuilder(
        builder: (context, constraints) {
          return MouseRegion(
            onHover: (event) => _pointer.value = event.localPosition,
            onExit: (_) => _pointer.value = null,
            child: _stack(context, constraints.maxHeight),
          );
        },
      ),
    );
  }

  Widget _stack(BuildContext context, double height) {
    final colors = VsColors.of(context);
    final scan = widget.scan;
    final complete = widget.complete;
    final pct = complete ? 100 : scan.progressPct;
    final phase = complete ? 'done' : scan.phase;
    final findings = scan.events
        .map((e) => e.findingEvent)
        .whereType<FindingEvent>()
        .toList();
    final screenWidth = MediaQuery.sizeOf(context).width;
    final panelWidth = math.min(420.0, screenWidth - 2 * _kControlInset);
    return Stack(
      fit: StackFit.expand,
      children: [
        Positioned.fill(
          child: _Wash(
            color: colors.tint,
            alpha: 0.16,
            center: const Alignment(-0.7, -0.6),
          ),
        ),
        Positioned.fill(
          child: const _Wash(
            color: kBrandTeal,
            alpha: 0.12,
            center: Alignment(0.7, 0.7),
          ),
        ),
        Positioned.fill(
          child: TrailingLoaderLayer(
            pointer: _pointer,
            progress: complete ? 1 : pct / 100,
            caption: waitingCaption(scan) ?? phaseCaption(phase),
          ),
        ),
        if (!complete)
          Positioned(
            top: _kControlInset,
            right: _kControlInset,
            child: _FloatingButton(
              key: const Key('scan-cancel'),
              icon: Icons.stop_rounded,
              label: 'Cancel',
              onPressed: widget.onCancel,
            ),
          ),
        Positioned(
          top: _kToastTop,
          right: _kControlInset,
          child: ConstrainedBox(
            constraints: BoxConstraints(
              maxHeight: math.max(0.0, height - _kToastTop - _kBottomBand),
            ),
            child: SingleChildScrollView(child: ToastStack(events: findings)),
          ),
        ),
        if (_showLog)
          Positioned(
            left: _kControlInset,
            bottom: _kBottomBand,
            width: panelWidth,
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxHeight: math.max(0.0, height - _kBottomBand - 16),
              ),
              child: VsPanel(
                floating: true,
                padding: const EdgeInsets.all(12),
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      PhaseStepper(scan: scan),
                      const SizedBox(height: 12),
                      EventList(events: scan.events),
                    ],
                  ),
                ),
              ),
            ),
          ),
        Positioned(
          left: _kControlInset,
          bottom: _kControlInset,
          child: _FloatingButton(
            key: const Key('scan-show-log'),
            icon: Icons.list_alt_rounded,
            label: _showLog ? 'Hide step log' : 'Show step log',
            onPressed: _toggleLog,
          ),
        ),
        Positioned(
          right: _kControlInset,
          bottom: _kControlInset,
          child: _PercentPill(pct: pct),
        ),
      ],
    );
  }
}

/// A soft radial glow in the background.
class _Wash extends StatelessWidget {
  const _Wash({required this.color, required this.alpha, required this.center});

  final Color color;
  final double alpha;
  final Alignment center;

  @override
  Widget build(BuildContext context) {
    return IgnorePointer(
      child: DecoratedBox(
        decoration: BoxDecoration(
          gradient: RadialGradient(
            center: center,
            radius: 0.6,
            colors: [
              color.withValues(alpha: alpha),
              color.withValues(alpha: 0),
            ],
          ),
        ),
      ),
    );
  }
}

/// A pill-shaped floating button, at least 44 px tall.
class _FloatingButton extends StatelessWidget {
  const _FloatingButton({
    super.key,
    required this.icon,
    required this.label,
    required this.onPressed,
  });

  final IconData icon;
  final String label;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) {
    final colors = VsColors.of(context);
    final radius = BorderRadius.circular(VsShapes.pillRadius);
    return VsPanel(
      floating: true,
      radius: VsShapes.pillRadius,
      padding: EdgeInsets.zero,
      child: Material(
        type: MaterialType.transparency,
        child: InkWell(
          onTap: onPressed,
          borderRadius: radius,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: VsShapes.minTarget),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(icon, size: 18, color: colors.tintText),
                  const SizedBox(width: 8),
                  Text(
                    label,
                    style: VsText.body.copyWith(color: colors.tintText),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// A 3 px bar and the percentage, announced as one value.
class _PercentPill extends StatelessWidget {
  const _PercentPill({required this.pct});

  final int pct;

  @override
  Widget build(BuildContext context) {
    final colors = VsColors.of(context);
    return Semantics(
      label: 'Scanning $pct percent',
      child: ExcludeSemantics(
        child: VsPanel(
          key: const Key('scan-pill'),
          floating: true,
          radius: VsShapes.pillRadius,
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              SizedBox(
                width: 96,
                child: LinearProgressIndicator(
                  value: pct / 100,
                  minHeight: 3,
                  color: colors.tint,
                  backgroundColor: colors.separator,
                  borderRadius: BorderRadius.circular(2),
                ),
              ),
              const SizedBox(width: 12),
              Text(
                '$pct %',
                style: VsText.secondary.copyWith(color: colors.label),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
