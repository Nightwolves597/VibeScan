import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/appearance.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/status.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../ai/ai_status_line.dart';
import '../ai/rerun_button.dart';
import '../cleanup/delete_actions.dart';
import 'segments.dart';

String _things(int n) => n == 1 ? 'thing' : 'things';

/// The one-sentence answer at the top of the results page (spec section 6).
String verdictText(ScanSummary scan, SegmentCounts? counts) {
  final summary = scan.summary;
  switch (scanStateOf(scan)) {
    case ScanState.issues:
      final sev = summary?.bySeverity ?? const <String, int>{};
      final urgent = (sev['critical'] ?? 0) + (sev['high'] ?? 0);
      final fix = counts?.fixSoon ?? urgent + (sev['medium'] ?? 0);
      if (fix > 0) {
        return '$fix ${_things(fix)} to fix before you share this';
      }
      final minor = (sev['low'] ?? 0) + (sev['info'] ?? 0);
      final worth = counts?.worthALook ?? minor;
      if (worth > 0) {
        return '$worth ${_things(worth)} worth a look — nothing urgent';
      }
      return 'Everything here has been handled';
    case ScanState.clean:
      if ((summary?.total ?? 0) == 0) {
        return 'Nothing to fix — this scan came back clean';
      }
      return 'Everything here has been handled';
    case ScanState.nothingScanned:
      return 'Nothing was scanned: ${scanStateReason(scan)}';
    case ScanState.failed:
      final error = scan.error;
      final shown = error == null || error.isEmpty
          ? 'unknown error'
          : escapeControlChars(error);
      return 'Scan failed: $shown';
    case ScanState.cancelled:
      return 'This scan was cancelled';
    case ScanState.running:
      return 'Still scanning…';
  }
}

/// `1 file scanned` / `<n> files scanned`; null when the backend sent no
/// `files_scanned` (older scans).
String? filesScannedText(RiskSummary? summary) {
  final n = summary?.filesScanned;
  if (n == null) return null;
  return n == 1 ? '1 file scanned' : '$n files scanned';
}

class _RingPainter extends CustomPainter {
  const _RingPainter({
    required this.track,
    required this.arc,
    required this.fraction,
  });

  final Color track;
  final Color? arc;
  final double fraction;

  static const double _stroke = 7;

  @override
  void paint(Canvas canvas, Size size) {
    final inset = _stroke / 2;
    final rect = Rect.fromLTWH(
      inset,
      inset,
      size.width - _stroke,
      size.height - _stroke,
    );
    final trackPaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = _stroke
      ..color = track;
    canvas.drawArc(rect, 0, math.pi * 2, false, trackPaint);
    final color = arc;
    if (color == null || fraction <= 0) return;
    final arcPaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = _stroke
      ..strokeCap = StrokeCap.round
      ..color = color;
    canvas.drawArc(rect, -math.pi / 2, math.pi * 2 * fraction, false, arcPaint);
  }

  @override
  bool shouldRepaint(_RingPainter old) {
    return old.track != track || old.arc != arc || old.fraction != fraction;
  }
}

/// The scan's grade as a ring: the grade letter in the middle and an arc of
/// `risk / 100`. Scans without a grade show a glyph and no arc.
class GradeRing extends StatelessWidget {
  const GradeRing({super.key, required this.scan, this.size = 88});

  final ScanSummary scan;
  final double size;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final reduce = MediaQuery.disableAnimationsOf(context);
    final letterStyle = VsText.title.copyWith(
      fontSize: size * 0.4,
      height: 1,
      fontWeight: FontWeight.w700,
    );
    final iconSize = size * 0.42;
    final Color? arc;
    final double fraction;
    final String label;
    final Widget glyph;
    switch (scanStateOf(scan)) {
      case ScanState.issues:
      case ScanState.clean:
        final grade = scan.summary?.grade ?? '-';
        final risk = scan.summary?.risk ?? 0;
        label = 'Grade $grade, risk ${risk.toInt()}';
        arc = gradeColor(c, grade);
        fraction = (risk / 100).clamp(0.0, 1.0).toDouble();
        glyph = Text(
          grade,
          style: letterStyle.copyWith(color: gradeTextColor(c, grade)),
        );
      case ScanState.nothingScanned:
        label = 'Nothing scanned';
        arc = null;
        fraction = 0;
        glyph = Text('!', style: letterStyle.copyWith(color: c.amberText));
      case ScanState.failed:
        label = 'Failed';
        arc = null;
        fraction = 0;
        glyph = Icon(Icons.close_rounded, color: c.critical, size: iconSize);
      case ScanState.cancelled:
        label = 'Cancelled';
        arc = null;
        fraction = 0;
        glyph = Icon(
          Icons.stop_rounded,
          color: c.secondaryLabel,
          size: iconSize,
        );
      case ScanState.running:
        label = 'Scanning ${scan.progressPct} percent';
        arc = null;
        fraction = 0;
        glyph = StatusTile.forScan(scan, size: size * 0.5);
    }
    final ring = Semantics(
      label: label,
      excludeSemantics: true,
      child: SizedBox(
        width: size,
        height: size,
        child: CustomPaint(
          painter: _RingPainter(
            track: c.separator,
            arc: arc,
            fraction: fraction,
          ),
          child: Center(child: glyph),
        ),
      ),
    );
    return TweenAnimationBuilder<double>(
      tween: Tween<double>(begin: 0.85, end: 1),
      duration: reduce ? Duration.zero : VsShapes.normal,
      curve: VsShapes.ease,
      builder: (context, scale, child) {
        return Transform.scale(scale: scale, child: child);
      },
      child: ring,
    );
  }
}

/// Ring, verdict sentence, meta line, the Rescan / Export actions and a
/// trailing menu with Delete scan (which then leaves the deleted scan).
class VerdictRow extends ConsumerWidget {
  const VerdictRow({super.key, required this.scan, this.counts});

  final ScanSummary scan;
  final SegmentCounts? counts;

  String _metaLine(DateTime now) {
    final parts = <String?>[
      scan.title,
      filesScannedText(scan.summary),
      checksRanText(scan),
      relativeTime(scan.finishedAt ?? scan.createdAt, now: now),
    ];
    return parts.whereType<String>().join(' · ');
  }

  String get _rescanRoute {
    final project = scan.projectId;
    if (project == null) return '/scan/new';
    return '/scan/new?project=${Uri.encodeQueryComponent(project)}';
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final c = VsColors.of(context);
    final now = ref.watch(clockProvider)();
    final state = scanStateOf(scan);
    final showHint = state == ScanState.failed || state == ScanState.cancelled;
    return VsPanel(
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          GradeRing(scan: scan),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  verdictText(scan, counts),
                  style: VsText.title.copyWith(color: c.label),
                ),
                const SizedBox(height: 4),
                Text(
                  _metaLine(now),
                  style: VsText.secondary.copyWith(color: c.secondaryLabel),
                ),
                AiStatusLine(scan: scan),
                if (showHint) ...[
                  const SizedBox(height: 8),
                  Text(
                    failureHint(scan),
                    style: VsText.secondary.copyWith(color: c.secondaryLabel),
                  ),
                ],
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    Tooltip(
                      message: kRescanTooltip,
                      child: FilledButton.icon(
                        key: const Key('results-rescan'),
                        onPressed: () => context.push(_rescanRoute),
                        icon: const Icon(Icons.refresh),
                        label: const Text('Rescan'),
                      ),
                    ),
                    RerunAiButton(scan: scan),
                    Tooltip(
                      message: 'Exports arrive in a later update',
                      child: OutlinedButton.icon(
                        onPressed: null,
                        icon: const Icon(Icons.file_download_outlined),
                        label: const Text('Export'),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(width: 8),
          ScanRowMenu(
            scan: scan,
            onDeleted: () {
              if (context.mounted) goBackOr(context, '/');
            },
          ),
        ],
      ),
    );
  }
}
