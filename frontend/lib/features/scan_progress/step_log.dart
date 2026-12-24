import 'package:flutter/material.dart' hide StepState;
import 'package:go_router/go_router.dart';

import '../../core/brand/sonar_mark.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/responsive.dart';
import '../../core/status.dart';
import '../../core/theme.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import 'scan_page.dart';

/// Pipeline steps that are one scanner each; a finished scan reports every one
/// in `summary.scanners`, under the step's [_scannerKey].
const Set<String> kScannerSteps = {'bandit', 'semgrep', 'analyzers'};

/// The `summary.scanners` key of a scanner step: the Analyzers step reports
/// as `analyzer`, the others under their own name.
String _scannerKey(String phase) => phase == 'analyzers' ? 'analyzer' : phase;

enum StepState { done, skipped, failed, cancelled, active, pending }

@immutable
class StepView {
  const StepView({
    required this.phase,
    required this.label,
    required this.state,
    this.reason,
  });

  final String phase;
  final String label;
  final StepState state;
  final String? reason;
}

/// The first line of a backend error, escaped; null when there is none.
String? _firstLine(String? error) {
  if (error == null) return null;
  final line = error.trim().split(RegExp(r'\r?\n')).first.trim();
  return line.isEmpty ? null : escapeControlChars(line);
}

/// The pipeline steps of [scan] in the status vocabulary: a finished scan
/// whose scanner step did not run shows it as skipped, with the reason, so an
/// incomplete scan is never all green.
List<StepView> stepViews(ScanSummary scan) {
  final current = phaseStepIndex(scan.phase, scan.status);
  final summary = scan.summary;
  final banditSkipped = summary == null || summary.isIncomplete;
  final views = <StepView>[];
  for (var i = 0; i < kScanPagePhases.length; i++) {
    final phase = kScanPagePhases[i];
    var state = i < current ? StepState.done : StepState.pending;
    String? reason;
    if (scan.status == 'done') {
      state = StepState.done;
      final run = kScannerSteps.contains(phase)
          ? summary?.scanners[_scannerKey(phase)]
          : null;
      if (run != null) {
        switch (run.status) {
          case 'skipped':
            state = StepState.skipped;
            final code = run.skipCode;
            final why = code == null
                ? 'nothing could run'
                : coverageReasonCopy(code);
            reason = 'skipped: $why';
          case 'partial':
            reason = 'partial results';
        }
      } else if (phase == 'bandit' && banditSkipped) {
        state = StepState.skipped;
        reason = 'skipped: ${scan.incompleteReason ?? 'nothing could run'}';
      } else if (phase == 'semgrep' || phase == 'analyzers') {
        state = StepState.skipped;
        reason = 'skipped: not part of this scan';
      }
    } else if (i == current) {
      state = switch (scan.status) {
        'failed' => StepState.failed,
        'cancelled' => StepState.cancelled,
        _ => StepState.active,
      };
      if (state == StepState.failed) reason = _firstLine(scan.error);
    }
    views.add(
      StepView(
        phase: phase,
        label: phaseLabel(phase),
        state: state,
        reason: reason,
      ),
    );
  }
  return views;
}

/// The steps of a scan, one row each: a 32 px state circle, the step name and,
/// when there is one, the reason under it.
class PhaseStepper extends StatelessWidget {
  const PhaseStepper({super.key, required this.scan});

  final ScanSummary scan;

  @override
  Widget build(BuildContext context) {
    final views = stepViews(scan);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (var i = 0; i < views.length; i++)
          _StepRow(
            view: views[i],
            number: i + 1,
            progressPct: scan.progressPct,
          ),
      ],
    );
  }
}

class _StepRow extends StatelessWidget {
  const _StepRow({
    required this.view,
    required this.number,
    required this.progressPct,
  });

  final StepView view;
  final int number;
  final int progressPct;

  String get _word => switch (view.state) {
    StepState.done => 'done',
    StepState.skipped => 'skipped',
    StepState.failed => 'failed',
    StepState.cancelled => 'cancelled',
    StepState.active => 'in progress',
    StepState.pending => 'pending',
  };

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final reason = view.reason;
    final reasonColor = view.state == StepState.failed
        ? c.criticalText
        : c.amberText;
    final labelColor = view.state == StepState.pending
        ? c.tertiaryText
        : c.label;
    final spoken = '${view.label}: $_word';
    return Semantics(
      label: reason == null ? spoken : '$spoken, $reason',
      excludeSemantics: true,
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: VsShapes.minTarget),
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 6),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              _StepCircle(
                state: view.state,
                number: number,
                progressPct: progressPct,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: ConstrainedBox(
                  constraints: const BoxConstraints(minHeight: 32),
                  child: Column(
                    mainAxisAlignment: MainAxisAlignment.center,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        view.label,
                        style: VsText.caption.copyWith(color: labelColor),
                      ),
                      if (reason != null)
                        Text(
                          reason,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: VsText.caption.copyWith(color: reasonColor),
                        ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _StepCircle extends StatelessWidget {
  const _StepCircle({
    required this.state,
    required this.number,
    required this.progressPct,
  });

  final StepState state;
  final int number;
  final int progressPct;

  static const double _size = 32;

  Widget _disc(Color fill, Widget child) {
    return Container(
      width: _size,
      height: _size,
      alignment: Alignment.center,
      decoration: BoxDecoration(color: fill, shape: BoxShape.circle),
      child: child,
    );
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    switch (state) {
      case StepState.done:
        return _disc(
          c.fixBackground,
          Icon(Icons.check_rounded, size: 18, color: c.ok),
        );
      case StepState.skipped:
        final dash = VsText.heading.copyWith(color: c.amberText, height: 1);
        return _disc(c.amberBackground, Text('–', style: dash));
      case StepState.failed:
        return _disc(
          c.failedBackground,
          Icon(Icons.close_rounded, size: 18, color: c.critical),
        );
      case StepState.cancelled:
        return _disc(
          Color.alphaBlend(c.separator, c.surface),
          Icon(Icons.stop_rounded, size: 18, color: c.secondaryLabel),
        );
      case StepState.active:
        return SizedBox(
          width: _size,
          height: _size,
          child: Center(
            child: SonarMark(size: 24, progress: progressPct / 100),
          ),
        );
      case StepState.pending:
        return Container(
          width: _size,
          height: _size,
          alignment: Alignment.center,
          decoration: BoxDecoration(
            shape: BoxShape.circle,
            border: Border.all(color: c.separator, width: 2),
          ),
          child: Text(
            '$number',
            style: VsText.caption.copyWith(color: c.tertiaryText),
          ),
        );
    }
  }
}

/// Error card for failed/cancelled scans: backend error text plus a next step.
class ScanFailureCard extends StatelessWidget {
  const ScanFailureCard({super.key, required this.scan});

  final ScanSummary scan;

  static String hintFor(ScanSummary scan) => failureHint(scan);

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final cancelled = scan.status == 'cancelled';
    final title = cancelled ? 'Scan cancelled' : 'Scan failed';
    final error = scan.error;
    return DecoratedBox(
      key: const Key('scan-failure'),
      decoration: BoxDecoration(
        color: c.failedBackground,
        borderRadius: BorderRadius.circular(VsShapes.panelRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  cancelled ? Icons.stop_rounded : Icons.close_rounded,
                  color: c.criticalText,
                ),
                const SizedBox(width: 8),
                Text(
                  title,
                  style: VsText.heading.copyWith(color: c.criticalText),
                ),
              ],
            ),
            if (error != null && error.isNotEmpty) ...[
              const SizedBox(height: 8),
              SelectableText(
                escapeControlChars(error, keepWhitespace: true),
                style: kCodeStyle.copyWith(color: c.criticalText),
              ),
            ],
            const SizedBox(height: 8),
            Text(
              hintFor(scan),
              style: VsText.secondary.copyWith(color: c.label),
            ),
            const SizedBox(height: 12),
            OutlinedButton.icon(
              onPressed: () => context.go('/'),
              icon: const Icon(Icons.arrow_back),
              label: const Text('Back to dashboard'),
            ),
          ],
        ),
      ),
    );
  }
}

/// Newest events first, capped at [max]; the backend already caps at 50.
class EventList extends StatelessWidget {
  const EventList({super.key, required this.events, this.max = 10});

  final List<ScanEvent> events;
  final int max;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    // Finding events are toasts and the results page, never log rows.
    final log = events.where((e) => e.type != 'finding').toList();
    if (log.isEmpty) {
      return Text(
        'No events yet.',
        style: VsText.secondary.copyWith(color: c.secondaryLabel),
      );
    }
    final recent = log.reversed.take(max).toList(growable: false);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [for (final e in recent) _EventRow(event: e)],
    );
  }
}

class _EventRow extends StatelessWidget {
  const _EventRow({required this.event});

  final ScanEvent event;

  Widget _glyph(VsColors c) {
    switch (event.level) {
      case 'error':
        return Icon(Icons.close_rounded, size: 18, color: c.critical);
      case 'warn':
        final style = VsText.body.copyWith(
          color: c.amberText,
          fontWeight: FontWeight.w700,
          height: 1,
        );
        return Text('!', style: style);
      default:
        return Icon(Icons.info_outline, size: 18, color: c.secondaryLabel);
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final pct = event.progressPct;
    final meta =
        '${formatDateTime(event.ts)} · ${phaseLabel(event.phase)}'
        '${pct == null ? '' : ' · $pct%'}';
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(width: 20, height: 20, child: Center(child: _glyph(c))),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  escapeControlChars(event.message),
                  style: VsText.body.copyWith(color: c.label),
                ),
                Text(
                  meta,
                  style: VsText.caption.copyWith(color: c.secondaryLabel),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// The log of a finished scan: verdict, every step in the status vocabulary,
/// the failure card for failed or cancelled scans and the recent events.
class StepLogPage extends StatelessWidget {
  const StepLogPage({super.key, required this.scan});

  final ScanSummary scan;

  void _viewResults(BuildContext context) {
    final router = GoRouter.of(context);
    if (router.canPop()) {
      router.pop();
    } else {
      context.replace('/scans/${scan.id}/findings');
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final broken = scan.status == 'failed' || scan.status == 'cancelled';
    final started = relativeTime(scan.startedAt ?? scan.createdAt);
    final meta = '${escapeControlChars(scan.mode)} · started $started';
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: const Text('Step log'),
      ),
      body: ListView(
        padding: pagePadding(context),
        children: [
          VsPanel(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    StatusTile.forScan(scan),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            scan.title,
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                            style: VsText.heading.copyWith(color: c.label),
                          ),
                          const SizedBox(height: 2),
                          // A failed scan's reason is in the step and the failure card below.
                          StatusLabel(scan: scan, showReason: !broken),
                          const SizedBox(height: 2),
                          Text(
                            meta,
                            style: VsText.caption.copyWith(
                              color: c.secondaryLabel,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                FilledButton(
                  key: const Key('log-view-results'),
                  onPressed: () => _viewResults(context),
                  child: const Text('View results'),
                ),
              ],
            ),
          ),
          const SizedBox(height: 16),
          VsPanel(child: PhaseStepper(scan: scan)),
          if (broken) ...[
            const SizedBox(height: 16),
            ScanFailureCard(scan: scan),
          ],
          const SizedBox(height: 24),
          Text(
            'RECENT EVENTS',
            style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
          ),
          const SizedBox(height: 8),
          VsPanel(child: EventList(events: scan.events, max: 50)),
        ],
      ),
    );
  }
}
