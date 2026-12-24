import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/brand/sonar_mark.dart';
import '../../core/explainers.dart';
import '../../core/families.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/remediation.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

/// Toasts shown before the rest collapse into a "+N more" button.
const int kMaxVisibleToasts = 4;

String _meta(FindingEvent event) {
  final file = event.file;
  final line = event.line;
  final parts = <String>[
    if (file != null && file.isNotEmpty) escapeControlChars(file),
    if (line != null) 'line $line',
    severityLabel(event.severity),
  ];
  return parts.join(' · ');
}

/// One live finding notification: the logo on a severity-tinted tile, the
/// escaped title and where it is. Tapping expands why and how to fix it.
class GlassToast extends ConsumerWidget {
  const GlassToast({
    super.key,
    required this.event,
    required this.expanded,
    required this.onTap,
    required this.onDismiss,
  });

  final FindingEvent event;
  final bool expanded;
  final VoidCallback onTap;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final colors = VsColors.of(context);
    final screenWidth = MediaQuery.sizeOf(context).width;
    final width = math.min(360.0, screenWidth - 32);
    final tile = Container(
      width: 32,
      height: 32,
      alignment: Alignment.center,
      decoration: BoxDecoration(
        color: colors.pillBackground(event.severity),
        borderRadius: BorderRadius.circular(8),
      ),
      child: const ExcludeSemantics(child: SonarMark(size: 20)),
    );
    final head = Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(padding: const EdgeInsets.only(top: 4), child: tile),
        const SizedBox(width: 12),
        Expanded(
          child: Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  escapeControlChars(event.title),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: VsText.body.copyWith(
                    color: colors.label,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  _meta(event),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: VsText.caption.copyWith(color: colors.secondaryLabel),
                ),
              ],
            ),
          ),
        ),
        IconButton(
          icon: const Icon(Icons.close, size: 18),
          tooltip: 'Dismiss',
          onPressed: onDismiss,
        ),
      ],
    );
    final content = Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        head,
        if (expanded) _ToastDetail(findingId: event.findingId),
      ],
    );
    final radius = BorderRadius.circular(VsShapes.panelRadius);
    final card = VsPanel(
      floating: true,
      padding: EdgeInsets.zero,
      child: Material(
        type: MaterialType.transparency,
        child: InkWell(
          onTap: onTap,
          borderRadius: radius,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(12, 8, 4, 12),
            child: content,
          ),
        ),
      ),
    );
    final sized = SizedBox(width: width, child: card);
    if (MediaQuery.disableAnimationsOf(context)) return sized;
    return TweenAnimationBuilder<double>(
      tween: Tween<double>(begin: 24, end: 0),
      duration: VsShapes.normal,
      curve: VsShapes.ease,
      builder: (context, dx, child) {
        return Transform.translate(offset: Offset(dx, 0), child: child);
      },
      child: sized,
    );
  }
}

class _ToastDetail extends ConsumerWidget {
  const _ToastDetail({required this.findingId});

  final int findingId;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final colors = VsColors.of(context);
    final style = VsText.secondary.copyWith(color: colors.secondaryLabel);
    final finding = ref.watch(findingProvider(findingId));
    final Widget body = finding.when(
      loading: () => const SizedBox.shrink(),
      error: (error, _) {
        return Text('Details appear when the scan finishes.', style: style);
      },
      data: (f) {
        final parts = splitRemediation(f.remediation);
        // Bandit findings carry no fix text: fall back to the family advice.
        final family = familyFor(f.ruleId)?.id;
        final advice = parts.fix.isNotEmpty
            ? parts.fix
            : kExplainers[family]?.avoid ?? '';
        final fix = advice.split('\n').first.trim();
        return Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (parts.why.isNotEmpty) Text(parts.why, style: style),
            if (fix.isNotEmpty) ...[
              const SizedBox(height: 4),
              Text(fix, style: style),
            ],
          ],
        );
      },
    );
    return Padding(
      padding: const EdgeInsets.fromLTRB(44, 8, 8, 0),
      child: body,
    );
  }
}

/// The newest live findings, newest first, at most [kMaxVisibleToasts]
/// before a "+N more" button. One toast is expanded at a time.
class ToastStack extends StatefulWidget {
  const ToastStack({super.key, required this.events});

  final List<FindingEvent> events;

  @override
  State<ToastStack> createState() => _ToastStackState();
}

class _ToastStackState extends State<ToastStack> {
  final Set<int> _dismissed = <int>{};
  int? _expanded;
  bool _showAll = false;

  void _toggleExpanded(int id) {
    setState(() {
      _expanded = _expanded == id ? null : id;
    });
  }

  void _dismiss(int id) {
    setState(() {
      _dismissed.add(id);
      if (_expanded == id) _expanded = null;
    });
  }

  void _toggleAll() {
    setState(() {
      _showAll = !_showAll;
    });
  }

  @override
  Widget build(BuildContext context) {
    final seen = <int>{};
    final live = <FindingEvent>[
      for (final e in widget.events.reversed)
        if (!_dismissed.contains(e.findingId) && seen.add(e.findingId)) e,
    ];
    final shown = _showAll ? live : live.take(kMaxVisibleToasts).toList();
    final hidden = live.length - shown.length;
    final showButton = live.length > kMaxVisibleToasts;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.end,
      children: [
        for (final e in shown)
          Padding(
            key: ValueKey<int>(e.findingId),
            padding: const EdgeInsets.only(bottom: 8),
            child: GlassToast(
              event: e,
              expanded: _expanded == e.findingId,
              onTap: () => _toggleExpanded(e.findingId),
              onDismiss: () => _dismiss(e.findingId),
            ),
          ),
        if (showButton)
          TextButton(
            key: const Key('toasts-more'),
            onPressed: _toggleAll,
            child: Text(_showAll ? 'Show fewer' : '+$hidden more'),
          ),
      ],
    );
  }
}
