import 'package:flutter/material.dart';

import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/responsive.dart';
import 'egress_tail.dart';
import 'registry.dart';
import 'scan_kind.dart';

enum _Mark { done, current, later }

/// `/scans/:id` for a network or email scan: the kind's steps with the
/// current one marked, the last log line, the outbound connections and Stop.
class NonCodeScanView extends StatelessWidget {
  const NonCodeScanView({
    super.key,
    required this.scan,
    required this.onCancel,
  });

  final ScanSummary scan;
  final VoidCallback onCancel;

  /// The step whose phase is the scan's phase; 0 when none is.
  int _currentIndex(List<KindStep> steps) {
    final i = steps.indexWhere((s) => s.phase == scan.phase);
    return i < 0 ? 0 : i;
  }

  _Mark _markOf(int index, int current) {
    if (scan.status == 'done' || index < current) return _Mark.done;
    return index == current && scan.isActive ? _Mark.current : _Mark.later;
  }

  /// The message of the newest plain (not finding, not egress) event.
  String? get _lastMessage {
    for (final e in scan.events.reversed) {
      if (e.type == null && e.message.isNotEmpty) return e.message;
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final kind = kScanKinds[scan.kind];
    final steps = kind?.steps(scan) ?? const <KindStep>[];
    final current = _currentIndex(steps);
    final message = _lastMessage;
    final error = scan.error;
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: Text(scan.title),
      ),
      body: SingleChildScrollView(
        padding: pagePadding(context),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              kind?.label ?? escapeControlChars(scan.kind),
              style: theme.textTheme.titleMedium,
            ),
            const SizedBox(height: 12),
            for (var i = 0; i < steps.length; i++)
              _StepRow(
                key: Key('kind-step-${steps[i].phase}'),
                label: steps[i].label,
                mark: _markOf(i, current),
              ),
            if (message != null) ...[
              const SizedBox(height: 12),
              Text(
                escapeControlChars(message),
                key: const Key('kind-last-event'),
                style: theme.textTheme.bodyMedium,
              ),
            ],
            if (error != null && !scan.isActive) ...[
              const SizedBox(height: 12),
              Text(
                escapeControlChars(error, keepWhitespace: true),
                style: TextStyle(color: theme.colorScheme.error),
              ),
            ],
            const SizedBox(height: 12),
            EgressTail(events: scan.events),
            if (scan.isActive) ...[
              const SizedBox(height: 24),
              Wrap(
                spacing: 12,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  FilledButton.tonal(
                    key: const Key('kind-stop'),
                    onPressed: onCancel,
                    child: const Text('Stop now'),
                  ),
                  Text(
                    'Stops within a second',
                    style: theme.textTheme.bodySmall,
                  ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _StepRow extends StatelessWidget {
  const _StepRow({super.key, required this.label, required this.mark});

  final String label;
  final _Mark mark;

  Widget _glyph(ColorScheme scheme) {
    switch (mark) {
      case _Mark.done:
        return Icon(Icons.check_circle, size: 20, color: scheme.primary);
      case _Mark.current:
        return const SizedBox.square(
          dimension: 16,
          child: CircularProgressIndicator(strokeWidth: 2),
        );
      case _Mark.later:
        return Icon(
          Icons.radio_button_unchecked,
          size: 20,
          color: scheme.outline,
        );
    }
  }

  @override
  Widget build(BuildContext context) {
    final glyph = _glyph(Theme.of(context).colorScheme);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        children: [
          SizedBox.square(dimension: 20, child: Center(child: glyph)),
          const SizedBox(width: 12),
          Expanded(child: Text(escapeControlChars(label))),
        ],
      ),
    );
  }
}
