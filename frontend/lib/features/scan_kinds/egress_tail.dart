import 'package:flutter/material.dart';

import '../../core/models.dart';
import '../../core/theme.dart';

/// The last [max] outbound connections of a network or email scan, oldest
/// first, in monospace: every address the scan touched is visible (R72).
class EgressTail extends StatelessWidget {
  const EgressTail({super.key, required this.events, this.max = 8});

  final List<ScanEvent> events;
  final int max;

  @override
  Widget build(BuildContext context) {
    final egress = events.where((e) => e.isEgress).toList();
    final start = egress.length > max ? egress.length - max : 0;
    final shown = egress.sublist(start);
    if (shown.isEmpty) return const SizedBox.shrink();
    final color = Theme.of(context).colorScheme.onSurfaceVariant;
    return Column(
      key: const Key('egress-tail'),
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final e in shown)
          Text(
            escapeControlChars(e.message),
            style: kCodeStyle.copyWith(color: color),
          ),
      ],
    );
  }
}
