import 'package:flutter/material.dart';

import '../../core/format.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

const List<String> _tileSeverities = <String>[
  'critical',
  'high',
  'medium',
  'low',
];

/// Critical / High / Medium / Low counts of the scan. A zero count is grey
/// with a neutral edge so the tiles that matter stand out.
class CountTiles extends StatelessWidget {
  const CountTiles({super.key, required this.bySeverity});

  final Map<String, int> bySeverity;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        for (var i = 0; i < _tileSeverities.length; i++) ...[
          if (i > 0) const SizedBox(width: 12),
          Expanded(
            child: _CountTile(
              severity: _tileSeverities[i],
              count: bySeverity[_tileSeverities[i]] ?? 0,
            ),
          ),
        ],
      ],
    );
  }
}

class _CountTile extends StatelessWidget {
  const _CountTile({required this.severity, required this.count});

  final String severity;
  final int count;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final zero = count == 0;
    return Semantics(
      label: '$count $severity',
      excludeSemantics: true,
      child: VsPanel(
        padding: EdgeInsets.zero,
        child: ClipRRect(
          borderRadius: BorderRadius.circular(VsShapes.panelRadius),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Container(
                height: 3,
                color: zero ? c.separator : c.severity(severity),
              ),
              Padding(
                padding: const EdgeInsets.fromLTRB(12, 10, 12, 12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '$count',
                      style: VsText.title.copyWith(
                        color: zero ? c.tertiaryText : c.label,
                      ),
                    ),
                    Text(
                      severityLabel(severity),
                      style: VsText.caption.copyWith(color: c.secondaryLabel),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
