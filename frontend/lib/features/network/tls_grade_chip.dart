/// The TLS grade of one port as a small pill (spec §7.4, §11.3). The letter
/// always shows and the colour only backs it up; a letter plus `?` (old TLS
/// versions could not be tested on this computer) explains itself in a
/// tooltip.
library;

import 'package:flutter/material.dart';

import '../../core/models.dart' show escapeControlChars;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import 'network_copy.dart';

/// A TLS grade chip: A green, B amber, C orange, F red, `?` grey.
class TlsGradeChip extends StatelessWidget {
  const TlsGradeChip({super.key, required this.grade});

  /// `A`..`F`, `?`, or a letter plus `?`.
  final String grade;

  /// A letter plus `?`: old TLS versions were not testable here.
  bool get limited => grade.length == 2 && grade.endsWith('?');

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final shown = grade.isEmpty ? '?' : grade;
    final (fill, text) = _roles(c, shown[0]);
    final label = escapeControlChars(shown);
    final chip = Semantics(
      key: Key('tls-chip-$grade'),
      container: true,
      label: 'TLS grade $label',
      excludeSemantics: true,
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: Color.alphaBlend(fill.withValues(alpha: 0.12), c.surface),
          borderRadius: BorderRadius.circular(VsShapes.pillRadius),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
          child: Text(
            label,
            style: VsText.caption.copyWith(
              color: text,
              fontWeight: FontWeight.w600,
            ),
          ),
        ),
      ),
    );
    if (!limited) return chip;
    return Tooltip(message: kTlsLimitedTooltip, child: chip);
  }
}

/// The fill and the text colour of a grade's first letter; anything that is
/// not A, B, C or F reads as grey.
(Color, Color) _roles(VsColors c, String letter) {
  return switch (letter) {
    'A' => (c.ok, c.ok),
    'B' => (c.amber, c.amberText),
    'C' => (c.high, c.highText),
    'F' => (c.critical, c.criticalText),
    _ => (c.info, c.infoText),
  };
}
