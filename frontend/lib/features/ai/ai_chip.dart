import 'package:flutter/material.dart';

import '../../core/ai_copy.dart';
import '../../core/ai_models.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

/// The local AI's verdict as a small chip in the finding row header: a
/// sparkle and the verdict in words. Not interactive; renders nothing when
/// the AI gave no verdict.
class AiChip extends StatelessWidget {
  const AiChip({super.key, required this.ai});

  final FindingAi ai;

  @override
  Widget build(BuildContext context) {
    final verdict = ai.verdict;
    if (verdict == null) return const SizedBox.shrink();
    final c = VsColors.of(context);
    final text = verdictLabel(verdict);
    final words = confidenceWords(ai.confidence);
    final spoken = words.isEmpty ? '' : ', $words';
    return Semantics(
      key: const Key('ai-chip'),
      container: true,
      label: 'Local AI verdict: ${text.toLowerCase()}$spoken',
      excludeSemantics: true,
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: c.tint.withValues(alpha: 0.12),
          borderRadius: BorderRadius.circular(VsShapes.pillRadius),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.auto_awesome, size: 14, color: c.tintText),
              const SizedBox(width: 4),
              Flexible(
                child: Text(
                  text,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: VsText.caption.copyWith(color: c.tintText),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
