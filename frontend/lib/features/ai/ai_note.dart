import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/ai_models.dart';
import '../../core/format.dart';
import '../../core/models.dart' show escapeControlChars;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import 'ai_calls_sheet.dart';

/// A sparkle and a one-line caption marking text written by the local AI.
class AiCaption extends StatelessWidget {
  const AiCaption(this.text, {super.key, this.color});

  final String text;

  /// Defaults to the secondary label colour.
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final tone = color ?? VsColors.of(context).secondaryLabel;
    return Padding(
      padding: const EdgeInsets.only(bottom: 4),
      child: Row(
        children: [
          Icon(Icons.auto_awesome, size: 14, color: tone),
          const SizedBox(width: 4),
          Flexible(
            child: Text(text, style: VsText.caption.copyWith(color: tone)),
          ),
        ],
      ),
    );
  }
}

/// What the scanner details say about one AI result: model, prompt versions,
/// grounding, age, and a button to the raw calls.
class AiDetails extends StatelessWidget {
  const AiDetails({super.key, required this.ai, required this.findingId});

  final FindingAi ai;
  final int findingId;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final raw = [ai.triagePromptVersion, ai.reviewPromptVersion];
    final versions = raw
        .whereType<String>()
        .where((v) => v.isNotEmpty)
        .map(escapeControlChars)
        .join(' · ');
    final adjusted = ai.grounding == 'adjusted';
    final generated = ai.generatedAt;
    final lines = <String>[
      'Model: ${escapeControlChars(ai.model)}',
      if (versions.isNotEmpty) 'Prompt: $versions',
      if (adjusted)
        'Lines adjusted to match the code'
      else
        'Grounded in the code shown',
      if (generated != null) 'Generated ${relativeTime(generated)}',
      if (ai.carriedFromScanId != null) 'Carried from an earlier scan',
      if (ai.stale) 'Older AI result (different model)',
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const SizedBox(height: 8),
        for (final line in lines)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 2),
            child: Text(line, style: VsText.secondary.copyWith(color: c.label)),
          ),
        TextButton(
          key: const Key('ai-show-calls'),
          onPressed: () => unawaited(showAiCallsSheet(context, findingId)),
          style: TextButton.styleFrom(
            minimumSize: const Size(0, VsShapes.minTarget),
          ),
          child: const Row(
            mainAxisSize: MainAxisSize.min,
            children: [Text('Show what the AI saw'), Icon(Icons.chevron_right)],
          ),
        ),
      ],
    );
  }
}
