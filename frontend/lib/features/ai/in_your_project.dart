import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/ai_api.dart';
import '../../core/ai_copy.dart';
import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/theme.dart' show kCodeStyle;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_text.dart';
import 'ai_note.dart';

/// How many findings of a rule one scan has (`AiApi.ruleCount`).
final ruleCountProvider = FutureProvider.autoDispose.family(_loadRuleCount);

Future<int> _loadRuleCount(Ref ref, ({String scanId, String ruleId}) key) {
  return ref.watch(apiClientProvider).ruleCount(key.scanId, key.ruleId);
}

String _seen(int count) {
  return count == 1
      ? 'Seen once in this scan'
      : 'Seen $count times in this scan';
}

/// The pattern explainer's first panel when it was opened from a finding
/// (spec section 11.5): where the finding is, what the local AI already said
/// about it, and how often its rule shows up in the same scan. Only stored
/// data is shown; no model call is made. While the finding loads, or when it
/// cannot be loaded, the panel takes no space; a count that fails is left out.
class InYourProjectPanel extends ConsumerWidget {
  const InYourProjectPanel({super.key, required this.findingId});

  final int findingId;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final finding = ref.watch(findingProvider(findingId)).value;
    if (finding == null) return const SizedBox.shrink();
    final rule = (scanId: finding.scanId, ruleId: finding.ruleId);
    final count = ref.watch(ruleCountProvider(rule)).value;
    final c = VsColors.of(context);
    final where = _where(finding);
    final ai = finding.ai;
    final why = ai?.explanation?.trim() ?? '';
    final fix = ai?.fix?.trim() ?? '';
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: VsPanel(
        key: const Key('pattern-in-your-project'),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'In your project',
              style: VsText.heading.copyWith(color: c.label),
            ),
            if (where != null) ...[
              const SizedBox(height: 8),
              Text(where, style: VsText.body.copyWith(color: c.label)),
            ],
            if (why.isNotEmpty) ...[
              const SizedBox(height: 12),
              const AiCaption(kAiExplainedCaption),
              Text(
                escapeControlChars(why, keepWhitespace: true),
                style: VsText.body.copyWith(color: c.label),
              ),
            ],
            if (fix.isNotEmpty) ...[
              const SizedBox(height: 12),
              const AiCaption(kAiFixCaption),
              Text(
                escapeControlChars(fix, keepWhitespace: true),
                style: kCodeStyle.copyWith(color: c.label),
              ),
            ],
            if (count != null && count > 0) ...[
              const SizedBox(height: 12),
              Text(
                _seen(count),
                style: VsText.secondary.copyWith(color: c.secondaryLabel),
              ),
            ],
          ],
        ),
      ),
    );
  }

  /// `app.py · line 12`, escaped; `null` for a finding without a file.
  static String? _where(Finding finding) {
    final file = finding.file;
    if (file == null || file.isEmpty) return null;
    final name = escapeControlChars(file);
    final line = finding.lineStart;
    return line == null ? name : '$name · line $line';
  }
}
