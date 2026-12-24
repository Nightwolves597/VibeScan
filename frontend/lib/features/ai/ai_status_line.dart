import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/ai_api.dart';
import '../../core/ai_copy.dart';
import '../../core/ai_models.dart';
import '../../core/api_client.dart';
import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

/// One line under the results meta line saying what the local AI is doing or
/// did, with Stop AI while it is queued or working. Nothing when the scan has
/// no AI run or never asked for one.
class AiStatusLine extends ConsumerWidget {
  const AiStatusLine({super.key, required this.scan});

  final ScanSummary scan;

  Future<void> _stop(BuildContext context, WidgetRef ref) async {
    final api = ref.read(apiClientProvider);
    final container = ProviderScope.containerOf(context);
    final messenger = ScaffoldMessenger.maybeOf(context);
    String? failure;
    try {
      await api.aiCancel(scan.id);
    } on ApiException catch (e) {
      failure = escapeControlChars(e.display);
    } catch (_) {
      failure = 'Could not stop the AI. Please try again.';
    }
    if (failure == null) {
      container.invalidate(scanProvider(scan.id));
    } else {
      messenger?.showSnackBar(SnackBar(content: Text(failure)));
    }
  }

  String _checking(ScanAi ai) {
    final eta = etaText(ai.etaS);
    final tail = eta.isEmpty ? '' : ' · $eta';
    return 'Local AI: checking findings · ${ai.doneCount} of ${ai.total}$tail';
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final ai = scan.ai;
    if (ai == null || ai.reason == 'not_requested') {
      return const SizedBox.shrink();
    }
    final c = VsColors.of(context);
    final quiet = VsText.secondary.copyWith(color: c.secondaryLabel);
    final amber = VsText.secondary.copyWith(color: c.amberText);
    final version = ai.reason == 'ollama_outdated'
        ? ref.watch(healthProvider).value?.ollama.version
        : null;
    final children = <Widget>[];
    switch (ai.state) {
      case 'queued':
        children.add(
          Text(
            'Local AI: waiting for the current scan to finish',
            style: quiet,
          ),
        );
      case 'running':
        final text = ai.phase == 'ai_warmup'
            ? 'Local AI: loading the model…'
            : _checking(ai);
        children.add(Text(text, style: quiet));
      case 'done':
        children.addAll(_done(context, ai, quiet));
      case 'skipped':
      case 'degraded':
        final fallback = ai.state == 'skipped'
            ? 'not_started'
            : 'internal_error';
        final copy = aiReasonCopy(
          ai.reason ?? fallback,
          version: version,
          notReached: ai.notReached,
        );
        return _frame(
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('!', style: amber.copyWith(fontWeight: FontWeight.w700)),
              const SizedBox(width: 8),
              Expanded(child: Text(copy, style: amber)),
            ],
          ),
        );
      case 'cancelled':
        final copy = aiReasonCopy(
          ai.reason ?? 'cancelled_by_user',
          version: version,
          notReached: ai.notReached,
        );
        children.add(Text(copy, style: quiet));
      default:
        return const SizedBox.shrink();
    }
    if (ai.isActive) {
      children.add(
        TextButton(
          key: const Key('ai-stop'),
          style: _linkStyle,
          onPressed: () => _stop(context, ref),
          child: const Text('Stop AI'),
        ),
      );
    }
    return _frame(
      Wrap(
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 4,
        children: children,
      ),
    );
  }

  List<Widget> _done(BuildContext context, ScanAi ai, TextStyle quiet) {
    if (ai.reason == 'no_eligible_findings') {
      return [Text(aiReasonCopy(ai.reason), style: quiet)];
    }
    final head = 'Local AI checked ${ai.doneCount} of ${ai.total} findings';
    if (ai.reason != 'budget_exhausted') return [Text(head, style: quiet)];
    return [
      Text(
        '$head · ${ai.notReached} not reached (time budget) · ',
        style: quiet,
      ),
      TextButton(
        key: const Key('ai-raise-budget'),
        style: _linkStyle,
        onPressed: () => context.go('/settings'),
        child: const Text('Raise it in Settings'),
      ),
    ];
  }

  Widget _frame(Widget child) {
    return Padding(
      key: const Key('results-ai-line'),
      padding: const EdgeInsets.only(top: 8),
      child: child,
    );
  }
}

final ButtonStyle _linkStyle = TextButton.styleFrom(
  minimumSize: const Size(0, VsShapes.minTarget),
  padding: const EdgeInsets.symmetric(horizontal: 8),
  tapTargetSize: MaterialTapTargetSize.padded,
);
