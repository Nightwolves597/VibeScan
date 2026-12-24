import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/ai_api.dart';
import '../../core/ai_copy.dart';
import '../../core/api_client.dart';
import '../../core/models.dart';
import '../../core/providers.dart';

/// Why Re-run AI is off once the retention clean-up removed the code.
String codeCleanedUpHint(int hours) {
  final unit = hours == 1 ? 'hour' : 'hours';
  return 'The scanned code was cleaned up after $hours $unit; rescan to '
      'explain it again';
}

/// "Re-run AI" beside Rescan. Only for a finished full or targeted scan whose
/// AI is not already queued or working; disabled (with the reason as its
/// tooltip) while the local AI is not ready.
class RerunAiButton extends ConsumerStatefulWidget {
  const RerunAiButton({super.key, required this.scan});

  final ScanSummary scan;

  @override
  ConsumerState<RerunAiButton> createState() => _RerunAiButtonState();
}

class _RerunAiButtonState extends ConsumerState<RerunAiButton> {
  /// Optimistic: the press was sent and the scan has not reported it yet.
  bool _queued = false;

  bool get _eligible {
    final scan = widget.scan;
    if (scan.status != 'done') return false;
    return scan.mode == 'full' || scan.mode == 'targeted';
  }

  Future<void> _press() async {
    final scan = widget.scan;
    final api = ref.read(apiClientProvider);
    final messenger = ScaffoldMessenger.maybeOf(context);
    setState(() => _queued = true);
    String? failure;
    try {
      await api.aiRerun(scan.id);
    } on ApiException catch (e) {
      failure = escapeControlChars(e.display);
    } catch (_) {
      failure = 'Could not queue the AI. Please try again.';
    }
    if (!mounted) return;
    if (failure == null) {
      ref.invalidate(scanProvider(scan.id));
      return;
    }
    setState(() => _queued = false);
    messenger?.showSnackBar(SnackBar(content: Text(failure)));
  }

  @override
  Widget build(BuildContext context) {
    if (widget.scan.ai?.isActive ?? false) {
      // The status line takes over; a later finished run starts fresh.
      _queued = false;
      return const SizedBox.shrink();
    }
    if (!_eligible) return const SizedBox.shrink();
    const icon = Icon(Icons.auto_awesome);
    if (_queued) {
      return OutlinedButton.icon(
        key: const Key('results-ai-rerun'),
        onPressed: null,
        icon: icon,
        label: const Text('Queued'),
      );
    }
    if (!widget.scan.codeAvailable) {
      // R49: the retention clean-up removed the code; only a rescan helps.
      final hours = ref.watch(settingsProvider).value?.retentionHours ?? 24;
      return Tooltip(
        message: codeCleanedUpHint(hours),
        child: OutlinedButton.icon(
          key: const Key('results-ai-rerun'),
          onPressed: null,
          icon: icon,
          label: const Text('Re-run AI'),
        ),
      );
    }
    final healthState = ref.watch(healthProvider);
    final health = healthState.value;
    final ready = health?.ollama.ai.aiReady ?? false;
    final button = OutlinedButton.icon(
      key: const Key('results-ai-rerun'),
      onPressed: ready ? _press : null,
      icon: icon,
      label: const Text('Re-run AI'),
    );
    if (ready) return button;
    if (health == null && !healthState.hasError) return button;
    final message = aiReasonCopy(
      health?.ollama.ai.aiReason ?? 'ollama_unreachable',
      version: health?.ollama.version,
    );
    if (message.isEmpty) return button;
    return Tooltip(message: message, child: button);
  }
}
