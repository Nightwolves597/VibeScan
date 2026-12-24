import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/ai_api.dart';
import '../../core/ai_models.dart';
import '../../core/models.dart' show escapeControlChars;
import '../../core/providers.dart';
import '../../core/theme.dart' show kCodeStyle;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

/// Opens the raw prompts and replies behind a finding in a bottom sheet. The
/// calls are loaded once, when the sheet opens, never with the results page.
Future<void> showAiCallsSheet(BuildContext context, int findingId) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    showDragHandle: true,
    builder: (_) => _AiCallsSheet(findingId: findingId),
  );
}

class _AiCallsSheet extends ConsumerStatefulWidget {
  const _AiCallsSheet({required this.findingId});

  final int findingId;

  @override
  ConsumerState<_AiCallsSheet> createState() => _AiCallsSheetState();
}

class _AiCallsSheetState extends ConsumerState<_AiCallsSheet> {
  late final Future<List<AiCall>> _calls;

  @override
  void initState() {
    super.initState();
    _calls = ref.read(apiClientProvider).findingAiCalls(widget.findingId);
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final maxHeight = MediaQuery.sizeOf(context).height * 0.8;
    return ConstrainedBox(
      constraints: BoxConstraints(maxHeight: maxHeight),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'What the local AI saw',
              style: VsText.heading.copyWith(color: c.label),
            ),
            const SizedBox(height: 12),
            Flexible(
              child: FutureBuilder<List<AiCall>>(
                future: _calls,
                builder: (context, snapshot) {
                  if (snapshot.hasError) {
                    return _message(c, 'Could not load the AI calls.');
                  }
                  final calls = snapshot.data;
                  if (calls == null) {
                    return const Center(child: CircularProgressIndicator());
                  }
                  if (calls.isEmpty) {
                    return _message(
                      c,
                      'No AI calls are stored for this finding.',
                    );
                  }
                  return ListView(
                    shrinkWrap: true,
                    children: [for (final call in calls) _CallBlock(call)],
                  );
                },
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _message(VsColors c, String text) {
    return Text(text, style: VsText.body.copyWith(color: c.secondaryLabel));
  }
}

String _kindLabel(String kind) {
  return switch (kind) {
    'triage' => 'Triage',
    'review' => 'Review',
    _ => escapeControlChars(kind),
  };
}

class _CallBlock extends StatelessWidget {
  const _CallBlock(this.call);

  final AiCall call;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final header =
        '${_kindLabel(call.kind)} · ${escapeControlChars(call.model)} · '
        '${escapeControlChars(call.outcome)}';
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            header,
            style: VsText.body.copyWith(
              color: c.label,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 8),
          _TextBlock(label: 'Prompt', text: call.prompt),
          const SizedBox(height: 8),
          _TextBlock(label: 'Reply', text: call.response),
        ],
      ),
    );
  }
}

class _TextBlock extends StatelessWidget {
  const _TextBlock({required this.label, required this.text});

  final String label;
  final String text;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(label, style: VsText.caption.copyWith(color: c.secondaryLabel)),
        const SizedBox(height: 4),
        DecoratedBox(
          decoration: BoxDecoration(
            color: c.codeBackground,
            borderRadius: BorderRadius.circular(VsShapes.innerRadius),
          ),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 240),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(12),
              child: SelectableText(
                escapeControlChars(text, keepWhitespace: true),
                style: kCodeStyle.copyWith(color: c.codeText, fontSize: 12),
              ),
            ),
          ),
        ),
      ],
    );
  }
}
