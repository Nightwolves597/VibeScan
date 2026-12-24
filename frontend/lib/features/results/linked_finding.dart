import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_text.dart';
import 'finding_row.dart';

void _noop() {}

/// A finding opened by deep link that is not on the first loaded page: it is
/// pinned above the lists, expanded, and the lists skip it.
class LinkedFindingPanel extends ConsumerWidget {
  const LinkedFindingPanel({
    super.key,
    required this.scanId,
    required this.findingId,
    required this.onTriage,
  });

  final String scanId;
  final int findingId;
  final Future<void> Function(Finding finding, String status) onTriage;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final c = VsColors.of(context);
    final finding = ref.watch(findingProvider(findingId));
    final loaded = finding.value;
    final Widget content;
    if (loaded != null) {
      content = _loaded(context, loaded);
    } else if (finding.hasError) {
      content = Text(
        'That finding could not be loaded.',
        style: VsText.body.copyWith(color: c.secondaryLabel),
      );
    } else {
      content = const Center(child: CircularProgressIndicator());
    }
    return VsPanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Text(
              'LINKED FINDING',
              style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
            ),
          ),
          content,
        ],
      ),
    );
  }

  Widget _loaded(BuildContext context, Finding f) {
    final c = VsColors.of(context);
    if (f.scanId == scanId) {
      return FindingRow(
        finding: f,
        expanded: true,
        onToggle: _noop,
        onTriage: (status) => onTriage(f, status),
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          'That finding belongs to another scan.',
          style: VsText.body.copyWith(color: c.label),
        ),
        const SizedBox(height: 8),
        OutlinedButton(
          onPressed: () => context.go('/scans/${f.scanId}/findings/${f.id}'),
          child: const Text('Open its results'),
        ),
      ],
    );
  }
}
