/// One record card of an email check's results (M6 spec §11.4): the record
/// type, owner name, state and source, the raw record (monospace, selectable,
/// never a link), its explained terms and the issues it caused.
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/theme.dart' show kCodeStyle;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import 'email_copy.dart';
import 'email_models.dart';

/// Rule ids of email findings are this prefix plus the term's rule.
const String _rulePrefix = 'vibescan.email.';

IconData _stateIcon(String state) => switch (state) {
  'found' => Icons.check_circle_outline,
  'missing' => Icons.cancel_outlined,
  'not_provided' => Icons.remove_circle_outline,
  'lookup_failed' => Icons.error_outline,
  'unverified' => Icons.help_outline,
  'truncated' => Icons.content_cut,
  'refused' => Icons.block,
  _ => Icons.info_outline,
};

IconData _severityIcon(String severity) => switch (severity) {
  'critical' || 'high' => Icons.error_outline,
  'medium' => Icons.warning_amber,
  _ => Icons.info_outline,
};

/// The record's query time, when it was looked up live.
int? _ms(Map<String, Object?> facts) {
  final value = facts['ms'] ?? facts['query_ms'];
  return value is num ? value.toInt() : null;
}

/// "DNS lookups: 7 of 10", or a lower bound when an include was not checked;
/// null for a record other than SPF.
String? _lookupsLine(EmailRecord record) {
  final count = record.facts['lookups'];
  if (record.type != 'spf' || count is! num) return null;
  final n = count.toInt();
  if (record.facts['lookups_exact'] == true) return 'DNS lookups: $n of 10';
  return 'at least $n of 10 — includes not checked';
}

/// A record of `summary.email` with its explained terms and its issues.
/// [findings] are the scan's findings by id; only the ones the record names
/// in [EmailRecord.findingIds] are shown.
class RecordCard extends StatelessWidget {
  const RecordCard({super.key, required this.record, required this.findings});

  final EmailRecord record;
  final Map<int, Finding> findings;

  /// The finding [term] caused: one of this record's findings whose rule id
  /// is `vibescan.email.` plus the term's rule.
  Finding? _causeOf(EmailTerm term) {
    final rule = term.rule;
    if (rule == null) return null;
    for (final id in record.findingIds) {
      final f = findings[id];
      if (f != null && f.ruleId == '$_rulePrefix$rule') return f;
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final lookups = _lookupsLine(record);
    final issues = [for (final id in record.findingIds) ?findings[id]];
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _TitleRow(record: record),
            const SizedBox(height: 8),
            _RawRecord(record: record),
            if (record.terms.isNotEmpty) ...[
              const SizedBox(height: 12),
              Text('Explained', style: theme.textTheme.titleSmall),
              const SizedBox(height: 4),
              for (final (i, term) in record.terms.indexed)
                _TermRow(index: i, term: term, cause: _causeOf(term)),
            ],
            if (lookups != null) ...[
              const SizedBox(height: 8),
              Text(lookups, key: const Key('record-lookups')),
            ],
            if (issues.isNotEmpty) ...[
              const SizedBox(height: 12),
              Text('Issues', style: theme.textTheme.titleSmall),
              const SizedBox(height: 4),
              for (final f in issues) _IssueLine(finding: f),
            ],
          ],
        ),
      ),
    );
  }
}

class _TitleRow extends StatelessWidget {
  const _TitleRow({required this.record});

  final EmailRecord record;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final title = '${recordTypeLabel(record.type)} · ${record.name}';
    final source = sourceLabel(record.source, ms: _ms(record.facts));
    return Wrap(
      spacing: 8,
      runSpacing: 4,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        Text(title, style: theme.textTheme.titleMedium),
        _StateChip(state: record.state),
        Text(source, style: theme.textTheme.bodySmall),
      ],
    );
  }
}

/// The record's state as an icon and a word, never colour alone.
class _StateChip extends StatelessWidget {
  const _StateChip({required this.state});

  final String state;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        border: Border.all(color: c.separator),
        borderRadius: BorderRadius.circular(VsShapes.pillRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(_stateIcon(state), size: 16, color: c.secondaryLabel),
            const SizedBox(width: 4),
            Text(recordStateLabel(state), key: const Key('record-state')),
          ],
        ),
      ),
    );
  }
}

/// The raw record as plain selectable text (URLs in it are not links) and a
/// copy button.
class _RawRecord extends StatelessWidget {
  const _RawRecord({required this.record});

  final EmailRecord record;

  void _copy(BuildContext context) {
    Clipboard.setData(ClipboardData(text: record.raw));
    final messenger = ScaffoldMessenger.maybeOf(context);
    messenger?.showSnackBar(const SnackBar(content: Text('Record copied')));
  }

  @override
  Widget build(BuildContext context) {
    final raw = record.raw;
    final shown = raw.isEmpty ? '(no record at ${record.name})' : raw;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: SelectableText(
            shown,
            key: const Key('record-raw'),
            style: kCodeStyle,
          ),
        ),
        IconButton(
          key: const Key('record-copy'),
          tooltip: 'Copy the record',
          icon: const Icon(Icons.copy_outlined),
          onPressed: raw.isEmpty ? null : () => _copy(context),
        ),
      ],
    );
  }
}

/// One explained term: the term (monospace) → what it means. A term that
/// caused a finding is tinted with that finding's severity colour and led by
/// a severity icon, and says so to screen readers.
class _TermRow extends StatelessWidget {
  const _TermRow({required this.index, required this.term, this.cause});

  final int index;
  final EmailTerm term;

  /// The finding this term caused; null when it caused none.
  final Finding? cause;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final f = cause;
    final colour = f == null ? null : c.severityText(f.severity);
    final row = Padding(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (f != null) ...[
            Icon(_severityIcon(f.severity), size: 16, color: colour),
            const SizedBox(width: 6),
          ],
          Expanded(
            flex: 2,
            child: Text(term.text, style: kCodeStyle.copyWith(color: colour)),
          ),
          const ExcludeSemantics(child: Text('  →  ')),
          Expanded(flex: 3, child: Text(term.meaning)),
        ],
      ),
    );
    final key = Key('record-term-$index');
    if (f == null) return KeyedSubtree(key: key, child: row);
    return Semantics(
      key: key,
      container: true,
      explicitChildNodes: true,
      label: 'Caused: ${escapeControlChars(f.title)}',
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: c.pillBackground(f.severity),
          borderRadius: BorderRadius.circular(VsShapes.innerRadius),
        ),
        child: row,
      ),
    );
  }
}

/// "Critical · SPF lets any server send mail as shop.dev".
class _IssueLine extends StatelessWidget {
  const _IssueLine({required this.finding});

  final Finding finding;

  @override
  Widget build(BuildContext context) {
    final f = finding;
    final colour = VsColors.of(context).severityText(f.severity);
    final title = escapeControlChars(f.title);
    final text = '${severityLabel(f.severity)} · $title';
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(_severityIcon(f.severity), size: 16, color: colour),
          const SizedBox(width: 6),
          Expanded(child: Text(text, key: Key('record-finding-${f.id}'))),
        ],
      ),
    );
  }
}
