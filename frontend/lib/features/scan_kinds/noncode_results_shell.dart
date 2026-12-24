import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api_client.dart';
import '../../core/appearance.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/widgets.dart';
import '../results/count_tiles.dart';
import '../results/finding_row.dart';
import 'registry.dart';
import 'scan_kind.dart';

/// Findings shown on a non-code results page: one page of 200 (contract).
const int kNonCodeFindingsLimit = 200;

/// The findings of one network or email scan.
final nonCodeFindingsProvider = FutureProvider.autoDispose.family(_findings);

Future<FindingsPage> _findings(Ref ref, String scanId) {
  final api = ref.watch(apiClientProvider);
  return api.findings(scanId, limit: kNonCodeFindingsLimit);
}

/// `/scans/:id/findings` for a network or email scan: the header, the grade
/// and counts, the coverage lines, the kind's own sections, then every
/// finding with where it is.
class NonCodeResultsShell extends ConsumerStatefulWidget {
  const NonCodeResultsShell({
    super.key,
    required this.scanId,
    required this.scan,
    this.linkedFindingId,
  });

  final String scanId;
  final ScanSummary scan;

  /// Opened expanded (`/scans/:id/findings/:fid`).
  final int? linkedFindingId;

  @override
  ConsumerState<NonCodeResultsShell> createState() =>
      _NonCodeResultsShellState();
}

class _NonCodeResultsShellState extends ConsumerState<NonCodeResultsShell> {
  late int? _expanded = widget.linkedFindingId;
  final Set<int> _busy = <int>{};

  void _reload() => ref.invalidate(nonCodeFindingsProvider(widget.scanId));

  void _toggle(int id) {
    setState(() => _expanded = _expanded == id ? null : id);
  }

  Future<void> _triage(Finding f, String status) async {
    setState(() => _busy.add(f.id));
    try {
      await ref.read(apiClientProvider).updateFinding(f.id, status: status);
      if (!mounted) return;
      _reload();
      ref.invalidate(scanProvider(widget.scanId));
    } on ApiException catch (e) {
      _say(escapeControlChars(e.display));
    } catch (_) {
      _say('Could not save. Please try again.');
    } finally {
      if (mounted) setState(() => _busy.remove(f.id));
    }
  }

  void _say(String message) {
    if (!mounted) return;
    final messenger = ScaffoldMessenger.of(context);
    messenger.showSnackBar(SnackBar(content: Text(message)));
  }

  List<Widget> _header(ScanSummary scan, ScanKindUi? kind) {
    final theme = Theme.of(context);
    final now = ref.watch(clockProvider)();
    final label = kind?.label ?? escapeControlChars(scan.kind);
    final finished = relativeTime(scan.finishedAt, now: now);
    final state = kind?.stateLine(scan);
    return [
      Text(scan.title, style: theme.textTheme.titleLarge),
      const SizedBox(height: 4),
      Text('$label · finished $finished', style: theme.textTheme.bodyMedium),
      if (state != null) ...[
        const SizedBox(height: 4),
        Text(escapeControlChars(state), key: const Key('noncode-state-line')),
      ],
    ];
  }

  List<Widget> _summary(RiskSummary? summary, ScanKindUi? kind) {
    final theme = Theme.of(context);
    final reasons = summary?.coverageReasons ?? const <String, String>{};
    return [
      Text(
        escapeControlChars(summary?.grade ?? 'not graded'),
        key: const Key('noncode-grade'),
        style: theme.textTheme.headlineSmall,
      ),
      const SizedBox(height: 12),
      CountTiles(bySeverity: summary?.bySeverity ?? const <String, int>{}),
      for (final e in reasons.entries) ...[
        const SizedBox(height: 4),
        Text(
          '${categoryLabel(e.key)}: ${_reasonCopy(kind, e.value)}',
          style: theme.textTheme.bodySmall,
        ),
      ],
    ];
  }

  String _reasonCopy(ScanKindUi? kind, String code) {
    return kind?.coverageCopy(code) ?? escapeControlChars(code);
  }

  List<Widget> _rows(AsyncValue<FindingsPage> page) {
    final items = page.value?.items;
    if (items == null) {
      if (!page.hasError) return const [LinearProgressIndicator()];
      return [
        ErrorCard(
          title: 'Could not load the findings',
          error: page.error!,
          onRetry: _reload,
        ),
      ];
    }
    if (items.isEmpty) return const [Text('No findings.')];
    return [
      for (final f in items)
        Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              findingLocation(f),
              key: Key('finding-location-${f.id}'),
              style: Theme.of(context).textTheme.bodySmall,
            ),
            FindingRow(
              finding: f,
              expanded: _expanded == f.id,
              busy: _busy.contains(f.id),
              onToggle: () => _toggle(f.id),
              onTriage: (status) => _triage(f, status),
            ),
          ],
        ),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final scan = widget.scan;
    final kind = kScanKinds[scan.kind];
    final page = ref.watch(nonCodeFindingsProvider(widget.scanId));
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: Text(kind?.label ?? 'Results'),
      ),
      body: SingleChildScrollView(
        padding: pagePadding(context),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            ..._header(scan, kind),
            const SizedBox(height: 16),
            ..._summary(scan.summary, kind),
            if (kind != null) ...kind.resultsSections(context, scan),
            const SizedBox(height: 16),
            ..._rows(page),
          ],
        ),
      ),
    );
  }
}
