/// The sections of an email check's results page (M6 spec §11.4): the header
/// with Check again and the link back to the code scan, the coverage line,
/// one record card per record of each domain, what a pasted message said
/// and, for a live check, the DNS lookups it made. The shell around them
/// keeps the grade, the counts and the findings list (R81).
library;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/theme.dart' show kCodeStyle;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/widgets.dart';
import '../scan_kinds/noncode_results_shell.dart' show nonCodeFindingsProvider;
import 'email_api.dart';
import 'email_copy.dart';
import 'email_models.dart';
import 'record_card.dart';

/// Record types in the order the coverage line lists them.
const List<String> _typeOrder = <String>[
  'spf',
  'dmarc',
  'dkim',
  'mx',
  'mta_sts',
  'mta_sts_policy',
  'tls_rpt',
  'bimi',
];

/// Text buttons at least 44 px tall.
final _tall = TextButton.styleFrom(minimumSize: const Size(44, 44));

/// The DNS queries of a live check (`/diagnostics` `dns.queries`), fetched
/// when the lookups list is opened.
final dnsQueriesProvider = FutureProvider.autoDispose.family(_dnsQueries);

Future<List<DnsQueryRow>> _dnsQueries(Ref ref, String scanId) {
  return ref.watch(apiClientProvider).dnsQueries(scanId);
}

EmailBlock? _block(ScanSummary scan) {
  return EmailBlock.tryParse(scan.email ?? scan.summary?.raw['email']);
}

/// The checked domains as the form sent them (`target.domains`), else as
/// the result lists them.
List<String> _domains(ScanSummary scan) {
  final value = scan.target?['domains'];
  if (value is List) return value.whereType<String>().toList();
  final block = _block(scan)?.domains ?? const <EmailDomainBlock>[];
  return [for (final d in block) d.domain];
}

/// `pasted` or `live`.
String _mode(ScanSummary scan) {
  final mode = scan.target?['mode'] ?? _block(scan)?.mode;
  return mode == 'live' ? 'live' : 'pasted';
}

String? _sourceScanId(ScanSummary scan) {
  final id = scan.target?['source_scan_id'];
  return id is String && id.isNotEmpty ? id : null;
}

/// The email form prefilled with this check's domains and mode (and the code
/// scan they came from). The attestation is ticked again and pasted text is
/// pasted again (plan decision 16).
String checkAgainLocation(ScanSummary scan) {
  final domains = _domains(scan).map(Uri.encodeComponent).join(',');
  final from = _sourceScanId(scan);
  final tail = from == null ? '' : '&from=${Uri.encodeComponent(from)}';
  return '/scan/new?kind=email&domains=$domains&mode=${_mode(scan)}$tail';
}

String? _coverage(ScanSummary scan) {
  final own = scan.coverage?['email_auth'];
  if (own != null) return own;
  final raw = scan.summary?.raw['coverage'];
  final value = raw is Map ? raw['email_auth'] : null;
  return value is String ? value : null;
}

bool _partial(ScanSummary scan) => _coverage(scan) == 'partial';

/// The reason code of a partial check (`summary.coverage_reasons`).
String? _reason(ScanSummary scan) {
  final reasons = scan.summary?.raw['coverage_reasons'];
  final code = reasons is Map ? reasons['email_auth'] : null;
  return code is String ? code : null;
}

/// The verdict reason line: "No issues in what was checked" for a partial
/// check without findings, never "No issues found"; else the default.
String? emailStateLine(ScanSummary scan) {
  if (scan.summary?.total != 0 || !_partial(scan)) return null;
  return kNoIssuesChecked;
}

int _rank(String type) {
  final i = _typeOrder.indexOf(type);
  return i < 0 ? _typeOrder.length : i;
}

/// "Not checked: MX, BIMI were not pasted" over every domain, each type
/// once; null when no domain lists one.
String? _notCheckedLine(EmailBlock block) {
  final types = <String>{for (final d in block.domains) ...d.notChecked};
  if (types.isEmpty) return null;
  final sorted = types.toList();
  sorted.sort((a, b) => _rank(a).compareTo(_rank(b)));
  return notCheckedLine(sorted);
}

int _timedOut(EmailBlock block) {
  var count = 0;
  for (final d in block.domains) {
    count += d.records.where((r) => r.note == 'timed out').length;
  }
  return count;
}

String? _coverageLine(ScanSummary scan, EmailBlock? block) {
  if (block == null || !_partial(scan)) return null;
  return switch (_reason(scan)) {
    'records_not_provided' => _notCheckedLine(block),
    'dns_incomplete' => dnsIncompleteLine(_timedOut(block)),
    _ => null,
  };
}

/// The email kind's results sections (`SectionsFor`).
List<Widget> emailResultsSections(BuildContext context, ScanSummary scan) {
  final block = _block(scan);
  final coverage = _coverageLine(scan, block);
  final domains = block?.domains ?? const <EmailDomainBlock>[];
  return <Widget>[
    const SizedBox(height: 16),
    _EmailHeader(scan: scan),
    if (coverage != null) ...[
      const SizedBox(height: 8),
      Text(coverage, key: const Key('email-coverage-line')),
    ],
    for (final domain in domains) ...[
      const SizedBox(height: 16),
      _DomainSection(scanId: scan.id, domain: domain),
    ],
    if (_mode(scan) == 'live') ...[
      const SizedBox(height: 8),
      _Lookups(scanId: scan.id, queries: block?.dns?.queries ?? 0),
    ],
  ];
}

class _EmailHeader extends StatelessWidget {
  const _EmailHeader({required this.scan});

  final ScanSummary scan;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final domains = _domains(scan).map(escapeControlChars).join(', ');
    final source = _sourceScanId(scan);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              'Email check · $domains',
              key: const Key('email-header'),
              style: theme.textTheme.titleMedium,
            ),
            _ModeChip(live: _mode(scan) == 'live'),
          ],
        ),
        const SizedBox(height: 4),
        Wrap(
          spacing: 8,
          children: [
            TextButton(
              key: const Key('email-check-again'),
              style: _tall,
              onPressed: () => context.go(checkAgainLocation(scan)),
              child: const Text('Check again'),
            ),
            if (source != null) _FromScanLink(scanId: source),
          ],
        ),
      ],
    );
  }
}

/// "Pasted" or "Live", with an icon, in `onTint` on the solid tint fill
/// (like the selected segment), so it reads in both themes.
class _ModeChip extends StatelessWidget {
  const _ModeChip({required this.live});

  final bool live;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final icon = live ? Icons.dns_outlined : Icons.content_paste;
    final label = live ? 'Live' : 'Pasted';
    return DecoratedBox(
      key: const Key('email-mode-chip'),
      decoration: BoxDecoration(
        color: c.tintFill,
        borderRadius: BorderRadius.circular(VsShapes.pillRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 14, color: c.onTint),
            const SizedBox(width: 4),
            Text(label, style: TextStyle(color: c.onTint)),
          ],
        ),
      ),
    );
  }
}

/// "From scan shop.zip", back to the code scan the domains came from.
class _FromScanLink extends ConsumerWidget {
  const _FromScanLink({required this.scanId});

  final String scanId;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final name = ref.watch(scanProvider(scanId)).value?.title;
    final label = name == null
        ? 'From the code scan'
        : 'From scan ${escapeControlChars(name)}';
    final path = '/scans/${Uri.encodeComponent(scanId)}/findings';
    return TextButton(
      key: const Key('email-from-scan'),
      style: _tall,
      onPressed: () => context.go(path),
      child: Text(label),
    );
  }
}

/// One checked domain: its record cards, then what a pasted message said.
class _DomainSection extends ConsumerWidget {
  const _DomainSection({required this.scanId, required this.domain});

  final String scanId;
  final EmailDomainBlock domain;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final page = ref.watch(nonCodeFindingsProvider(scanId)).value;
    final findings = <int, Finding>{
      for (final f in page?.items ?? const <Finding>[]) f.id: f,
    };
    final name = domain.domain;
    final message = domain.message;
    final note = domain.selectorsNote;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SectionTitle(name),
        for (final (i, record) in domain.records.indexed) ...[
          RecordCard(
            key: Key('email-record-$name-$i'),
            record: record,
            findings: findings,
          ),
          const SizedBox(height: 8),
        ],
        if (message != null) _MessageCard(domain: name, message: message),
        if (note != null) Text(note),
      ],
    );
  }
}

/// "This message": the verdicts of a pasted header block.
class _MessageCard extends StatelessWidget {
  const _MessageCard({required this.domain, required this.message});

  final String domain;
  final EmailMessageFacts message;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final from = message.from;
    return Card(
      key: Key('email-message-$domain'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('This message', style: theme.textTheme.titleMedium),
            if (from != null) Text('From: $from'),
            for (final r in message.results)
              Text('${r.method}=${r.result}', style: kCodeStyle),
          ],
        ),
      ),
    );
  }
}

/// The collapsed "DNS lookups (23)" list of a live check.
class _Lookups extends StatelessWidget {
  const _Lookups({required this.scanId, required this.queries});

  final String scanId;
  final int queries;

  @override
  Widget build(BuildContext context) {
    return ExpansionTile(
      key: const Key('email-lookups'),
      title: Text('DNS lookups ($queries)'),
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
          child: Align(
            alignment: Alignment.centerLeft,
            child: _LookupRows(scanId: scanId),
          ),
        ),
      ],
    );
  }
}

/// The rows of the lookups list; built (and so fetched) only once the list
/// is opened.
class _LookupRows extends ConsumerWidget {
  const _LookupRows({required this.scanId});

  final String scanId;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final rows = ref.watch(dnsQueriesProvider(scanId));
    final items = rows.value;
    if (items == null) {
      if (!rows.hasError) return const LinearProgressIndicator();
      return ErrorCard(
        title: 'Could not load the DNS lookups',
        error: rows.error!,
        onRetry: () => ref.invalidate(dnsQueriesProvider(scanId)),
      );
    }
    if (items.isEmpty) return const Text('No DNS lookups were logged.');
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final (i, q) in items.indexed)
          Text(
            '${q.qtype} ${q.qname} → ${q.outcome} · ${q.ms} ms',
            key: Key('email-lookup-$i'),
            style: kCodeStyle,
          ),
      ],
    );
  }
}
