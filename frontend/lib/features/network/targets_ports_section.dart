/// The Targets & ports section of a network scan's results (spec §11.3):
/// the scope chip and the ownership line, one card per checked device with
/// its open ports, and the facts behind a port when its row is tapped.
/// Discovered addresses and pages are copyable monospace text; nothing here
/// opens a browser.
library;

import 'dart:async' show unawaited;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/appearance.dart' show clockProvider;
import '../../core/format.dart' show relativeTime;
import '../../core/models.dart' show escapeControlChars;
import '../../core/responsive.dart' show isCompact;
import '../../core/theme.dart' show kCodeStyle;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart' show ErrorCard, SectionTitle;
import 'network_copy.dart';
import 'network_models.dart';
import 'network_providers.dart';
import 'tls_grade_chip.dart';

const _kTruncated = 'Some ports were left out of this list to keep it small';
const _kExposedTitle = 'This computer — reachable from your network';
const _kLoopbackTitle = 'Only this computer';
const _kNone = '—';

/// `ip:port`, with brackets around an IPv6 address.
String _hostPort(String ip, int port) {
  return ip.contains(':') ? '[$ip]:$port' : '$ip:$port';
}

/// The row id of [port] on [target]: unique across the section.
String _rowId(TargetRow target, PortRow port) {
  return '${target.ip}|${port.bind}|${port.port}';
}

/// Product and version in one line, or a dash.
String _productLine(PortRow p) {
  final parts = [p.displayProduct, p.displayVersion].nonNulls;
  final line = parts.where((s) => s.isNotEmpty).join(' ');
  return line.isEmpty ? _kNone : line;
}

String _issuesLine(int n) {
  final noun = n == 1 ? 'issue' : 'issues';
  return '$n $noun on this port — see the list below';
}

String _bindLabel(String bind) {
  return switch (bind) {
    'loopback' => 'only this computer',
    'all' || 'exposed' => 'every network this computer is on',
    _ => escapeControlChars(bind),
  };
}

String _yesNo(bool? value) {
  return switch (value) {
    true => 'yes',
    false => 'no',
    null => 'not checked',
  };
}

/// The expiry date (UTC day) and how many days are left.
String _expires(CertInfo cert) {
  final raw = cert.notAfter;
  final date = raw == null ? null : DateTime.tryParse(raw);
  final day = date == null
      ? escapeControlChars(raw ?? _kNone)
      : date.toUtc().toIso8601String().substring(0, 10);
  final left = cert.daysLeft;
  if (left == null) return day;
  if (left < 0) return '$day (expired ${-left} days ago)';
  return '$day (in $left days)';
}

/// Targets & ports of network scan [scanId], from `networkResultProvider`.
class TargetsPortsSection extends ConsumerStatefulWidget {
  const TargetsPortsSection({super.key, required this.scanId});

  final String scanId;

  @override
  ConsumerState<TargetsPortsSection> createState() =>
      _TargetsPortsSectionState();
}

class _TargetsPortsSectionState extends ConsumerState<TargetsPortsSection> {
  /// Expanded rows, by [_rowId].
  final Set<String> _expanded = <String>{};

  void _toggle(String id) {
    setState(() {
      if (!_expanded.remove(id)) _expanded.add(id);
    });
  }

  void _reload() => ref.invalidate(networkResultProvider(widget.scanId));

  @override
  Widget build(BuildContext context) {
    final result = ref.watch(networkResultProvider(widget.scanId));
    final value = result.value;
    final List<Widget> children;
    if (value != null) {
      children = _body(value);
    } else if (result.hasError) {
      children = [
        ErrorCard(
          title: 'Could not load the ports',
          error: result.error!,
          onRetry: _reload,
        ),
      ];
    } else {
      children = const [LinearProgressIndicator()];
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [const SectionTitle('Targets & ports'), ...children],
    );
  }

  List<Widget> _body(NetworkResult r) {
    return [
      _header(r),
      const SizedBox(height: 12),
      if (r.targets.isEmpty) const Text('No devices were checked.'),
      for (final t in r.targets) ..._cards(t),
      if (r.truncated) ...[
        const SizedBox(height: 8),
        const Text(_kTruncated, key: Key('network-truncated')),
      ],
    ];
  }

  Widget _header(NetworkResult r) {
    final now = ref.watch(clockProvider)();
    final raw = r.attestedAt;
    final at = raw == null ? null : DateTime.tryParse(raw);
    return Wrap(
      spacing: 8,
      runSpacing: 4,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        if (r.scope.isNotEmpty) _ScopeChip(scope: r.scope),
        if (at != null)
          Text(
            'you confirmed ownership ${relativeTime(at, now: now)}',
            key: const Key('network-attested'),
            style: Theme.of(context).textTheme.bodySmall,
          ),
      ],
    );
  }

  /// One card per target; this computer's listeners split by their bind.
  List<Widget> _cards(TargetRow t) {
    final footer = '${t.closed} closed · ${t.filtered} filtered';
    final title = t.label.isEmpty ? t.displayIp : t.displayLabel;
    if (!t.ports.any((p) => p.bind != null)) {
      return [_card(t, title, t.ports, footer)];
    }
    final local = t.ports.where((p) => p.bind == 'loopback').toList();
    final exposed = t.ports.where((p) => p.bind != 'loopback').toList();
    return [
      if (exposed.isNotEmpty)
        _card(t, _kExposedTitle, exposed, local.isEmpty ? footer : null),
      if (local.isNotEmpty) _card(t, _kLoopbackTitle, local, footer),
    ];
  }

  Widget _card(TargetRow t, String title, List<PortRow> ports, String? foot) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: _PortsCard(
        target: t,
        title: title,
        ports: ports,
        footer: foot,
        expanded: _expanded,
        onToggle: _toggle,
      ),
    );
  }
}

/// The scope of the checked device in plain words.
class _ScopeChip extends StatelessWidget {
  const _ScopeChip({required this.scope});

  final String scope;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return DecoratedBox(
      key: const Key('network-scope-chip'),
      decoration: BoxDecoration(
        color: c.tint.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(VsShapes.pillRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
        child: Text(
          escapeControlChars(scopeLabel(scope)),
          style: VsText.caption.copyWith(color: c.tintText),
        ),
      ),
    );
  }
}

/// Monospace, selectable [text] with a Copy button keyed [copyKey].
class _Copyable extends StatelessWidget {
  const _Copyable({required this.text, required this.copyKey});

  final String text;
  final Key copyKey;

  void _copy() => unawaited(Clipboard.setData(ClipboardData(text: text)));

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Flexible(child: SelectableText(text, style: kCodeStyle)),
        IconButton(
          key: copyKey,
          tooltip: 'Copy',
          icon: const Icon(Icons.copy_rounded, size: 18),
          onPressed: _copy,
        ),
      ],
    );
  }
}

/// A small grey heading inside the port details.
class _Label extends StatelessWidget {
  const _Label(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(top: 8, bottom: 2),
      child: Text(text, style: Theme.of(context).textTheme.labelMedium),
    );
  }
}

/// One device (or one bind group of this computer) and its ports: a table,
/// or one card per port on a narrow screen.
class _PortsCard extends StatelessWidget {
  const _PortsCard({
    required this.target,
    required this.title,
    required this.ports,
    required this.footer,
    required this.expanded,
    required this.onToggle,
  });

  final TargetRow target;

  /// Already escaped.
  final String title;
  final List<PortRow> ports;

  /// The closed and filtered counts; null on a card that is not the last of
  /// its target.
  final String? footer;
  final Set<String> expanded;
  final ValueChanged<String> onToggle;

  bool _isOpen(PortRow p) => expanded.contains(_rowId(target, p));

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final address = target.displayIp;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(title, style: theme.textTheme.titleMedium),
            _Copyable(text: address, copyKey: Key('copy-device-$address')),
            if (!target.reachable) const Text('The device did not answer.'),
            if (ports.isEmpty)
              const Text('No open ports.')
            else if (isCompact(context))
              for (final p in ports) _portCard(context, p)
            else
              ..._table(),
            if (footer case final text?) ...[
              const SizedBox(height: 8),
              Text(text, style: theme.textTheme.bodySmall),
            ],
          ],
        ),
      ),
    );
  }

  List<Widget> _table() {
    final table = DataTable(
      showCheckboxColumn: false,
      columns: const [
        DataColumn(label: Text('Port')),
        DataColumn(label: Text('State')),
        DataColumn(label: Text('Service')),
        DataColumn(label: Text('Product / version')),
        DataColumn(label: Text('TLS')),
        DataColumn(label: Text('Issues')),
      ],
      rows: [for (final p in ports) _row(p)],
    );
    return [
      SingleChildScrollView(scrollDirection: Axis.horizontal, child: table),
      for (final p in ports)
        if (_isOpen(p)) _PortDetails(target: target, port: p),
    ];
  }

  DataRow _row(PortRow p) {
    final id = _rowId(target, p);
    return DataRow(
      selected: expanded.contains(id),
      onSelectChanged: (_) => onToggle(id),
      cells: [
        DataCell(Text('${p.port}', key: Key('port-row-${p.port}'))),
        DataCell(Text(escapeControlChars(p.state))),
        DataCell(Text(p.displayService)),
        DataCell(Text(_productLine(p))),
        DataCell(_tls(p)),
        DataCell(Text('${p.findingIds.length}')),
      ],
    );
  }

  Widget _tls(PortRow p) {
    final tls = p.tls;
    return tls == null ? const Text(_kNone) : TlsGradeChip(grade: tls.grade);
  }

  Widget _portCard(BuildContext context, PortRow p) {
    final theme = Theme.of(context);
    final c = VsColors.of(context);
    final issues = p.findingIds.length;
    final state = escapeControlChars(p.state);
    final summary = InkWell(
      onTap: () => onToggle(_rowId(target, p)),
      borderRadius: BorderRadius.circular(VsShapes.innerRadius),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    'Port ${p.port} · ${p.displayService}',
                    style: theme.textTheme.titleSmall,
                  ),
                ),
                _tls(p),
              ],
            ),
            const SizedBox(height: 4),
            Text('$state · ${_productLine(p)}'),
            Text('Issues: $issues', style: theme.textTheme.bodySmall),
          ],
        ),
      ),
    );
    return Container(
      key: Key('port-card-${p.port}'),
      margin: const EdgeInsets.only(top: 8),
      decoration: BoxDecoration(
        border: Border.all(color: c.separator),
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          summary,
          if (_isOpen(p))
            Padding(
              padding: const EdgeInsets.fromLTRB(12, 0, 12, 12),
              child: _PortDetails(target: target, port: p),
            ),
        ],
      ),
    );
  }
}

/// What VibeScan learned about one port: where it listens, its banner, the
/// pages found, the certificate, and how many issues it has.
class _PortDetails extends StatelessWidget {
  const _PortDetails({required this.target, required this.port});

  final TargetRow target;
  final PortRow port;

  @override
  Widget build(BuildContext context) {
    final p = port;
    final issues = p.findingIds.length;
    return Padding(
      key: Key('port-details-${p.port}'),
      padding: const EdgeInsets.only(top: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('Port ${p.port}', style: Theme.of(context).textTheme.titleSmall),
          _Copyable(
            text: _hostPort(target.displayIp, p.port),
            copyKey: Key('copy-${p.port}'),
          ),
          if (p.bind case final bind?) Text('Listens on: ${_bindLabel(bind)}'),
          if (p.displayProcess case final process?) Text('Program: $process'),
          if (p.displayBanner case final banner?) ...[
            const _Label('Banner'),
            SelectableText(banner, style: kCodeStyle),
          ],
          ..._pages(),
          ..._encryption(),
          if (issues > 0) ...[
            const SizedBox(height: 8),
            Text(_issuesLine(issues)),
          ],
        ],
      ),
    );
  }

  /// The well-known pages that answered; absent ones are only counted.
  List<Widget> _pages() {
    final paths = port.http?.paths ?? const <HttpPathRow>[];
    final found = paths.where((x) => x.cls != 'absent').toList();
    final absent = paths.length - found.length;
    if (paths.isEmpty) return const [];
    final scheme = escapeControlChars(port.scheme ?? 'http');
    final base = '$scheme://${_hostPort(target.displayIp, port.port)}';
    return [
      const _Label('Pages found'),
      if (found.isEmpty) const Text('None of the checked pages answered.'),
      for (final (i, x) in found.indexed) ...[
        _Copyable(
          text: '$base${x.displayPath}',
          copyKey: Key('copy-${port.port}-page-$i'),
        ),
        Text('${x.status ?? _kNone} · ${escapeControlChars(x.cls)}'),
      ],
      if (absent > 0)
        Text('$absent more ${absent == 1 ? 'page' : 'pages'} not found'),
    ];
  }

  List<Widget> _encryption() {
    final tls = port.tls;
    if (tls == null) return const [];
    final cert = tls.cert;
    final negotiated = [tls.negotiatedVersion, tls.cipher].nonNulls;
    return [
      const _Label('Encryption'),
      Row(
        children: [
          const Text('Grade: '),
          TlsGradeChip(grade: tls.grade),
        ],
      ),
      if (negotiated.isNotEmpty)
        Text('Uses: ${escapeControlChars(negotiated.join(' · '))}'),
      if (cert != null) ...[
        Text('Subject: ${cert.displaySubject ?? _kNone}'),
        Text('Issuer: ${cert.displayIssuer ?? _kNone}'),
        Text('Expires: ${_expires(cert)}'),
        Text('Key: ${escapeControlChars(cert.key ?? _kNone)}'),
        Text('Signature hash: ${escapeControlChars(cert.sigHash ?? _kNone)}'),
        Text(
          'Trusted: ${_yesNo(cert.trusted)}'
          '${cert.selfSigned ? ' (self-signed)' : ''}',
        ),
        Text('Name matches: ${_yesNo(cert.nameOk)}'),
      ],
    ];
  }
}
