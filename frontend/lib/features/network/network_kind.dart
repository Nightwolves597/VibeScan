/// The network scan kind (M5): its New scan form, its waiting-screen steps,
/// its Targets & ports section, its coverage copy and its verdict line. It
/// replaces the foundation's stub (contract R81); the registry is untouched.
library;

import 'package:flutter/material.dart';

import '../../core/models.dart';
import '../../core/status.dart' show openCount;
import '../scan_kinds/scan_kind.dart';
import 'network_copy.dart';
import 'network_scan_form.dart';
import 'targets_ports_section.dart';

final ScanKindUi networkKind = ScanKindUi(
  kind: 'network',
  label: 'Network',
  icon: Icons.router_outlined,
  enabled: true,
  form: (context, query) => NetworkScanForm(query: query),
  steps: networkSteps,
  resultsSections: (context, scan) => [TargetsPortsSection(scanId: scan.id)],
  coverageCopy: networkCoverageCopy,
  stateLine: networkStateLine,
);

KindStep _step(String phase) => KindStep(phase, kNetworkStepLabels[phase]!);

/// The waiting-screen steps of [scan]: `net_listeners` only when it checks
/// this computer, `net_ratelimit` only when the login rate limit is on.
List<KindStep> networkSteps(ScanSummary scan) {
  final target = scan.target;
  return [
    _step('queued'),
    _step('net_resolve'),
    if (target?['mode'] == 'this_machine') _step('net_listeners'),
    _step('net_ports'),
    _step('net_services'),
    _step('net_http'),
    _step('net_tls'),
    if (target?['rate_limit'] == true) _step('net_ratelimit'),
    _step('summary'),
    _step('done'),
  ];
}

String _plural(int n, String one, String many) => '$n ${n == 1 ? one : many}';

/// The checked target's label, escaped.
String _label(ScanSummary scan) {
  final label = scan.target?['label'];
  if (label is String && label.isNotEmpty) return escapeControlChars(label);
  return scan.title;
}

/// `summary.network.open_ports` (also served as `ScanOut.network`); 0 when
/// neither says.
int _openPorts(ScanSummary scan) {
  final fromSummary = scan.summary?.raw['network'];
  final counts = fromSummary is Map ? fromSummary : scan.network;
  final open = counts?['open_ports'];
  return open is num ? open.toInt() : 0;
}

/// The verdict reason line of a network scan (spec §11.4). A clean check
/// never says "secure": it only reports what was checked.
String? networkStateLine(ScanSummary scan) {
  final label = _label(scan);
  switch (scan.status) {
    case 'queued':
    case 'running':
      final step = kNetworkStepLabels[scan.phase];
      return step == null ? 'Checking $label' : 'Checking $label — $step';
    case 'failed':
      final error = scan.error;
      if (error == null || error.isEmpty) return 'Check stopped';
      return 'Check stopped — ${escapeControlChars(error)}';
    case 'cancelled':
      return 'Stopped by you';
    case 'done':
      final summary = scan.summary;
      if (summary == null || summary.isIncomplete) {
        return 'Nothing answered — $label did not answer on any checked '
            'port — it may be off, or a firewall drops connections';
      }
      final open = openCount(summary);
      if (open > 0) {
        final issues = _plural(open, 'issue', 'issues');
        return 'Exposed services found — $issues on $label';
      }
      final ports = _plural(_openPorts(scan), 'open port', 'open ports');
      return 'Nothing exposed found — $ports checked; no issues';
    default:
      return null;
  }
}
