import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/network/network_copy.dart';
import 'package:vibescan_frontend/features/network/network_kind.dart';
import 'package:vibescan_frontend/features/network/network_scan_form.dart';
import 'package:vibescan_frontend/features/network/targets_ports_section.dart';
import 'package:vibescan_frontend/features/scan_kinds/noncode_scan_view.dart';
import 'package:vibescan_frontend/features/scan_kinds/registry.dart';
import 'package:vibescan_frontend/features/scan_new/new_scan_page.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart' show apiWith, pumpHost, recordingClient;
import 'network_fixtures.dart';

const Map<String, Object?> _attestJson = {
  'kind': 'network',
  'text_version': 'net-v1',
  'explanation': 'VibeScan will connect from this computer to the device.',
  'statement': 'I own this device, or I have written permission to test it.',
  'public_text': '{host} is on the public internet ({ip}).',
};

Object? _fixtures(http.Request req) {
  return switch (req.url.path) {
    '/api/network/self' => kSelfJson,
    '/api/network/policy' => kPolicyJson,
    '/api/attestations/network' => _attestJson,
    _ => <String, Object?>{},
  };
}

/// A finished network check's summary: [open] of [total] findings still
/// open (the rest marked false positive), [openPorts] open ports.
RiskSummary _summary({
  int total = 0,
  int open = 0,
  int openPorts = 4,
  bool incomplete = false,
}) {
  return RiskSummary.fromJson(<String, Object?>{
    'risk': open == 0 ? 0.0 : 40.0,
    'grade': incomplete ? null : (open == 0 ? 'A' : 'C'),
    'incomplete': incomplete,
    'by_severity': <String, Object?>{if (open > 0) 'high': open},
    'total': total,
    'by_status': <String, Object?>{
      'open': open,
      if (total > open) 'false_positive': total - open,
    },
    'network': <String, Object?>{'targets': 1, 'open_ports': openPorts},
  });
}

List<String> _phases(ScanSummary scan) {
  return [for (final step in networkSteps(scan)) step.phase];
}

void main() {
  test('the registry holds the enabled network kind with its icon', () {
    final kind = kScanKinds['network']!;
    expect(kind.enabled, isTrue);
    expect(kind.label, 'Network');
    expect(scanKindIcon('network'), Icons.router_outlined);
    expect(
      kind.coverageCopy('not_applicable'),
      'VibeScan never load-tests a device',
    );
    expect(kind.coverageCopy('no_detector'), isNull);
    final cancelled = fakeNetworkScan(status: 'cancelled');
    expect(kind.stateLine(cancelled), 'Stopped by you');
  });

  test('a host check skips listeners and the rate limit unless asked', () {
    expect(_phases(fakeNetworkScan()), [
      'queued',
      'net_resolve',
      'net_ports',
      'net_services',
      'net_http',
      'net_tls',
      'summary',
      'done',
    ]);
    expect(_phases(fakeNetworkScan(mode: 'this_machine')), [
      'queued',
      'net_resolve',
      'net_listeners',
      'net_ports',
      'net_services',
      'net_http',
      'net_tls',
      'summary',
      'done',
    ]);
    expect(_phases(fakeNetworkScan(rateLimit: true)), [
      'queued',
      'net_resolve',
      'net_ports',
      'net_services',
      'net_http',
      'net_tls',
      'net_ratelimit',
      'summary',
      'done',
    ]);
    final both = fakeNetworkScan(mode: 'this_machine', rateLimit: true);
    final steps = networkSteps(both);
    for (final step in steps) {
      expect(step.label, kNetworkStepLabels[step.phase]);
    }
    expect(steps.length, 10);
  });

  group('networkStateLine', () {
    test('done with open findings counts the issues on the target', () {
      final three = fakeNetworkScan(summary: _summary(total: 3, open: 3));
      expect(
        networkStateLine(three),
        'Exposed services found — 3 issues on nas.local',
      );
      final one = fakeNetworkScan(summary: _summary(total: 1, open: 1));
      expect(
        networkStateLine(one),
        'Exposed services found — 1 issue on nas.local',
      );
    });

    test('done without open findings counts open ports, never "secure"', () {
      final clean = fakeNetworkScan(summary: _summary(openPorts: 4));
      final line = networkStateLine(clean)!;
      expect(line, 'Nothing exposed found — 4 open ports checked; no issues');
      expect(line.toLowerCase(), isNot(contains('secure')));
      // Findings marked false positive are not issues.
      final handled = fakeNetworkScan(
        summary: _summary(total: 2, open: 0, openPorts: 1),
      );
      expect(
        networkStateLine(handled),
        'Nothing exposed found — 1 open port checked; no issues',
      );
    });

    test('the open-port count falls back to the scan network block', () {
      final scan = fakeScan(
        id: 'net2',
        kind: 'network',
        status: 'done',
        phase: 'done',
        summary: RiskSummary.fromJson(const {'grade': 'A', 'total': 0}),
        target: const {'mode': 'host', 'label': 'nas.local'},
        network: const {'open_ports': 2},
      );
      expect(
        networkStateLine(scan),
        'Nothing exposed found — 2 open ports checked; no issues',
      );
    });

    test('an incomplete check says nothing answered', () {
      final scan = fakeNetworkScan(summary: _summary(incomplete: true));
      expect(
        networkStateLine(scan),
        'Nothing answered — nas.local did not answer on any checked port — '
        'it may be off, or a firewall drops connections',
      );
    });

    test('failed, cancelled and running', () {
      final failed = fakeNetworkScan(
        status: 'failed',
        phase: 'net_ports',
        error: 'Network checks are turned off in Settings',
      );
      expect(
        networkStateLine(failed),
        'Check stopped — Network checks are turned off in Settings',
      );
      final cancelled = fakeNetworkScan(status: 'cancelled', phase: 'net_http');
      expect(networkStateLine(cancelled), 'Stopped by you');
      final running = fakeNetworkScan(status: 'running', phase: 'net_tls');
      expect(networkStateLine(running), 'Checking nas.local — Encryption');
      final self = fakeNetworkScan(
        status: 'running',
        phase: 'net_listeners',
        mode: 'this_machine',
      );
      expect(
        networkStateLine(self),
        'Checking This computer — Listening programs',
      );
    });

    test('the label and the error are escaped', () {
      final done = fakeScan(
        id: 'net3',
        kind: 'network',
        status: 'done',
        phase: 'done',
        summary: _summary(total: 2, open: 2),
        target: const {'mode': 'host', 'label': 'nas\u202Elocal'},
      );
      expect(
        networkStateLine(done),
        r'Exposed services found — 2 issues on nas\u202Elocal',
      );
      final failed = fakeNetworkScan(
        status: 'failed',
        phase: 'net_ports',
        error: 'refused\u202Eok',
      );
      expect(networkStateLine(failed), r'Check stopped — refused\u202Eok');
    });
  });

  testWidgets('the results section is the Targets & ports table', (
    tester,
  ) async {
    await tester.pumpWidget(const SizedBox());
    final context = tester.element(find.byType(SizedBox));
    final sections = networkKind.resultsSections(context, fakeNetworkScan());
    final section = sections.single as TargetsPortsSection;
    expect(section.scanId, 'net1');
  });

  testWidgets('a running check marks Encryption current and offers Stop', (
    tester,
  ) async {
    final scan = fakeNetworkScan(status: 'running', phase: 'net_tls');
    await pumpHost(tester, NonCodeScanView(scan: scan, onCancel: () {}));
    final tls = find.byKey(const Key('kind-step-net_tls'));
    expect(
      find.descendant(of: tls, matching: find.text('Encryption')),
      findsOneWidget,
    );
    final spinner = find.byType(CircularProgressIndicator);
    expect(find.descendant(of: tls, matching: spinner), findsOneWidget);
    final ports = find.byKey(const Key('kind-step-net_ports'));
    expect(
      find.descendant(of: ports, matching: find.byIcon(Icons.check_circle)),
      findsOneWidget,
    );
    expect(find.byKey(const Key('kind-step-net_listeners')), findsNothing);
    expect(find.text('Stop now'), findsOneWidget);
  });

  testWidgets('New scan with kind=network shows the network form', (
    tester,
  ) async {
    final log = <http.Request>[];
    await pumpHost(
      tester,
      const NewScanPage(initialKind: 'network'),
      height: 2400,
      overrides: [
        projectsProvider.overrideWith((ref) async => const <Project>[]),
        healthProvider.overrideWith((ref) async => fakeHealth()),
        categoriesProvider.overrideWith((ref) async => fakeCategories),
        apiClientProvider.overrideWithValue(
          apiWith(recordingClient(log, _fixtures)),
        ),
      ],
    );
    await tester.pumpAndSettle();
    expect(find.byType(NetworkScanForm), findsOneWidget);
    expect(find.byKey(const Key('net-this-machine')), findsOneWidget);
    expect(find.byKey(const Key('new-scan-ai')), findsNothing);
  });
}
