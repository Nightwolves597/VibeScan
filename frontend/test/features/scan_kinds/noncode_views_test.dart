import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/email/email_kind.dart';
import 'package:vibescan_frontend/features/network/network_kind.dart';
import 'package:vibescan_frontend/features/results/results_page.dart';
import 'package:vibescan_frontend/features/scan_kinds/noncode_results_shell.dart';
import 'package:vibescan_frontend/features/scan_kinds/noncode_scan_view.dart';
import 'package:vibescan_frontend/features/scan_kinds/registry.dart';
import 'package:vibescan_frontend/features/scan_kinds/results_dispatch.dart';
import 'package:vibescan_frontend/features/scan_kinds/scan_kind.dart';
import 'package:vibescan_frontend/features/scan_progress/scan_page.dart';
import 'package:vibescan_frontend/features/scan_progress/waiting_screen.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart' show apiWith, pumpHost;
import '../../support/kinds.dart';

final List<ScanEvent> _egress = [
  for (var i = 0; i < 10; i++)
    ScanEvent(
      phase: 'net_ports',
      level: 'info',
      message: 'tcp 10.0.0.5:$i → open (3 ms)',
      type: 'egress',
      file: '10.0.0.5:$i',
    ),
];

const List<KindStep> _steps = [
  KindStep('net_ports', 'Ports'),
  KindStep('net_tls', 'Encryption'),
];

ScanSummary _networkScan(String id) {
  return fakeScan(
    id: id,
    kind: 'network',
    status: 'running',
    phase: 'net_ports',
    target: const {'label': 'nas.local'},
  );
}

List<Widget> _emailSection(BuildContext context, ScanSummary scan) {
  return const [Text('email section')];
}

void main() {
  testWidgets('a running scan shows steps, egress and Stop', (tester) async {
    var cancelled = false;
    kScanKinds['network'] = testKind('network', steps: _steps);
    addTearDown(() => kScanKinds['network'] = networkKind);
    final scan = fakeScan(
      kind: 'network',
      status: 'running',
      phase: 'net_tls',
      target: const {'label': 'nas.local'},
      events: _egress,
    );
    await pumpHost(
      tester,
      NonCodeScanView(scan: scan, onCancel: () => cancelled = true),
    );
    final done = find.descendant(
      of: find.byKey(const Key('kind-step-net_ports')),
      matching: find.byIcon(Icons.check_circle),
    );
    expect(done, findsOneWidget);
    final current = find.descendant(
      of: find.byKey(const Key('kind-step-net_tls')),
      matching: find.byType(CircularProgressIndicator),
    );
    expect(current, findsOneWidget);
    expect(find.textContaining('10.0.0.5:'), findsNWidgets(8));
    expect(find.text('tcp 10.0.0.5:9 → open (3 ms)'), findsOneWidget);
    expect(find.text('tcp 10.0.0.5:1 → open (3 ms)'), findsNothing);
    await tester.tap(find.text('Stop now'));
    expect(cancelled, isTrue);
  });

  testWidgets('ScanPage shows the non-code view', (tester) async {
    kScanKinds['network'] = testKind(
      'network',
      steps: const [KindStep('net_ports', 'Ports')],
    );
    addTearDown(() => kScanKinds['network'] = networkKind);
    final throwing = MockClient((req) async => throw StateError('$req'));
    await pumpHost(
      tester,
      const ScanPage(scanId: 'n1'),
      overrides: [
        apiClientProvider.overrideWithValue(apiWith(throwing)),
        scanProvider.overrideWith((ref, id) => Stream.value(_networkScan(id))),
      ],
    );
    await tester.pump();
    expect(find.byType(NonCodeScanView), findsOneWidget);
    expect(find.byType(WaitingScreen), findsNothing);
    expect(find.byKey(const Key('kind-step-net_ports')), findsOneWidget);
  });

  test('resultsFor picks ResultsPage for code, the shell otherwise', () {
    expect(resultsFor(fakeScan(status: 'done')), isA<ResultsPage>());
    final email = fakeScan(kind: 'email', status: 'done');
    expect(resultsFor(email), isA<NonCodeResultsShell>());
  });

  testWidgets('the shell shows kind sections and locations', (tester) async {
    kScanKinds['email'] = testKind('email', sections: _emailSection);
    addTearDown(() => kScanKinds['email'] = emailKind);
    final finding = Finding.fromJson(const {
      'id': 7,
      'scan_id': 'e1',
      'title': 'Redis answers without a password',
      'severity': 'critical',
      'category': 'exposure',
      'status': 'open',
      'source_tool': 'network',
      'evidence': {'location': 'nas.local:6379'},
    });
    final scan = fakeScan(
      id: 'e1',
      kind: 'email',
      status: 'done',
      summary: fakeSummary(),
    );
    final page = FindingsPage(total: 1, items: [finding]);
    final fake = nonCodeFindingsProvider.overrideWith((ref, id) async => page);
    await pumpHost(
      tester,
      NonCodeResultsShell(scanId: 'e1', scan: scan),
      overrides: [fake],
    );
    await tester.pump();
    expect(find.text('email section'), findsOneWidget);
    expect(find.text('Redis answers without a password'), findsOneWidget);
    final where = tester.widget<Text>(
      find.byKey(const Key('finding-location-7')),
    );
    expect(where.data, 'nas.local:6379');
  });

  testWidgets('the shell escapes the state line and the grade', (tester) async {
    kScanKinds['email'] = testKind('email', stateLine: (_) => 'Sent\u202Eok');
    addTearDown(() => kScanKinds['email'] = emailKind);
    final scan = fakeScan(
      id: 'e2',
      kind: 'email',
      status: 'done',
      summary: fakeSummary(grade: 'B\u0007'),
    );
    const page = FindingsPage(total: 0, items: []);
    final fake = nonCodeFindingsProvider.overrideWith((ref, id) async => page);
    await pumpHost(
      tester,
      NonCodeResultsShell(scanId: 'e2', scan: scan),
      overrides: [fake],
    );
    await tester.pump();
    final state = tester.widget<Text>(
      find.byKey(const Key('noncode-state-line')),
    );
    expect(state.data, r'Sent\u202Eok');
    final grade = tester.widget<Text>(find.byKey(const Key('noncode-grade')));
    expect(grade.data, r'B\u0007');
  });

  testWidgets('the results route has a Back button while it loads', (
    tester,
  ) async {
    final never = Completer<ScanSummary>().future;
    await pumpHost(
      tester,
      const ScanResultsRoute(scanId: 's1'),
      overrides: [
        scanProvider.overrideWith((ref, id) => Stream.fromFuture(never)),
      ],
    );
    expect(find.byType(CircularProgressIndicator), findsOneWidget);
    expect(find.byKey(const Key('app-back')), findsOneWidget);
  });

  testWidgets('a scan that fails to load keeps the Back button', (
    tester,
  ) async {
    await pumpHost(
      tester,
      const ScanResultsRoute(scanId: 's1'),
      overrides: [
        scanProvider.overrideWith(
          (ref, id) => Stream<ScanSummary>.error(StateError('gone')),
        ),
      ],
    );
    await tester.pump();
    expect(find.text('Could not load this scan'), findsOneWidget);
    expect(find.byKey(const Key('app-back')), findsOneWidget);
  });
}
