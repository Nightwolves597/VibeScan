import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/features/email/domains_card.dart';
import 'package:vibescan_frontend/features/email/email_copy.dart';
import 'package:vibescan_frontend/features/email/email_kind.dart';
import 'package:vibescan_frontend/features/email/email_results.dart';
import 'package:vibescan_frontend/features/scan_kinds/noncode_results_shell.dart';
import 'package:vibescan_frontend/features/scan_kinds/noncode_scan_view.dart';
import 'package:vibescan_frontend/features/scan_kinds/registry.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart' show pumpHost;

const String _txtQuery = 'udp 10.0.0.1:53 → ok (23 ms) · TXT shop.dev';
const String _dmarcQuery = 'udp 10.0.0.1:53 → ok (4 ms) · TXT _dmarc.shop.dev';

const List<ScanEvent> _dnsEvents = [
  ScanEvent(phase: 'parse', level: 'info', message: 'Read the domains'),
  ScanEvent(
    phase: 'dns',
    level: 'info',
    message: _txtQuery,
    type: 'egress',
    file: '10.0.0.1:53',
  ),
  ScanEvent(
    phase: 'dns',
    level: 'info',
    message: _dmarcQuery,
    type: 'egress',
    file: '10.0.0.1:53',
  ),
];

const Map<String, Object?> _spf = {
  'type': 'spf',
  'name': 'shop.dev',
  'state': 'found',
  'source': 'pasted',
  'selector': null,
  'note': null,
  'raw': 'v=spf1 -all',
  'facts': {},
  'terms': [],
  'finding_ids': [],
};

const Map<String, Object?> _block = {
  'mode': 'pasted',
  'dns': null,
  'domains': [
    {
      'domain': 'shop.dev',
      'org_domain': 'shop.dev',
      'not_checked': ['mx'],
      'selectors_tried': 0,
      'selectors_note': null,
      'message': null,
      'records': [_spf],
    },
  ],
};

final RiskSummary _partial = RiskSummary.fromJson({
  'grade': 'A',
  'total': 0,
  'coverage': {'email_auth': 'partial'},
  'coverage_reasons': {'email_auth': 'records_not_provided'},
});

Map<String, Object?> _target(String mode) {
  return {
    'label': 'Email · shop.dev',
    'domains': ['shop.dev'],
    'mode': mode,
    'source_scan_id': null,
  };
}

/// The phases of the registered email kind's steps for [scan].
List<String> _phases(ScanSummary scan) {
  return kScanKinds['email']!.steps(scan).map((s) => s.phase).toList();
}

Finder _inside(Finder of, Finder what) {
  return find.descendant(of: of, matching: what);
}

void main() {
  testWidgets('emailKind is enabled and wires every slot', (tester) async {
    final kind = kScanKinds['email']!;
    expect(kind, same(emailKind));
    expect(kind.kind, 'email');
    expect(kind.enabled, isTrue);
    expect(kind.label, 'Email');
    expect(kind.icon, Icons.mail_outline);
    expect(kind.steps, emailSteps);
    expect(kind.resultsSections, emailResultsSections);
    expect(kind.codeResultsCards, [emailDomainsCard]);
    expect(kind.coverageCopy, emailCoverageCopy);
    expect(kind.stateLine, emailStateLine);
    final pasted = fakeScan(kind: 'email', target: _target('pasted'));
    final live = fakeScan(kind: 'email', target: _target('live'));
    expect(_phases(pasted), ['parse', 'evaluate', 'summary', 'done']);
    expect(_phases(live), ['parse', 'dns', 'evaluate', 'summary', 'done']);
    expect(
      kind.coverageCopy('dns_incomplete'),
      'some DNS lookups did not finish',
    );
    final scan = fakeScan(
      id: 'e1',
      kind: 'email',
      status: 'done',
      coverage: const {'email_auth': 'partial'},
      target: _target('pasted'),
      email: _block,
      summary: _partial,
    );
    const page = FindingsPage(total: 0, items: []);
    await pumpHost(
      tester,
      NonCodeResultsShell(scanId: 'e1', scan: scan),
      overrides: [
        nonCodeFindingsProvider.overrideWith((ref, id) async => page),
      ],
      height: 2000,
    );
    await tester.pump();
    expect(find.byKey(const Key('email-header')), findsOneWidget);
    final state = find.byKey(const Key('noncode-state-line'));
    expect(tester.widget<Text>(state).data, 'No issues in what was checked');
    expect(find.text('No issues found'), findsNothing);
    expect(find.textContaining('were not pasted'), findsOneWidget);
  });

  testWidgets('the waiting shell shows the DNS lines', (tester) async {
    final scan = fakeScan(
      id: 'e2',
      kind: 'email',
      status: 'running',
      phase: 'dns',
      target: _target('live'),
      events: _dnsEvents,
    );
    await pumpHost(tester, NonCodeScanView(scan: scan, onCancel: () {}));
    final dns = find.byKey(const Key('kind-step-dns'));
    final spinner = _inside(dns, find.byType(CircularProgressIndicator));
    expect(spinner, findsOneWidget);
    final parse = find.byKey(const Key('kind-step-parse'));
    expect(_inside(parse, find.byIcon(Icons.check_circle)), findsOneWidget);
    expect(find.byKey(const Key('kind-step-summary')), findsOneWidget);
    expect(find.text(_txtQuery), findsOneWidget);
    expect(find.text(_dmarcQuery), findsOneWidget);
  });
}
