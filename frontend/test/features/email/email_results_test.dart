import 'package:flutter/material.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/email/email_models.dart';
import 'package:vibescan_frontend/features/email/email_results.dart';
import 'package:vibescan_frontend/features/scan_kinds/noncode_results_shell.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart'
    show locationOf, pumpHost, pumpRouted, stubRoute;

const _title = 'SPF lets any server send mail as shop.dev';
const _notChecked = 'Not checked: MX, MTA-STS, TLS-RPT, BIMI were not pasted';
const _lookups = 'at least 1 of 10 — includes not checked';
const _again = '/scan/new?kind=email&domains=shop.dev&mode=pasted';
const _incomplete = 'Some DNS lookups did not finish (1 timed out)';
const _noRecord = '(no record at _dmarc.shop.dev)';
const _bimiRaw = 'v=BIMI1; l=https://evil.example/logo.svg';
const _bidiRaw = 'v=BIMI1; l=x\u202egvs.exe';
const _bidiShown = r'v=BIMI1; l=x\u202Egvs.exe';
const _evilTitle = 'Lets any\u202e server send';
const _evilShown = r'Lets any\u202E server send';

const Map<String, Object?> _spf = {
  'type': 'spf',
  'name': 'shop.dev',
  'state': 'found',
  'source': 'nslookup',
  'selector': null,
  'note': null,
  'raw': 'v=spf1 include:_spf.google.com +all',
  'facts': {'lookups': 1, 'lookups_exact': false, 'all': '+all'},
  'terms': [
    {
      'text': 'v=spf1',
      'meaning': 'This is an SPF record.',
      'lookups': null,
      'rule': null,
    },
    {
      'text': '+all',
      'meaning': 'Mail from any other server: pass.',
      'lookups': null,
      'rule': 'spf.all_pass',
    },
  ],
  'finding_ids': [41],
};

const Map<String, Object?> _bimi = {
  'type': 'bimi',
  'name': 'default._bimi.shop.dev',
  'state': 'found',
  'source': 'pasted',
  'selector': null,
  'note': null,
  'raw': _bimiRaw,
  'facts': {},
  'terms': [],
  'finding_ids': [],
};

const Map<String, Object?> _timedOut = {
  'type': 'dmarc',
  'name': '_dmarc.shop.dev',
  'state': 'lookup_failed',
  'source': 'live',
  'selector': null,
  'note': 'timed out',
  'raw': '',
  'facts': {},
  'terms': [],
  'finding_ids': [],
};

Map<String, Object?> _bimiWith(String raw) => {..._bimi, 'raw': raw};

Map<String, Object?> _domain(List<Map<String, Object?>> records) {
  return {
    'domain': 'shop.dev',
    'org_domain': 'shop.dev',
    'not_checked': ['mx', 'mta_sts', 'tls_rpt', 'bimi'],
    'selectors_tried': 0,
    'selectors_note': null,
    'message': {
      'from': 'shop.dev',
      'results': [
        {'method': 'dmarc', 'result': 'fail'},
      ],
    },
    'records': records,
  };
}

Map<String, Object?> _block(
  String mode,
  Map<String, Object?>? dns,
  List<Map<String, Object?>> records,
) {
  final domains = [_domain(records)];
  return {'mode': mode, 'dns': dns, 'domains': domains};
}

Map<String, Object?> _target(String mode, String? from) {
  return {
    'label': 'Email · shop.dev',
    'domains': ['shop.dev'],
    'mode': mode,
    'source_scan_id': from,
  };
}

RiskSummary _summary({int total = 1, String reason = 'records_not_provided'}) {
  return RiskSummary.fromJson({
    'total': total,
    'coverage': {'email_auth': 'partial'},
    'coverage_reasons': {'email_auth': reason},
  });
}

ScanSummary _scan({
  String mode = 'pasted',
  String? from,
  Map<String, Object?>? dns,
  List<Map<String, Object?>> records = const [_spf, _bimi],
  String reason = 'records_not_provided',
}) {
  return fakeScan(
    id: 'e1',
    kind: 'email',
    status: 'done',
    coverage: const {'email_auth': 'partial'},
    target: _target(mode, from),
    email: _block(mode, dns, records),
    summary: _summary(reason: reason),
  );
}

final _finding = fakeFinding(
  id: 41,
  severity: 'critical',
  title: _title,
  ruleId: 'vibescan.email.spf.all_pass',
  sourceTool: 'email',
);

/// The code scan an email check came from.
ScanSummary _codeScan(String id, {String name = 'shop.zip'}) {
  return ScanSummary(
    id: id,
    displayName: name,
    mode: 'full',
    categories: const <String>[],
    status: 'done',
    phase: 'done',
    progressPct: 100,
    events: const <ScanEvent>[],
  );
}

DnsQueryRow _row(String qname, int ms) {
  return DnsQueryRow(
    qname: qname,
    qtype: 'TXT',
    transport: 'udp',
    resolver: '192.168.1.1',
    rcode: 'NOERROR',
    answers: 1,
    ms: ms,
    outcome: 'ok',
  );
}

Finder _inside(Finder card, Finder what) {
  return find.descendant(of: card, matching: what);
}

/// WCAG contrast ratio between two opaque colours.
double _contrast(Color a, Color b) {
  final la = a.computeLuminance();
  final lb = b.computeLuminance();
  final hi = la > lb ? la : lb;
  final lo = la > lb ? lb : la;
  return (hi + 0.05) / (lo + 0.05);
}

List<Override> _overrides(
  List<Finding> findings,
  List<DnsQueryRow> rows, {
  String codeName = 'shop.zip',
}) {
  final page = FindingsPage(total: findings.length, items: findings);
  return [
    nonCodeFindingsProvider.overrideWith((ref, id) async => page),
    dnsQueriesProvider.overrideWith((ref, id) async => rows),
    scanProvider.overrideWith(
      (ref, id) => Stream.value(_codeScan(id, name: codeName)),
    ),
  ];
}

/// The sections in a scrolling column, as the results shell lays them out.
class _Sections extends StatelessWidget {
  const _Sections(this.scan);

  final ScanSummary scan;

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: emailResultsSections(context, scan),
      ),
    );
  }
}

Future<void> pumpSections(
  WidgetTester tester,
  ScanSummary scan, {
  List<Finding> findings = const <Finding>[],
  List<DnsQueryRow> rows = const <DnsQueryRow>[],
}) async {
  await pumpHost(
    tester,
    _Sections(scan),
    overrides: _overrides(findings, rows),
    height: 2000,
  );
  await tester.pump();
}

void main() {
  testWidgets('record cards, explained terms, issues and the coverage line', (
    tester,
  ) async {
    await pumpSections(tester, _scan(), findings: [_finding]);
    expect(find.text('Email check · shop.dev'), findsOneWidget);
    expect(find.text(_notChecked), findsOneWidget);
    final spf = find.byKey(const Key('email-record-shop.dev-0'));
    expect(_inside(spf, find.text('Found')), findsOneWidget);
    expect(_inside(spf, find.text(_lookups)), findsOneWidget);
    expect(_inside(spf, find.text('Critical · $_title')), findsOneWidget);
    expect(find.bySemanticsLabel('Caused: $_title'), findsOneWidget);
    final term = find.byKey(const Key('record-term-1'));
    expect(_inside(term, find.byIcon(Icons.error_outline)), findsOneWidget);
    final plain = find.byKey(const Key('record-term-0'));
    expect(_inside(plain, find.byType(Icon)), findsNothing);
    expect(find.text('dmarc=fail'), findsOneWidget);
    expect(find.byKey(const Key('email-lookups')), findsNothing);
  });

  testWidgets('record text is never a link', (tester) async {
    await pumpSections(tester, _scan(), findings: [_finding]);
    final bimi = find.byKey(const Key('email-record-shop.dev-1'));
    expect(_inside(bimi, find.byType(SelectableText)), findsOneWidget);
    expect(_inside(bimi, find.text(_bimiRaw)), findsOneWidget);
    // The copy button is the only part of the card that reacts to a tap.
    final copy = _inside(bimi, find.byKey(const Key('record-copy')));
    expect(_inside(bimi, find.byType(InkWell)), findsOneWidget);
    expect(_inside(copy, find.byType(InkWell)), findsOneWidget);
  });

  test('state line and check-again location', () {
    final scan = _scan();
    expect(emailStateLine(scan), isNull);
    final clean = fakeScan(
      kind: 'email',
      status: 'done',
      coverage: const {'email_auth': 'partial'},
      target: scan.target,
      email: scan.email,
      summary: _summary(total: 0),
    );
    expect(emailStateLine(clean), 'No issues in what was checked');
    final ran = fakeScan(kind: 'email', summary: _summary(total: 0));
    expect(emailStateLine(ran), isNull);
    expect(checkAgainLocation(scan), _again);
  });

  testWidgets('live scans list their DNS lookups', (tester) async {
    const dns = {
      'resolvers': ['192.168.1.1'],
      'queries': 2,
      'capped': false,
      'wall_s': 0.1,
    };
    final rows = [_row('shop.dev', 2), _row('_dmarc.shop.dev', 3)];
    await pumpSections(
      tester,
      _scan(mode: 'live', dns: dns),
      rows: rows,
    );
    final tile = find.byKey(const Key('email-lookups'));
    expect(_inside(tile, find.text('DNS lookups (2)')), findsOneWidget);
    expect(find.byKey(const Key('email-lookup-0')), findsNothing);
    await tester.tap(find.text('DNS lookups (2)'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('email-lookup-0')), findsOneWidget);
    expect(find.text('TXT _dmarc.shop.dev → ok · 3 ms'), findsOneWidget);
  });

  testWidgets('dns_incomplete shows the timed-out count', (tester) async {
    final scan = _scan(
      mode: 'live',
      dns: const {'queries': 4},
      records: const [_spf, _timedOut],
      reason: 'dns_incomplete',
    );
    await pumpSections(tester, scan);
    final line = find.byKey(const Key('email-coverage-line'));
    expect(tester.widget<Text>(line).data, _incomplete);
    expect(find.textContaining('Not checked:'), findsNothing);
    final failed = find.byKey(const Key('email-record-shop.dev-1'));
    expect(_inside(failed, find.text('Lookup failed')), findsOneWidget);
    expect(_inside(failed, find.text(_noRecord)), findsOneWidget);
  });

  testWidgets('the from-scan link names the code scan', (tester) async {
    final scan = _scan(from: 'c1');
    final router = await pumpRouted(
      tester,
      initial: '/',
      routes: [
        GoRoute(
          path: '/',
          builder: (_, _) => Scaffold(body: _Sections(scan)),
        ),
        stubRoute('/scans/:id/findings', 'findings page'),
      ],
      overrides: _overrides(const [], const []),
    );
    await tester.pump();
    final link = find.byKey(const Key('email-from-scan'));
    expect(_inside(link, find.text('From scan shop.zip')), findsOneWidget);
    expect(checkAgainLocation(scan), '$_again&from=c1');
    await tester.tap(link);
    await tester.pumpAndSettle();
    expect(locationOf(router), '/scans/c1/findings');
    expect(find.text('findings page'), findsOneWidget);
  });

  testWidgets('the from-scan link escapes control characters', (tester) async {
    final scan = _scan(from: 'c1');
    await pumpRouted(
      tester,
      initial: '/',
      routes: [
        GoRoute(
          path: '/',
          builder: (_, _) => Scaffold(body: _Sections(scan)),
        ),
      ],
      overrides: _overrides(
        const [],
        const [],
        codeName: 'shop\u202E\u0007.zip',
      ),
    );
    await tester.pump();
    final link = find.byKey(const Key('email-from-scan'));
    expect(
      _inside(link, find.text(r'From scan shop\u202E\u0007.zip')),
      findsOneWidget,
    );
    expect(find.textContaining('\u202E'), findsNothing);
  });

  for (final themeMode in [ThemeMode.light, ThemeMode.dark]) {
    for (final mode in ['pasted', 'live']) {
      testWidgets('the $mode chip is readable (${themeMode.name})', (
        tester,
      ) async {
        final scan = _scan(mode: mode);
        await pumpRouted(
          tester,
          initial: '/',
          routes: [
            GoRoute(
              path: '/',
              builder: (_, _) => Scaffold(body: _Sections(scan)),
            ),
          ],
          overrides: _overrides(const [], const []),
          themeMode: themeMode,
        );
        final chip = find.byKey(const Key('email-mode-chip'));
        final box = tester.widget<DecoratedBox>(chip);
        final fill = (box.decoration as BoxDecoration).color!;
        final label = mode == 'live' ? 'Live' : 'Pasted';
        final text = tester.widget<Text>(_inside(chip, find.text(label)));
        final ink = text.style!.color!;
        expect(ink, isNot(fill));
        expect(_contrast(ink, fill), greaterThanOrEqualTo(4.5));
        final icon = tester.widget<Icon>(_inside(chip, find.byType(Icon)));
        expect(icon.color, ink);
      });
    }
  }

  testWidgets('bidi and control characters are escaped', (tester) async {
    final evil = fakeFinding(
      id: 41,
      title: _evilTitle,
      ruleId: 'vibescan.email.spf.all_pass',
    );
    final scan = _scan(records: [_spf, _bimiWith(_bidiRaw)]);
    await pumpSections(tester, scan, findings: [evil]);
    expect(find.textContaining('\u202e'), findsNothing);
    expect(find.text(_bidiShown), findsOneWidget);
    expect(find.text('High · $_evilShown'), findsOneWidget);
    expect(find.bySemanticsLabel('Caused: $_evilShown'), findsOneWidget);
  });
}
