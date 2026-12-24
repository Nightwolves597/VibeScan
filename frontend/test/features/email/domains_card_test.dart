import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/email/domains_card.dart';
import 'package:vibescan_frontend/features/results/results_page.dart';
import 'package:vibescan_frontend/features/results/segments.dart';
import 'package:vibescan_frontend/features/results/verdict_row.dart';
import 'package:vibescan_frontend/features/scan_kinds/registry.dart';
import 'package:vibescan_frontend/features/scan_new/new_scan_page.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

const String _nothing =
    'Nothing was looked up. VibeScan only checks a domain when you start '
    'a check.';

const Map<String, Object?> _envEvidence = {
  'file': '.env.example',
  'line': 12,
  'kind': 'key',
  'key': 'MAIL_FROM',
};

const Map<String, Object?> _mailerEvidence = {
  'file': 'server/mailer.js',
  'line': 6,
  'kind': 'sender',
  'key': null,
};

const Map<String, Object?> _plainEvidence = {
  'file': 'mail.py',
  'line': 1,
  'kind': 'sender',
  'key': null,
};

const Map<String, Object?> _shopEntry = {
  'domain': 'shop.dev',
  'registrable': 'shop.dev',
  'confidence': 'high',
  'count': 3,
  'providers': ['sendgrid'],
  'evidence': [_envEvidence],
};

const Map<String, Object?> _helpEntry = {
  'domain': 'help.shop.dev',
  'registrable': 'shop.dev',
  'confidence': 'medium',
  'count': 1,
  'providers': [],
  'evidence': [_mailerEvidence],
};

final harvested = RiskSummary.fromJson({
  'email_domains': [_shopEntry, _helpEntry],
});

const Map<String, Object?> _shopCheck = {
  'domain': 'shop.dev',
  'scan_id': 'e1',
  'status': 'done',
  'mode': 'pasted',
  'finished_at': '2026-11-03T10:00:00Z',
  'grade': 'B',
  'coverage': 'partial',
  'counts': {'critical': 1, 'high': 0, 'medium': 0, 'low': 0, 'info': 0},
};

const Map<String, Object?> _status = {
  'live_allowed': false,
  'resolvers': [],
  'resolver_error': null,
  'limits': {
    'max_domains': 5,
    'max_queries': 120,
    'wall_s': 60.0,
    'max_paste_chars': 65536,
  },
};

const Map<String, Object?> _attest = {
  'kind': 'email',
  'text_version': 'email-v1',
  'explanation': null,
  'statement': 'I own these domains or I am authorised to check them.',
  'public_text': null,
};

const SegmentCounts _noCounts = SegmentCounts(
  all: 0,
  fixSoon: 0,
  worthALook: 0,
  done: 0,
);

const FindingsPage _noFindings = FindingsPage(total: 0, items: []);

const StatsOverview _stats = StatsOverview();

/// A low-confidence harvested domain seen once, sending via [providers].
Map<String, Object?> _entry(
  String domain, {
  List<String> providers = const [],
}) {
  return {
    'domain': domain,
    'registrable': domain,
    'confidence': 'low',
    'count': 1,
    'providers': providers,
    'evidence': [_plainEvidence],
  };
}

/// Answers the email endpoints the card and the form call.
Object? _answer(http.Request req, List<Map<String, Object?>> checks) {
  return switch (req.url.path) {
    '/api/email/checks' => {'items': checks},
    '/api/email/status' => _status,
    '/api/attestations/email' => _attest,
    _ => const <String, Object?>{},
  };
}

/// [emailDomainsCard] of [scan] in a scrolling page.
Widget _cardPage(ScanSummary scan) {
  return SingleChildScrollView(
    child: Builder(
      builder: (c) => emailDomainsCard(c, scan) ?? const SizedBox(),
    ),
  );
}

/// Pumps [emailDomainsCard] of [scan]; `/api/email/checks` answers
/// `{'items': checks}`. Returns the request log.
Future<List<http.Request>> pumpCard(
  WidgetTester tester,
  ScanSummary scan, {
  List<Map<String, Object?>> checks = const [],
}) async {
  final log = <http.Request>[];
  final client = recordingClient(log, (req) => _answer(req, checks));
  await pumpHost(
    tester,
    _cardPage(scan),
    overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
    height: 2000,
  );
  await tester.pumpAndSettle();
  return log;
}

Finder _inside(Finder of, Finder what) {
  return find.descendant(of: of, matching: what);
}

/// The `/scan/new` route as `app.dart` builds it.
GoRoute _newScanRoute() {
  return GoRoute(
    path: '/scan/new',
    builder: (_, state) {
      final query = Map<String, String>.of(state.uri.queryParameters);
      final kind = query.remove('kind') ?? 'code';
      query.remove('project');
      return NewScanPage(initialKind: kind, kindQuery: query);
    },
  );
}

void main() {
  testWidgets(
    'the card lists domains, evidence, providers and the last check',
    (tester) async {
      final scan = fakeScan(id: 'c1', status: 'done', summary: harvested);
      final log = await pumpCard(tester, scan, checks: [_shopCheck]);
      expect(find.text('Sending domains found in your code'), findsOneWidget);
      expect(
        find.text('found in .env.example:12 (MAIL_FROM) (+2 more)'),
        findsOneWidget,
      );
      expect(find.text('found in server/mailer.js:6'), findsOneWidget);
      expect(find.text('sends via SendGrid'), findsOneWidget);
      expect(
        find.text('Last checked 3 Nov: grade B (not everything was checked)'),
        findsOneWidget,
      );
      final shop = find.byKey(const Key('email-check-shop.dev'));
      expect(_inside(shop, find.text('Check again')), findsOneWidget);
      final help = find.byKey(const Key('email-check-help.shop.dev'));
      expect(
        _inside(help, find.text('Check email authentication')),
        findsOneWidget,
      );
      final row = find.byKey(const Key('email-domain-row-shop.dev'));
      expect(_inside(row, find.text('high confidence')), findsOneWidget);
      expect(find.text(_nothing), findsOneWidget);
      // One local checks request per domain (M6-F01: `requestJson` cannot
      // repeat a query key); nothing else is asked for.
      final paths = log.map((r) => r.url.path).toList();
      expect(paths, ['/api/email/checks', '/api/email/checks']);
      final asked = log.map((r) => r.url.queryParameters['domain']).toList();
      expect(asked, ['shop.dev', 'help.shop.dev']);
    },
  );

  testWidgets(
    'the card is absent for old scans, empty lists and non-code scans',
    (tester) async {
      final got = <Widget?>[];
      final empty = RiskSummary.fromJson({'email_domains': []});
      final old = fakeScan(status: 'done', summary: fakeSummary());
      final none = fakeScan(status: 'done', summary: empty);
      final e = fakeScan(kind: 'email', status: 'done', summary: harvested);
      await pumpHost(
        tester,
        Builder(
          builder: (c) {
            got.addAll([
              emailDomainsCard(c, old),
              emailDomainsCard(c, none),
              emailDomainsCard(c, e),
            ]);
            return const SizedBox();
          },
        ),
      );
      expect(got, [null, null, null]);
    },
  );

  testWidgets('a failed checks request still lists the rows, at most 10', (
    tester,
  ) async {
    final summary = RiskSummary.fromJson({
      'email_domains': [
        _entry('a.dev', providers: ['google', 'microsoft']),
        _entry('b.dev', providers: ['mandrill']),
        for (var i = 0; i < 10; i++) _entry('m$i.dev'),
      ],
    });
    final log = <http.Request>[];
    // Not VibeScan JSON, so `emailChecks` throws `bad_response`.
    final client = recordingClient(log, (req) => 'not a map');
    final scan = fakeScan(id: 'c1', status: 'done', summary: summary);
    await pumpHost(
      tester,
      _cardPage(scan),
      overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
      height: 4000,
    );
    await tester.pumpAndSettle();
    expect(log, isNotEmpty);
    expect(find.text('sends via Google, Microsoft 365'), findsOneWidget);
    expect(find.text('sends via Mailchimp Transactional'), findsOneWidget);
    expect(find.text('Check email authentication'), findsNWidgets(10));
    expect(find.byKey(const Key('email-domain-row-m7.dev')), findsOneWidget);
    expect(find.byKey(const Key('email-domain-row-m8.dev')), findsNothing);
    expect(find.text('Check again'), findsNothing);
    expect(find.textContaining('Last checked'), findsNothing);
    expect(find.text(_nothing), findsOneWidget);
  });

  test('shortDate is day and month in local time', () {
    expect(shortDate(DateTime(2026, 11, 3, 10)), '3 Nov');
    expect(shortDate(DateTime(2026, 1, 21)), '21 Jan');
  });

  testWidgets('Check email authentication opens the prefilled form', (
    tester,
  ) async {
    final scan = fakeScan(id: 'c1', status: 'done', summary: harvested);
    final log = <http.Request>[];
    final client = recordingClient(log, (req) => _answer(req, [_shopCheck]));
    final router = await pumpRouted(
      tester,
      initial: '/',
      height: 2000,
      routes: [
        GoRoute(
          path: '/',
          builder: (_, _) => Scaffold(body: _cardPage(scan)),
        ),
        _newScanRoute(),
      ],
      overrides: [
        apiClientProvider.overrideWithValue(apiWith(client)),
        projectsProvider.overrideWith((ref) async => const <Project>[]),
        healthProvider.overrideWith((ref) async => fakeHealth()),
        categoriesProvider.overrideWith((ref) async => fakeCategories),
        settingsProvider.overrideWith((ref) async => fakeSettings()),
      ],
    );
    await tester.pump();
    await tester.tap(find.byKey(const Key('email-check-help.shop.dev')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(
      locationOf(router),
      '/scan/new?kind=email&domains=help.shop.dev&from=c1',
    );
    final kinds = tester.widget<SegmentedButton<String>>(
      find.byKey(const Key('new-scan-kind')),
    );
    expect(kinds.selected, {'email'});
    expect(
      find.byKey(const Key('email-domain-chip-help.shop.dev')),
      findsOneWidget,
    );
  });

  testWidgets('the card sits after the verdict row on code results', (
    tester,
  ) async {
    expect(kCodeResultsCards, contains(emailDomainsCard));
    final scan = fakeScan(
      id: 'c1',
      status: 'done',
      phase: 'done',
      progress: 100,
      summary: harvested,
    );
    final log = <http.Request>[];
    final client = recordingClient(log, (req) => _answer(req, const []));
    await pumpRouted(
      tester,
      initial: '/scans/c1/findings',
      height: 2000,
      routes: [
        stubRoute('/', 'HOME'),
        GoRoute(
          path: '/scans/:id/findings',
          builder: (_, s) => ResultsPage(scanId: s.pathParameters['id']!),
        ),
      ],
      overrides: [
        appearanceProvider.overrideWithValue(const Appearance()),
        healthProvider.overrideWith((ref) async => fakeHealth()),
        scanProvider.overrideWith((ref, id) => Stream.value(scan)),
        segmentCountsProvider.overrideWith((ref, id) async => _noCounts),
        findingsProvider.overrideWith((ref, key) async => _noFindings),
        projectsProvider.overrideWith((ref) async => const <Project>[]),
        statsOverviewProvider.overrideWith((ref) async => _stats),
        apiClientProvider.overrideWithValue(apiWith(client)),
      ],
    );
    await tester.pump();
    final card = find.byKey(const Key('email-domains-card'));
    expect(card, findsOneWidget);
    final verdict = find.byType(VerdictRow);
    expect(verdict, findsOneWidget);
    final cardY = tester.getTopLeft(card).dy;
    final verdictY = tester.getTopLeft(verdict).dy;
    expect(cardY, greaterThan(verdictY));
  });
}
