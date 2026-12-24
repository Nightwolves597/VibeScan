import 'dart:convert';

import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/results/results_page.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

Map<String, Object?> _ai(String state, int done) {
  return <String, Object?>{
    'state': state,
    'done_count': done,
    'total': 14,
    'phase': state == 'running' ? 'ai_triage' : 'done',
    'run_id': 1,
    'triage': <String, Object?>{'planned': 14, 'done': done},
    'review': <String, Object?>{},
  };
}

Map<String, Object?> _scan(Map<String, Object?> ai) {
  return <String, Object?>{
    ...scanJson(status: 'done', ai: ai),
    'summary': <String, Object?>{
      'risk': 12,
      'grade': 'B',
      'incomplete': false,
      'by_severity': <String, Object?>{'high': 1},
      'by_category': <String, Object?>{'injection': 1},
      'total': 1,
      'by_status': <String, Object?>{'open': 1},
      'files_scanned': 4,
    },
    'coverage': <String, Object?>{'injection': 'ran'},
  };
}

class _Harness {
  _Harness(this.script);

  /// The AI block served by the n-th scan GET (the last one repeats).
  final List<Map<String, Object?>> script;
  DateTime now = DateTime.utc(2026, 10, 30, 12);
  int scanGets = 0;

  /// The page requests (limit 50) of the findings list.
  int pageGets = 0;

  MockClient get client {
    return MockClient((req) async {
      final path = req.url.path;
      Object body;
      if (path == '/api/scans/abc') {
        final at = scanGets < script.length ? scanGets : script.length - 1;
        scanGets++;
        body = _scan(script[at]);
      } else if (path == '/api/scans/abc/findings') {
        final isPage = req.url.queryParameters['limit'] == '50';
        if (isPage) pageGets++;
        body = <String, Object?>{
          'total': 1,
          'items': [findingJson()],
        };
      } else {
        body = <String, Object?>{};
      }
      return http.Response.bytes(
        utf8.encode(jsonEncode(body)),
        200,
        headers: const {'content-type': 'application/json; charset=utf-8'},
      );
    });
  }

  List<Override> get overrides => [
    appearanceProvider.overrideWithValue(const Appearance()),
    healthProvider.overrideWith((ref) async => fakeHealth()),
    scanPollIntervalProvider.overrideWithValue(
      const Duration(milliseconds: 10),
    ),
    clockProvider.overrideWithValue(() => now),
    apiClientProvider.overrideWithValue(apiWith(client)),
  ];

  /// Advances the clock by [by], lets one poll happen and settles the page.
  Future<void> step(WidgetTester tester, Duration by) async {
    now = now.add(by);
    await tester.pump(const Duration(milliseconds: 10));
    await tester.pump();
    await tester.pump();
  }
}

Future<void> _open(WidgetTester tester, _Harness h) async {
  await pumpRouted(
    tester,
    initial: '/',
    overrides: h.overrides,
    routes: [
      GoRoute(
        path: '/',
        builder: (_, _) => const ResultsPage(scanId: 'abc'),
      ),
    ],
  );
  await tester.pump();
  await tester.pump();
  await tester.pump();
}

void main() {
  testWidgets('keeps polling while the AI works and refreshes rows', (
    tester,
  ) async {
    final h = _Harness([_ai('running', 1), _ai('running', 3), _ai('done', 14)]);
    await _open(tester, h);
    expect(h.scanGets, 1);
    expect(h.pageGets, 1);
    expect(find.text('Local AI: checking findings · 1 of 14'), findsOneWidget);

    await h.step(tester, const Duration(seconds: 6));
    expect(h.scanGets, 2);
    expect(h.pageGets, 2, reason: 'a change after 6 s refreshes the rows');

    await h.step(tester, const Duration(seconds: 6));
    expect(h.scanGets, 3);
    expect(h.pageGets, 3, reason: 'the AI stopping refreshes the rows');
    expect(find.text('Local AI checked 14 of 14 findings'), findsOneWidget);

    await h.step(tester, const Duration(seconds: 6));
    await h.step(tester, const Duration(seconds: 6));
    expect(h.scanGets, 3, reason: 'polling stops once nothing is active');
    expect(h.pageGets, 3);
  });

  testWidgets('row refreshes are throttled to one per 5 s', (tester) async {
    final h = _Harness([
      _ai('running', 1),
      _ai('running', 3),
      _ai('running', 5),
      _ai('done', 14),
    ]);
    await _open(tester, h);
    expect(h.pageGets, 1);

    await h.step(tester, const Duration(seconds: 1));
    expect(h.scanGets, 2);
    expect(h.pageGets, 1, reason: 'a change after 1 s does not refetch');

    await h.step(tester, const Duration(seconds: 6));
    expect(h.scanGets, 3);
    expect(h.pageGets, 2, reason: 'the next change after 6 s does');

    await h.step(tester, const Duration(seconds: 1));
    expect(h.scanGets, 4);
    expect(h.pageGets, 3, reason: 'the AI stopping always refreshes');
  });
}
