import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/cleanup/delete_actions.dart';
import 'package:vibescan_frontend/features/dashboard/dashboard_page.dart';
import 'package:vibescan_frontend/features/projects/project_detail_page.dart';
import 'package:vibescan_frontend/features/results/verdict_row.dart';
import 'package:vibescan_frontend/features/settings/settings_page.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

const String _scanQuestion =
    'Delete app.zip scanned 2 h ago? Its findings and AI explanations are '
    'removed. This cannot be undone.';

/// 2 h after [fakeScan]'s `created_at`.
final DateTime _now = DateTime.utc(2026, 10, 16, 14);

/// Counts how often each list provider is built (a refresh is one more).
class _Builds {
  final Map<String, int> counts = <String, int>{};
  List<ScanSummary> scans = <ScanSummary>[];

  void _hit(String key) => counts[key] = (counts[key] ?? 0) + 1;

  List<Override> get overrides => [
    scansProvider.overrideWith((ref) async {
      _hit('scans');
      return scans;
    }),
    projectsProvider.overrideWith((ref) async {
      _hit('projects');
      return [fakeProject()];
    }),
    statsOverviewProvider.overrideWith((ref) async {
      _hit('stats');
      return fakeStats();
    }),
    projectProvider.overrideWith((ref, id) async {
      _hit('project $id');
      return ProjectDetail(
        project: fakeProject(id: id),
        scans: scans,
      );
    }),
  ];
}

List<Override> _base(MockClient client) => [
  apiClientProvider.overrideWithValue(apiWith(client)),
  clockProvider.overrideWithValue(() => _now),
  // Glass dialogs read the appearance; keep /api/settings out of the log.
  settingsProvider.overrideWith((ref) async => fakeSettings()),
  healthProvider.overrideWith((ref) async => fakeHealth()),
];

/// Every provider an invalidation should refresh, kept alive by a listener.
void _listen(WidgetTester tester, Finder within) {
  final container = ProviderScope.containerOf(tester.element(within));
  container.listen(scansProvider, (_, _) {});
  container.listen(projectsProvider, (_, _) {});
  container.listen(statsOverviewProvider, (_, _) {});
  container.listen(projectProvider('p1'), (_, _) {});
  container.listen(projectProvider('p2'), (_, _) {});
}

http.Response _conflict() {
  final error = {
    'code': 'conflict',
    'message': 'The scan is still running',
    'hint': 'Cancel it first, then delete',
  };
  return http.Response(
    jsonEncode({'error': error}),
    409,
    headers: const {'content-type': 'application/json'},
  );
}

MockClient _failing(List<http.Request> log) {
  return MockClient((req) async {
    log.add(req);
    return _conflict();
  });
}

Future<void> _frames(WidgetTester tester) async {
  for (var i = 0; i < 6; i++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
}

Future<void> _openScanDelete(WidgetTester tester, String id) async {
  await tester.ensureVisible(find.byKey(Key('scan-menu-$id')));
  await tester.pump();
  await tester.tap(find.byKey(Key('scan-menu-$id')));
  await _frames(tester);
  await tester.tap(find.byKey(Key('scan-delete-$id')));
  await _frames(tester);
}

Future<void> _tapKey(WidgetTester tester, String key) async {
  await tester.ensureVisible(find.byKey(Key(key)));
  await tester.pump();
  await tester.tap(find.byKey(Key(key)));
  await _frames(tester);
}

String _message(WidgetTester tester) {
  final finder = find.byKey(const Key('confirm-delete-message'));
  return tester.widget<Text>(finder).data!;
}

Future<void> _pumpMenu(
  WidgetTester tester,
  _Builds builds,
  MockClient client, {
  String status = 'done',
}) async {
  final scan = fakeScan(status: status);
  await pumpHost(
    tester,
    ScanRowMenu(scan: scan),
    overrides: [..._base(client), ...builds.overrides],
  );
  _listen(tester, find.byType(ScanRowMenu));
  await _frames(tester);
}

void main() {
  group('Delete scan (row menu)', () {
    testWidgets('names the scan and its age', (tester) async {
      final log = <http.Request>[];
      await _pumpMenu(tester, _Builds(), recordingClient(log, (_) => null));
      await _openScanDelete(tester, 'abc');
      expect(find.text('Delete scan?'), findsOneWidget);
      expect(_message(tester), _scanQuestion);
      expect(log, isEmpty);
    });

    testWidgets('Cancel deletes nothing', (tester) async {
      final log = <http.Request>[];
      final builds = _Builds();
      await _pumpMenu(tester, builds, recordingClient(log, (_) => null));
      final before = Map<String, int>.of(builds.counts);
      await _openScanDelete(tester, 'abc');
      await _tapKey(tester, 'confirm-delete-cancel');
      expect(find.text('Delete scan?'), findsNothing);
      expect(log, isEmpty);
      expect(builds.counts, before);
    });

    testWidgets('Delete calls the API and refreshes', (tester) async {
      final log = <http.Request>[];
      final builds = _Builds();
      await _pumpMenu(tester, builds, recordingClient(log, (_) => null));
      final before = Map<String, int>.of(builds.counts);
      await _openScanDelete(tester, 'abc');
      await _tapKey(tester, 'confirm-delete-ok');
      expect(find.text('Delete scan?'), findsNothing);
      expect(log.single.method, 'DELETE');
      expect(log.single.url.path, '/api/scans/abc');
      expect(log.single.headers['X-VibeScan'], '1');
      // Every project page refreshes: the whole family is invalidated.
      const keys = ['scans', 'projects', 'stats', 'project p1', 'project p2'];
      for (final key in keys) {
        expect(builds.counts[key], before[key]! + 1, reason: key);
      }
    });

    testWidgets('a failure shows the message and hint', (tester) async {
      final log = <http.Request>[];
      final builds = _Builds();
      await _pumpMenu(tester, builds, _failing(log));
      final before = Map<String, int>.of(builds.counts);
      await _openScanDelete(tester, 'abc');
      await _tapKey(tester, 'confirm-delete-ok');
      expect(find.text('Delete scan?'), findsOneWidget);
      expect(
        find.text('The scan is still running Cancel it first, then delete'),
        findsOneWidget,
      );
      expect(log, hasLength(1));
      expect(builds.counts, before);
    });
  });

  group('Delete scan (active)', () {
    testWidgets('a running scan is cancelled, then deleted', (tester) async {
      final log = <http.Request>[];
      final client = recordingClient(log, (_) {
        return {'deleted': 1, 'not_found': <String>[]};
      });
      await _pumpMenu(tester, _Builds(), client, status: 'running');
      await _openScanDelete(tester, 'abc');
      expect(
        _message(tester),
        'Delete app.zip scanned 2 h ago? Its findings and AI explanations '
        'are removed. Queued or running scans are cancelled. This cannot be '
        'undone.',
      );
      await _tapKey(tester, 'confirm-delete-ok');
      expect(log.single.method, 'POST');
      expect(log.single.url.path, '/api/scans/delete');
      expect(jsonDecode(log.single.body), {
        'ids': ['abc'],
      });
      expect(find.text('Delete scan?'), findsNothing);
    });

    testWidgets('the dialog cannot be dismissed while busy', (tester) async {
      final pending = Completer<http.Response>();
      final client = MockClient((_) => pending.future);
      await _pumpMenu(tester, _Builds(), client);
      await _openScanDelete(tester, 'abc');
      bool canPop() {
        final finder = find.descendant(
          of: find.byType(Dialog),
          matching: find.byWidgetPredicate((w) => w is PopScope),
        );
        return tester.widget<PopScope>(finder).canPop;
      }

      expect(canPop(), isTrue);
      await tester.tap(find.byKey(const Key('confirm-delete-ok')));
      await tester.pump();
      expect(canPop(), isFalse);
      pending.complete(http.Response('', 204));
      await _frames(tester);
      expect(find.text('Delete scan?'), findsNothing);
    });
  });

  testWidgets('Results: Delete scan goes back', (tester) async {
    final log = <http.Request>[];
    final scan = fakeScan(status: 'done', summary: fakeSummary());
    final r = await pumpRouted(
      tester,
      initial: '/',
      routes: [
        stubRoute('/', 'HOME'),
        GoRoute(
          path: '/scans/:id/findings',
          builder: (_, _) => Scaffold(body: VerdictRow(scan: scan)),
        ),
      ],
      overrides: [
        ..._base(recordingClient(log, (_) => null)),
        ..._Builds().overrides,
      ],
    );
    r.push('/scans/abc/findings');
    await _frames(tester);
    await _openScanDelete(tester, 'abc');
    expect(_message(tester), _scanQuestion);
    await _tapKey(tester, 'confirm-delete-ok');
    expect(log.single.url.path, '/api/scans/abc');
    expect(find.text('HOME'), findsOneWidget);
    expect(find.byType(VerdictRow), findsNothing);
  });

  testWidgets('Home: each recent scan has Delete', (tester) async {
    final log = <http.Request>[];
    final builds = _Builds()..scans = [fakeScan(id: 's1', status: 'done')];
    await pumpRouted(
      tester,
      initial: '/',
      routes: [GoRoute(path: '/', builder: (_, _) => const DashboardPage())],
      overrides: [
        ..._base(recordingClient(log, (_) => null)),
        ...builds.overrides,
      ],
    );
    await _frames(tester);
    final before = builds.counts['scans']!;
    await _openScanDelete(tester, 's1');
    expect(_message(tester), _scanQuestion);
    await _tapKey(tester, 'confirm-delete-ok');
    expect(log.single.method, 'DELETE');
    expect(log.single.url.path, '/api/scans/s1');
    expect(builds.counts['scans'], before + 1);
  });

  group('Project page', () {
    late List<http.Request> log;
    late _Builds builds;

    Future<GoRouter> pumpProject(
      WidgetTester tester, {
      MockClient? client,
      bool active = false,
    }) async {
      log = <http.Request>[];
      builds = _Builds()
        ..scans = [
          fakeScan(id: 'a', status: 'done'),
          fakeScan(id: 'b', status: active ? 'running' : 'failed'),
          fakeScan(id: 'c', status: 'done'),
        ];
      final r = await pumpRouted(
        tester,
        initial: '/',
        routes: [
          stubRoute('/', 'HOME'),
          stubRoute('/projects', 'PROJECTS'),
          GoRoute(
            path: '/projects/:id',
            builder: (_, s) =>
                ProjectDetailPage(projectId: s.pathParameters['id']!),
          ),
        ],
        overrides: [
          ..._base(
            client ??
                recordingClient(log, (req) {
                  if (req.url.path == '/api/scans/delete') {
                    return {'deleted': 2, 'not_found': <String>[]};
                  }
                  return null;
                }),
          ),
          ...builds.overrides,
        ],
        height: 1400,
      );
      r.push('/projects/p1');
      await _frames(tester);
      return r;
    }

    testWidgets('a scan row deletes one scan', (tester) async {
      await pumpProject(tester);
      final before = builds.counts['project p1']!;
      await _openScanDelete(tester, 'b');
      await _tapKey(tester, 'confirm-delete-ok');
      expect(log.single.method, 'DELETE');
      expect(log.single.url.path, '/api/scans/b');
      expect(builds.counts['project p1'], before + 1);
    });

    testWidgets('Select deletes the checked scans', (tester) async {
      await pumpProject(tester);
      final before = builds.counts['project p1']!;
      await _tapKey(tester, 'project-select');
      expect(find.text('Delete scans'), findsOneWidget);
      await _tapKey(tester, 'project-check-a');
      await _tapKey(tester, 'project-check-c');
      expect(find.text('Delete 2 scans'), findsOneWidget);
      await _tapKey(tester, 'project-delete-selected');
      expect(
        _message(tester),
        'Delete 2 scans? Their findings and AI explanations are removed. '
        'This cannot be undone.',
      );
      await _tapKey(tester, 'confirm-delete-ok');
      expect(log.single.method, 'POST');
      expect(log.single.url.path, '/api/scans/delete');
      expect(jsonDecode(log.single.body), {
        'ids': ['a', 'c'],
      });
      expect(builds.counts['project p1'], before + 1);
      expect(find.byKey(const Key('project-check-a')), findsNothing);
    });

    testWidgets('Select: active scans are named', (tester) async {
      await pumpProject(tester, active: true);
      await _tapKey(tester, 'project-select');
      await _tapKey(tester, 'project-check-b');
      await _tapKey(tester, 'project-delete-selected');
      expect(_message(tester), contains(kActiveCancelled));
    });

    testWidgets('Delete project names active scans', (tester) async {
      await pumpProject(tester, active: true);
      await _tapKey(tester, 'project-menu');
      await _tapKey(tester, 'project-delete');
      expect(_message(tester), contains(kActiveCancelled));
    });

    testWidgets('Select: Cancel deletes nothing', (tester) async {
      await pumpProject(tester);
      await _tapKey(tester, 'project-select');
      await _tapKey(tester, 'project-check-b');
      await _tapKey(tester, 'project-delete-selected');
      await _tapKey(tester, 'confirm-delete-cancel');
      expect(log, isEmpty);
      expect(find.text('Delete 1 scan'), findsOneWidget);
    });

    testWidgets('Delete project asks, deletes, leaves', (tester) async {
      await pumpProject(tester);
      await _tapKey(tester, 'project-menu');
      await _tapKey(tester, 'project-delete');
      expect(find.text('Delete project?'), findsOneWidget);
      expect(
        _message(tester),
        'Delete flask-vibe and its 3 scans? Their findings and AI '
        'explanations are removed. This cannot be undone.',
      );
      await _tapKey(tester, 'confirm-delete-ok');
      expect(log.single.method, 'DELETE');
      expect(log.single.url.path, '/api/projects/p1');
      expect(find.text('PROJECTS'), findsOneWidget);
    });

    testWidgets('Delete project: Cancel stays', (tester) async {
      await pumpProject(tester);
      await _tapKey(tester, 'project-menu');
      await _tapKey(tester, 'project-delete');
      await _tapKey(tester, 'confirm-delete-cancel');
      expect(log, isEmpty);
      expect(find.byType(ProjectDetailPage), findsOneWidget);
    });

    testWidgets('Delete project: a failure shows the hint', (tester) async {
      final failures = <http.Request>[];
      await pumpProject(tester, client: _failing(failures));
      await _tapKey(tester, 'project-menu');
      await _tapKey(tester, 'project-delete');
      await _tapKey(tester, 'confirm-delete-ok');
      expect(failures, hasLength(1));
      expect(find.text('Delete project?'), findsOneWidget);
      expect(find.byKey(const Key('confirm-delete-error')), findsOneWidget);
      expect(find.textContaining('Cancel it first'), findsOneWidget);
    });
  });

  group('Settings: Clear scan history', () {
    late List<http.Request> log;
    late _Builds builds;

    Future<void> pumpSettings(
      WidgetTester tester, {
      bool failDelete = false,
    }) async {
      log = <http.Request>[];
      builds = _Builds();
      final client = MockClient((req) async {
        log.add(req);
        if (req.url.path == '/api/scans' && req.method == 'GET') {
          final items = [scanJson(id: 'a'), scanJson(id: 'b')];
          return http.Response(
            jsonEncode({'items': items}),
            200,
            headers: const {'content-type': 'application/json'},
          );
        }
        if (failDelete) return _conflict();
        return http.Response(
          jsonEncode({'deleted': 2, 'not_found': <String>[]}),
          200,
          headers: const {'content-type': 'application/json'},
        );
      });
      await pumpHost(
        tester,
        const ClearHistorySection(),
        overrides: [..._base(client), ...builds.overrides],
      );
      _listen(tester, find.byType(ClearHistorySection));
      await _frames(tester);
    }

    testWidgets('asks with the count', (tester) async {
      await pumpSettings(tester);
      await _tapKey(tester, 'settings-clear-history');
      expect(find.text('Clear scan history?'), findsOneWidget);
      expect(_message(tester), startsWith('Delete all 2 scans?'));
      expect(_message(tester), endsWith('This cannot be undone.'));
      expect(log.single.url.path, '/api/scans');
    });

    testWidgets('Cancel deletes nothing', (tester) async {
      await pumpSettings(tester);
      await _tapKey(tester, 'settings-clear-history');
      await _tapKey(tester, 'confirm-delete-cancel');
      expect(log.map((r) => r.method), ['GET']);
    });

    testWidgets('confirm bulk-deletes every scan', (tester) async {
      await pumpSettings(tester);
      final before = builds.counts['scans']!;
      await _tapKey(tester, 'settings-clear-history');
      await _tapKey(tester, 'confirm-delete-ok');
      final post = log.last;
      expect(post.method, 'POST');
      expect(post.url.path, '/api/scans/delete');
      expect(jsonDecode(post.body), {
        'ids': ['a', 'b'],
      });
      expect(find.text('Deleted 2 scans.'), findsOneWidget);
      expect(builds.counts['scans'], before + 1);
    });

    testWidgets('a failure shows the hint', (tester) async {
      await pumpSettings(tester, failDelete: true);
      await _tapKey(tester, 'settings-clear-history');
      await _tapKey(tester, 'confirm-delete-ok');
      expect(find.text('Clear scan history?'), findsOneWidget);
      expect(find.textContaining('Cancel it first'), findsOneWidget);
    });
  });

  group('ApiClient', () {
    test('deleteScans posts the ids and parses the answer', () async {
      final log = <http.Request>[];
      final api = apiWith(
        recordingClient(log, (_) {
          return {
            'deleted': 1,
            'not_found': ['x'],
          };
        }),
      );
      final result = await api.deleteScans(['a', 'x']);
      expect(result.deleted, 1);
      expect(result.notFound, ['x']);
      expect(log.single.url.path, '/api/scans/delete');
      expect(log.single.headers['X-VibeScan'], '1');
      expect(jsonDecode(log.single.body), {
        'ids': ['a', 'x'],
      });
    });

    test('deleteScans refuses more than 500 ids', () {
      final api = apiWith(MockClient((_) async => fail('no call')));
      final ids = [for (var i = 0; i < 501; i++) 'id$i'];
      expect(() => api.deleteScans(ids), throwsArgumentError);
    });

    test('deleteProject sends DELETE with the header', () async {
      final log = <http.Request>[];
      final api = apiWith(recordingClient(log, (_) => null));
      await api.deleteProject('p 1');
      expect(log.single.method, 'DELETE');
      expect(log.single.url.path, '/api/projects/p%201');
      expect(log.single.headers['X-VibeScan'], '1');
    });

    test('deleteScansInPages sends pages of 500', () async {
      final log = <http.Request>[];
      final api = apiWith(
        recordingClient(log, (req) {
          final ids = (jsonDecode(req.body) as Map)['ids'] as List;
          return {'deleted': ids.length, 'not_found': <String>[]};
        }),
      );
      final ids = [for (var i = 0; i < 1001; i++) 'id$i'];
      expect(await deleteScansInPages(api, ids), 1001);
      int size(http.Request r) {
        return ((jsonDecode(r.body) as Map)['ids'] as List).length;
      }

      expect(log.map(size), [500, 500, 1]);
    });
  });
}
