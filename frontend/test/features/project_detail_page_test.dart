import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/projects/project_detail_page.dart';
import 'package:vibescan_frontend/features/projects/projects_page.dart';

import '../support/fakes.dart';
import '../support/harness.dart';

/// Routes whose builders record the ids they open: the router location does
/// not follow imperative pushes, so tests read the opened route state.
final List<String> _opened = [];

List<RouteBase> _routes() => [
  stubRoute('/', 'HOME'),
  GoRoute(path: '/projects', builder: (_, _) => const ProjectsPage()),
  GoRoute(
    path: '/projects/:id',
    builder: (_, state) {
      _opened.add('project ${state.pathParameters['id']}');
      return ProjectDetailPage(projectId: state.pathParameters['id']!);
    },
  ),
  GoRoute(
    path: '/scan/new',
    builder: (_, s) => Text('NEW ${s.uri.queryParameters['project']}'),
  ),
  GoRoute(
    path: '/scans/:id/findings',
    builder: (_, state) {
      _opened.add('findings ${state.pathParameters['id']}');
      return const Scaffold(body: Text('FINDINGS'));
    },
  ),
];

/// A faked detail provider (counting its builds) over a recording API client.
class _Setup {
  _Setup({
    List<ScanSummary> scans = const [],
    String name = 'flask-vibe',
    List<Project>? projects,
    MockClient Function(List<http.Request> log)? client,
  }) {
    final mock =
        client?.call(log) ??
        recordingClient(log, (_) => projectJson(name: 'Shop'));
    overrides = [
      apiClientProvider.overrideWithValue(apiWith(mock)),
      projectProvider.overrideWith((ref, id) async {
        calls++;
        return ProjectDetail(
          project: fakeProject(id: id, name: name),
          scans: scans,
        );
      }),
      projectsProvider.overrideWith(
        (ref) async => projects ?? [fakeProject(name: name)],
      ),
      // Glass surfaces read the appearance; keep /api/settings out of `log`.
      settingsProvider.overrideWith((ref) async => fakeSettings()),
    ];
  }

  final log = <http.Request>[];
  int calls = 0;
  late final List<Override> overrides;
}

MockClient _failing(List<http.Request> log, int status, String message) {
  return MockClient((req) async {
    log.add(req);
    final error = {'code': 'conflict', 'message': message, 'hint': ''};
    return http.Response(
      jsonEncode({'error': error}),
      status,
      headers: const {'content-type': 'application/json'},
    );
  });
}

final _twoProjects = [
  fakeProject(id: 'p1', name: 'source'),
  fakeProject(id: 'p2', name: 'target'),
];

Future<void> _openMerge(WidgetTester tester, GoRouter r) async {
  r.push('/projects/p1');
  await tester.pump();
  await tester.pump();
  await tester.tap(find.byKey(const Key('project-merge')));
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 300));
}

Future<void> _openRename(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('project-rename')));
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 300));
}

void main() {
  setUp(_opened.clear);

  testWidgets('rename PATCHes the trimmed name and refreshes', (tester) async {
    final s = _Setup();
    await pumpRouted(
      tester,
      initial: '/projects/p1',
      routes: _routes(),
      overrides: s.overrides,
    );
    expect(s.calls, 1);
    await _openRename(tester);
    await tester.enterText(find.byKey(const Key('rename-field')), '  Shop  ');
    await tester.tap(find.byKey(const Key('rename-save')));
    await tester.pump();
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(s.log.single.method, 'PATCH');
    expect(s.log.single.url.path, '/api/projects/p1');
    expect(jsonDecode(s.log.single.body), {'name': 'Shop'});
    expect(s.calls, 2); // projectProvider re-fetched
    expect(find.byKey(const Key('rename-field')), findsNothing);
  });

  testWidgets('rename refuses control characters without a request', (
    tester,
  ) async {
    final s = _Setup();
    await pumpRouted(
      tester,
      initial: '/projects/p1',
      routes: _routes(),
      overrides: s.overrides,
    );
    await _openRename(tester);
    await tester.enterText(find.byKey(const Key('rename-field')), 'a\u0007b');
    await tester.tap(find.byKey(const Key('rename-save')));
    await tester.pump();
    expect(
      find.text('Names can’t contain control or direction characters.'),
      findsOneWidget,
    );
    expect(s.log, isEmpty);
    expect(find.byKey(const Key('rename-field')), findsOneWidget);
  });

  testWidgets('rename conflict (409) shows the server message', (tester) async {
    final s = _Setup(
      client: (log) => _failing(log, 409, 'A project named Shop exists.'),
    );
    await pumpRouted(
      tester,
      initial: '/projects/p1',
      routes: _routes(),
      overrides: s.overrides,
    );
    await _openRename(tester);
    await tester.enterText(find.byKey(const Key('rename-field')), 'Shop');
    await tester.tap(find.byKey(const Key('rename-save')));
    await tester.pump();
    await tester.pump();
    expect(find.text('A project named Shop exists.'), findsOneWidget);
    expect(find.byKey(const Key('rename-field')), findsOneWidget);
    expect(s.calls, 1); // nothing was refreshed
  });

  testWidgets('merge into another project replaces history', (tester) async {
    final s = _Setup(
      name: 'source',
      projects: _twoProjects,
      client: (log) {
        return recordingClient(log, (_) => projectJson(id: 'p2'));
      },
    );
    final r = await pumpRouted(
      tester,
      initial: '/projects',
      routes: _routes(),
      overrides: s.overrides,
    );
    await _openMerge(tester, r);
    expect(
      find.text(
        'Scans from source move into the project you pick. '
        'Future uploads named source land there too.',
      ),
      findsOneWidget,
    );
    // The source itself is not offered as a target.
    expect(find.byKey(const Key('merge-option-p1')), findsNothing);
    final confirm = find.byKey(const Key('merge-confirm'));
    expect(tester.widget<FilledButton>(confirm).onPressed, isNull);
    await tester.tap(find.text('target'));
    await tester.pump();
    expect(tester.widget<FilledButton>(confirm).onPressed, isNotNull);
    await tester.tap(confirm);
    await tester.pump();
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(s.log.single.url.path, '/api/projects/p2/merge');
    expect(jsonDecode(s.log.single.body), {'from': 'p1'});
    expect(_opened.last, 'project p2');
    expect(find.byKey(const Key('project-rename')), findsOneWidget);
    r.pop();
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    // Back on Projects: the merged-away project is not in history.
    expect(find.byKey(const Key('project-rename')), findsNothing);
    expect(find.byKey(const Key('project-p2')), findsOneWidget);
  });

  testWidgets('merge failure keeps the dialog and shows the message', (
    tester,
  ) async {
    final s = _Setup(
      name: 'source',
      projects: _twoProjects,
      client: (log) => _failing(log, 409, 'Cannot merge\u202E'),
    );
    final r = await pumpRouted(
      tester,
      initial: '/projects',
      routes: _routes(),
      overrides: s.overrides,
    );
    await _openMerge(tester, r);
    await tester.tap(find.text('target'));
    await tester.pump();
    await tester.tap(find.byKey(const Key('merge-confirm')));
    await tester.pump();
    await tester.pump();
    expect(find.text('Cannot merge\\u202E'), findsOneWidget);
    expect(find.byKey(const Key('merge-confirm')), findsOneWidget);
    expect(_opened.last, 'project p1'); // never navigated to the target
  });

  testWidgets('detail lists scans newest first and opens results', (
    tester,
  ) async {
    final nothing = fakeScan(
      id: 'd2',
      status: 'done',
      summary: fakeSummary(
        grade: null,
        incomplete: true,
        total: 0,
        bySeverity: const {},
        coverageReasons: const {'mfa': 'no_detector'},
      ),
    );
    final issues = fakeScan(id: 'd1', status: 'done', summary: fakeSummary());
    final s = _Setup(scans: [issues, nothing]);
    await pumpRouted(
      tester,
      initial: '/projects/p1',
      routes: _routes(),
      overrides: s.overrides,
    );
    expect(find.text('Nothing scanned'), findsOneWidget);
    expect(find.text('no detector yet'), findsOneWidget);
    expect(find.text('3 issues · 1 high, 2 medium'), findsOneWidget);
    final first = tester.getTopLeft(find.byKey(const Key('project-scan-d1')));
    final second = tester.getTopLeft(find.byKey(const Key('project-scan-d2')));
    expect(first.dy, lessThan(second.dy));
    await tester.tap(find.byKey(const Key('project-scan-d1')));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('FINDINGS'), findsOneWidget);
    expect(_opened, contains('findings d1'));
  });

  testWidgets('Rescan opens New scan with the project', (tester) async {
    final s = _Setup();
    await pumpRouted(
      tester,
      initial: '/projects/p1',
      routes: _routes(),
      overrides: s.overrides,
    );
    await tester.tap(find.byKey(const Key('project-detail-rescan')));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('NEW p1'), findsOneWidget);
  });

  testWidgets('a project that no longer exists links back', (tester) async {
    final r = await pumpRouted(
      tester,
      initial: '/projects/p9',
      routes: _routes(),
      overrides: [
        projectProvider.overrideWith((ref, id) async {
          throw const ApiException(404, 'not_found', 'Project not found.', '');
        }),
        projectsProvider.overrideWith((ref) async => []),
      ],
    );
    expect(find.text('This project no longer exists'), findsOneWidget);
    await tester.tap(find.byKey(const Key('project-gone')));
    await tester.pump(const Duration(milliseconds: 300));
    expect(locationOf(r), '/projects');
  });

  testWidgets('other load errors show the escaped message', (tester) async {
    var calls = 0;
    await pumpRouted(
      tester,
      initial: '/projects/p1',
      routes: _routes(),
      overrides: [
        projectProvider.overrideWith((ref, id) async {
          calls++;
          throw const ApiException(500, 'boom', 'Broke\u202E', '');
        }),
        projectsProvider.overrideWith((ref) async => []),
      ],
    );
    expect(find.text('Broke\\u202E'), findsOneWidget);
    expect(find.byKey(const Key('project-gone')), findsNothing);
    await tester.tap(find.text('Try again'));
    await tester.pump();
    await tester.pump();
    expect(calls, 2);
  });

  test('hasForbiddenControls covers exactly the contract set', () {
    const forbidden = [
      0x00,
      0x1F,
      0x7F,
      0x9F,
      0x061C,
      0x200B,
      0x200F,
      0x2028,
      0x202E,
      0x2060,
      0x206F,
      0xFEFF,
      0xE0000,
      0xE007F,
    ];
    for (final c in forbidden) {
      final text = 'a${String.fromCharCode(c)}b';
      expect(hasForbiddenControls(text), isTrue, reason: c.toRadixString(16));
    }
    const allowed = [
      0x20,
      0xA0,
      0x061B,
      0x200A,
      0x2010,
      0x2027,
      0x202F,
      0x2070,
      0xFEFE,
      0xE0080,
      0x1F600,
    ];
    for (final c in allowed) {
      final text = 'a${String.fromCharCode(c)}b';
      expect(hasForbiddenControls(text), isFalse, reason: c.toRadixString(16));
    }
  });
}
