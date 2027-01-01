import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/status.dart';
import 'package:vibescan_frontend/features/shell/app_shell.dart';

import '../support/fakes.dart';
import '../support/harness.dart';

List<RouteBase> get shell => [
  ShellRoute(
    builder: (context, state, child) =>
        AppShell(location: state.uri.path, child: child),
    routes: [
      stubRoute('/', 'HOME PAGE'),
      stubRoute('/scan/new', 'NEW SCAN PAGE'),
      stubRoute('/projects', 'PROJECTS LIST PAGE'),
      GoRoute(
        path: '/projects/:id',
        builder: (_, state) =>
            Scaffold(body: Text('PROJECT ${state.pathParameters['id']}')),
      ),
      stubRoute('/settings', 'SETTINGS PAGE'),
    ],
  ),
];

List<Project> projects(int n) => [
  for (var i = 1; i <= n; i++)
    fakeProject(id: 'p$i', name: i == 2 ? 'evil\u202Ename' : 'proj $i'),
];

void main() {
  testWidgets('sidebar navigates to all four destinations', (tester) async {
    final r = await pumpRouted(
      tester,
      initial: '/',
      routes: shell,
      overrides: [projectsProvider.overrideWith((ref) async => projects(1))],
    );
    expect(find.byKey(const Key('shell-rail')), findsOneWidget);
    for (final (label, path) in [
      ('Projects', '/projects'),
      ('Settings', '/settings'),
      ('New scan', '/scan/new'),
      ('Dashboard', '/'),
    ]) {
      await tester.tap(
        find.descendant(
          of: find.byKey(const Key('shell-rail')),
          matching: find.text(label),
        ),
      );
      await tester.pump(const Duration(milliseconds: 300));
      expect(locationOf(r), path);
    }
  });

  for (final (level, glass) in [
    (GlassLevel.off, false),
    (GlassLevel.floating, false),
    (GlassLevel.everywhere, true),
  ]) {
    testWidgets('glass level $level: sidebar blurred=$glass', (tester) async {
      await pumpRouted(
        tester,
        initial: '/',
        routes: shell,
        overrides: [
          projectsProvider.overrideWith((ref) async => projects(1)),
          appearanceProvider.overrideWithValue(Appearance(glass: level)),
          reduceTransparencyProvider.overrideWithValue(false),
        ],
      );
      expect(
        find.descendant(
          of: find.byKey(const Key('shell-rail')),
          matching: find.byType(BackdropFilter),
        ),
        glass ? findsOneWidget : findsNothing,
      );
    });
  }

  for (final (width, rail) in [(799.0, false), (800.0, true), (801.0, true)]) {
    testWidgets('at $width px the ${rail ? 'sidebar' : 'bottom bar'} is used', (
      tester,
    ) async {
      final r = await pumpRouted(
        tester,
        initial: '/settings',
        routes: shell,
        width: width,
        overrides: [projectsProvider.overrideWith((ref) async => projects(3))],
      );
      expect(
        find.byKey(const Key('shell-rail')),
        rail ? findsOneWidget : findsNothing,
      );
      expect(
        find.byKey(const Key('shell-bar')),
        rail ? findsNothing : findsOneWidget,
      );
      // Shortcuts only in the sidebar.
      expect(find.text('proj 1'), rail ? findsOneWidget : findsNothing);
      if (!rail) {
        await tester.tap(
          find.descendant(
            of: find.byKey(const Key('shell-bar')),
            matching: find.text('Projects'),
          ),
        );
        await tester.pump(const Duration(milliseconds: 300));
        expect(locationOf(r), '/projects');
      }
    });
  }

  testWidgets('the logo lockup always goes home', (tester) async {
    final handle = tester.ensureSemantics();
    final r = await pumpRouted(
      tester,
      initial: '/projects/p9',
      routes: shell,
      overrides: [projectsProvider.overrideWith((ref) async => [])],
    );
    await tester.tap(find.bySemanticsLabel('VibeScan home'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(locationOf(r), '/');
    handle.dispose();
  });

  testWidgets('at most five shortcuts, escaped, each opens its project', (
    tester,
  ) async {
    final r = await pumpRouted(
      tester,
      initial: '/',
      routes: shell,
      overrides: [projectsProvider.overrideWith((ref) async => projects(7))],
    );
    expect(find.text('PROJECTS'), findsOneWidget);
    for (final n in [
      'proj 1',
      'evil\\u202Ename',
      'proj 3',
      'proj 4',
      'proj 5',
    ]) {
      expect(find.text(n), findsOneWidget);
    }
    expect(find.text('proj 6'), findsNothing);
    await tester.tap(find.text('proj 3'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(locationOf(r), '/projects/p3');
    expect(find.text('PROJECT p3'), findsOneWidget);
  });

  testWidgets('projects endpoint failing hides the shortcuts quietly', (
    tester,
  ) async {
    await pumpRouted(
      tester,
      initial: '/',
      routes: shell,
      overrides: [
        projectsProvider.overrideWith(
          (ref) async => throw const ApiException(404, 'http_404', 'nope', ''),
        ),
      ],
    );
    expect(find.text('PROJECTS'), findsNothing);
    expect(find.text('Settings'), findsOneWidget);
    expect(find.textContaining('nope'), findsNothing);
  });

  testWidgets('sidebar targets are >= 44 px and labelled', (tester) async {
    await pumpRouted(
      tester,
      initial: '/',
      routes: shell,
      overrides: [projectsProvider.overrideWith((ref) async => projects(3))],
    );
    await expectLater(tester, meetsGuideline(iOSTapTargetGuideline));
    await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
  });

  test('shellIndexFor', () {
    expect(kShellDestinations.map((d) => d.path), [
      '/',
      '/scan/new',
      '/attack',
      '/honeypot',
      '/projects',
      '/my-pc',
      '/settings',
    ]);
    expect(
      [
        for (final l in [
          '/',
          '/scan/new',
          '/projects',
          '/projects/p1',
          '/settings',
          '/scans/a/findings',
          '/patterns/x',
          '/attack',
          '/attack/r1',
          '/my-pc',
          '/honeypot/h1',
        ])
          shellIndexFor(l),
      ],
      [0, 1, 4, 4, 6, 0, 0, 2, 2, 5, 3],
    );
  });

  test('projectStateOf', () {
    expect(projectStateOf(fakeProject(latestStatus: null)), isNull);
    expect(
      projectStateOf(fakeProject(latestStatus: 'done', latestGrade: null)),
      ScanState.nothingScanned,
    );
    expect(
      projectStateOf(
        fakeProject(latestStatus: 'done', latestGrade: 'C', openCount: 2),
      ),
      ScanState.issues,
    );
    expect(
      projectStateOf(
        fakeProject(latestStatus: 'done', latestGrade: 'A', openCount: 0),
      ),
      ScanState.clean,
    );
    // All handled: same rule as scanStateOf.
    expect(
      projectStateOf(
        fakeProject(latestStatus: 'done', latestGrade: 'C', openCount: 0),
      ),
      ScanState.clean,
    );
    expect(
      projectStateOf(fakeProject(latestStatus: 'running')),
      ScanState.running,
    );
  });
}
