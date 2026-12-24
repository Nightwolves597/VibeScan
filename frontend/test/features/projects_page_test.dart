import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/projects/project_detail_page.dart';
import 'package:vibescan_frontend/features/projects/project_dialogs.dart';
import 'package:vibescan_frontend/features/projects/projects_page.dart';

import '../support/fakes.dart';
import '../support/harness.dart';

List<RouteBase> _routes() => [
  stubRoute('/', 'HOME'),
  GoRoute(path: '/projects', builder: (_, _) => const ProjectsPage()),
  GoRoute(
    path: '/projects/:id',
    builder: (_, state) =>
        ProjectDetailPage(projectId: state.pathParameters['id']!),
  ),
  GoRoute(
    path: '/scan/new',
    builder: (_, s) => Text('NEW ${s.uri.queryParameters['project']}'),
  ),
];

void main() {
  testWidgets('list rows show state, change in words and Rescan', (
    tester,
  ) async {
    await pumpRouted(
      tester,
      initial: '/projects',
      routes: _routes(),
      overrides: [
        projectsProvider.overrideWith(
          (ref) async => [
            fakeProject(
              id: 'p1',
              name: 'flask-vibe',
              grades: const ['D', null, 'B'],
              latestGrade: 'B',
            ),
            fakeProject(
              id: 'p 2',
              name: 'evil\u202Ename',
              grades: const ['C'],
              latestGrade: 'C',
            ),
          ],
        ),
      ],
    );
    expect(find.text('Projects'), findsOneWidget);
    expect(find.text('flask-vibe'), findsOneWidget);
    expect(find.text('evil\\u202Ename'), findsOneWidget);
    expect(find.text('Improved D → B'), findsOneWidget);
    const label = 'Grades: D, not graded, B';
    final grades = find.byWidgetPredicate(
      (w) => w is Semantics && w.properties.label == label,
    );
    expect(grades, findsOneWidget);
    expect(find.textContaining('Last scanned '), findsNWidgets(2));
    await tester.tap(find.byKey(const Key('project-rescan-p 2')));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('NEW p 2'), findsOneWidget); // id round-trips encoding
  });

  testWidgets('tapping a row opens the project detail', (tester) async {
    final r = await pumpRouted(
      tester,
      initial: '/projects',
      routes: _routes(),
      overrides: [
        projectsProvider.overrideWith(
          (ref) async => [fakeProject(id: 'p 1', name: 'shop')],
        ),
        projectProvider.overrideWith(
          (ref, id) async => ProjectDetail(
            project: fakeProject(id: id, name: 'shop'),
            scans: const [],
          ),
        ),
      ],
    );
    await tester.tap(find.text('shop'));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump();
    expect(find.byKey(const Key('project-rename')), findsOneWidget);
    expect(r.canPop(), isTrue);
  });

  testWidgets('no projects explains where they come from', (tester) async {
    await pumpRouted(
      tester,
      initial: '/projects',
      routes: _routes(),
      overrides: [projectsProvider.overrideWith((ref) async => [])],
    );
    expect(find.text('Projects appear after your first scan.'), findsOneWidget);
  });

  testWidgets('a failed load shows the escaped error and retries', (
    tester,
  ) async {
    var calls = 0;
    await pumpRouted(
      tester,
      initial: '/projects',
      routes: _routes(),
      overrides: [
        projectsProvider.overrideWith((ref) async {
          calls++;
          if (calls == 1) {
            throw const ApiException(500, 'boom', 'Broke\u202E', '');
          }
          return [fakeProject(name: 'recovered')];
        }),
      ],
    );
    expect(find.text('Broke\\u202E'), findsOneWidget);
    await tester.tap(find.text('Try again'));
    await tester.pump();
    await tester.pump();
    expect(calls, 2);
    expect(find.text('recovered'), findsOneWidget);
  });

  test('changeSinceFirst and validateProjectName', () {
    expect(
      changeSinceFirst(fakeProject(firstGrade: 'B', latestGrade: 'D')),
      'Worse B → D',
    );
    expect(
      changeSinceFirst(fakeProject(firstGrade: 'C', latestGrade: 'C')),
      'No change (C)',
    );
    expect(
      changeSinceFirst(fakeProject(firstGrade: null, latestGrade: 'C')),
      isNull,
    );
    // 12 scans: the capped grades list holds only the last 8 (all B);
    // first_grade F still drives the change.
    final capped = fakeProject(
      grades: List.filled(8, 'B'),
      firstGrade: 'F',
      latestGrade: 'B',
    );
    expect(changeSinceFirst(capped), 'Improved F → B');
    expect(validateProjectName('  '), 'Enter a name.');
    expect(validateProjectName('x' * 81), 'Use at most 80 characters.');
    expect(validateProjectName('😀' * 80), isNull); // 80 code points
    expect(validateProjectName('😀' * 81), 'Use at most 80 characters.');
    expect(
      validateProjectName('a\u202Eb'),
      'Names can’t contain control or direction characters.',
    );
    expect(validateProjectName('flask-vibe'), isNull);
  });
}
