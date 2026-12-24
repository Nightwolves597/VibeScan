import 'package:flutter/material.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/ai/in_your_project.dart';
import 'package:vibescan_frontend/features/dashboard/at_a_glance.dart';
import 'package:vibescan_frontend/features/patterns/pattern_page.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

const Key _panel = Key('pattern-in-your-project');

const ApiException _gone = ApiException(404, 'not_found', 'Not found.', '');

/// Home ([home], else a stub) and the real explainer; [opened] records the
/// explainer's location.
List<RouteBase> _routes({Widget? home, List<String>? opened}) => [
  GoRoute(
    path: '/',
    builder: (_, _) => home ?? const Scaffold(body: Text('HOME')),
  ),
  GoRoute(
    path: '/patterns/:family',
    builder: (_, state) {
      opened?.add(state.uri.toString());
      return PatternPage(
        family: state.pathParameters['family']!,
        findingId: int.tryParse(state.uri.queryParameters['finding'] ?? ''),
      );
    },
  ),
];

/// The finding and its rule count, as the server would answer.
List<Override> _data({Finding Function(int id)? finding, int count = 3}) => [
  findingProvider.overrideWith(
    (ref, id) async => finding?.call(id) ?? fakeFinding(id: id),
  ),
  ruleCountProvider.overrideWith((ref, key) async => count),
];

void main() {
  testWidgets('opened from a finding with AI data', (tester) async {
    await pumpRouted(
      tester,
      initial: '/patterns/sql_injection?finding=7',
      routes: _routes(),
      overrides: _data(
        finding: (id) => fakeFinding(id: id, ai: fakeFindingAi()),
      ),
    );
    expect(find.byKey(_panel), findsOneWidget);
    expect(find.text('In your project'), findsOneWidget);
    expect(find.text('app.py · line 12'), findsOneWidget);
    expect(find.text('Explained by the local AI'), findsOneWidget);
    expect(
      find.text(
        'This file only builds test data, so the value never reaches users.',
      ),
      findsOneWidget,
    );
    expect(
      find.text(
        'Suggested by the local AI — check it before you change your code',
      ),
      findsOneWidget,
    );
    expect(
      find.text('Read it from an environment variable in tests too.'),
      findsOneWidget,
    );
    expect(find.text('Seen 3 times in this scan'), findsOneWidget);
    // The static panels follow the personal one.
    expect(find.text('What it is'), findsOneWidget);
    final panelTop = tester.getTopLeft(find.byKey(_panel)).dy;
    expect(panelTop, lessThan(tester.getTopLeft(find.text('What it is')).dy));
  });

  testWidgets('without AI data only the location and the count show', (
    tester,
  ) async {
    await pumpRouted(
      tester,
      initial: '/patterns/sql_injection?finding=7',
      routes: _routes(),
      overrides: _data(count: 1),
    );
    expect(find.text('In your project'), findsOneWidget);
    expect(find.text('app.py · line 12'), findsOneWidget);
    expect(find.text('Seen once in this scan'), findsOneWidget);
    expect(find.text('Explained by the local AI'), findsNothing);
    expect(
      find.text(
        'Suggested by the local AI — check it before you change your code',
      ),
      findsNothing,
    );
    expect(find.text('What it is'), findsOneWidget);
  });

  testWidgets('no finding id, no panel', (tester) async {
    await pumpRouted(
      tester,
      initial: '/patterns/sql_injection',
      routes: _routes(),
      overrides: _data(),
    );
    expect(find.byKey(_panel), findsNothing);
    expect(find.text('In your project'), findsNothing);
    expect(find.text('What it is'), findsOneWidget);
  });

  testWidgets('an unknown family shows the panel before the scanner advice', (
    tester,
  ) async {
    await pumpRouted(
      tester,
      initial: '/patterns/rule:Z1?finding=7',
      routes: _routes(),
      overrides: _data(
        finding: (id) => fakeFinding(id: id, ruleId: 'Z1'),
        count: 2,
      ),
    );
    expect(find.text('In your project'), findsOneWidget);
    expect(find.text('Seen 2 times in this scan'), findsOneWidget);
    expect(find.text('What the scanner says'), findsOneWidget);
    final panelTop = tester.getTopLeft(find.byKey(_panel)).dy;
    final adviceTop = tester.getTopLeft(find.text('What the scanner says')).dy;
    expect(panelTop, lessThan(adviceTop));
  });

  testWidgets('AI text and the file name are escaped', (tester) async {
    await pumpRouted(
      tester,
      initial: '/patterns/sql_injection?finding=7',
      routes: _routes(),
      overrides: _data(
        finding: (id) => fakeFinding(
          id: id,
          file: 'a\u202Eb.py',
          ai: fakeFindingAi(explanation: 'Why\u202E', fix: 'x = 1\u0007'),
        ),
      ),
    );
    expect(find.text('a\\u202Eb.py · line 12'), findsOneWidget);
    expect(find.text('Why\\u202E'), findsOneWidget);
    expect(find.text('x = 1\\u0007'), findsOneWidget);
    expect(find.textContaining('\u202E'), findsNothing);
  });

  testWidgets('a finding that fails to load hides the panel', (tester) async {
    await pumpRouted(
      tester,
      initial: '/patterns/sql_injection?finding=7',
      routes: _routes(),
      overrides: [
        findingProvider.overrideWith((ref, id) async => throw _gone),
        ruleCountProvider.overrideWith((ref, key) async => 3),
      ],
    );
    await tester.pump();
    expect(find.byKey(_panel), findsNothing);
    expect(find.text('What it is'), findsOneWidget);
  });

  testWidgets('a count that fails to load is left out', (tester) async {
    await pumpRouted(
      tester,
      initial: '/patterns/sql_injection?finding=7',
      routes: _routes(),
      overrides: [
        findingProvider.overrideWith((ref, id) async => fakeFinding(id: id)),
        ruleCountProvider.overrideWith((ref, key) async => throw _gone),
      ],
    );
    await tester.pump();
    expect(find.text('app.py · line 12'), findsOneWidget);
    expect(find.textContaining('in this scan'), findsNothing);
  });

  testWidgets('the count asks for the scan and rule of the finding', (
    tester,
  ) async {
    final asked = <({String scanId, String ruleId})>[];
    await pumpRouted(
      tester,
      initial: '/patterns/sql_injection?finding=7',
      routes: _routes(),
      overrides: [
        findingProvider.overrideWith(
          (ref, id) async => fakeFinding(id: id, scanId: 's9', ruleId: 'B611'),
        ),
        ruleCountProvider.overrideWith((ref, key) async {
          asked.add(key);
          return 4;
        }),
      ],
    );
    expect(asked, [(scanId: 's9', ruleId: 'B611')]);
    expect(find.text('Seen 4 times in this scan'), findsOneWidget);
  });

  testWidgets('a Home bar with a sample opens the explainer for that finding', (
    tester,
  ) async {
    const rule = TopRule(
      ruleId: 'B608',
      scanner: 'bandit',
      count: 2,
      title: 'SQL',
      sampleFindingId: 151,
    );
    final opened = <String>[];
    final home = Scaffold(
      body: AtAGlance(
        stats: fakeStats(top: const [rule]),
        projects: const [],
      ),
    );
    await pumpRouted(
      tester,
      initial: '/',
      routes: _routes(home: home, opened: opened),
      overrides: _data(
        finding: (id) => fakeFinding(id: id, file: 'sample$id.py'),
      ),
    );
    await tester.tap(find.text('SQL built from strings'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(opened.last, '/patterns/sql_injection?finding=151');
    expect(find.text('sample151.py · line 12'), findsOneWidget);
  });

  testWidgets('a Home bar without a sample opens the plain explainer', (
    tester,
  ) async {
    const rule = TopRule(
      ruleId: 'B608',
      scanner: 'bandit',
      count: 2,
      title: 'SQL',
    );
    final opened = <String>[];
    final home = Scaffold(
      body: AtAGlance(
        stats: fakeStats(top: const [rule]),
        projects: const [],
      ),
    );
    await pumpRouted(
      tester,
      initial: '/',
      routes: _routes(home: home, opened: opened),
      overrides: _data(),
    );
    await tester.tap(find.text('SQL built from strings'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(opened.last, '/patterns/sql_injection');
    expect(find.byKey(_panel), findsNothing);
  });
}
