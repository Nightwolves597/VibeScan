import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/explainers.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/ai/in_your_project.dart';
import 'package:vibescan_frontend/features/patterns/pattern_page.dart';

import '../support/fakes.dart';
import '../support/harness.dart';

List<RouteBase> _routes() => [
  stubRoute('/', 'HOME'),
  GoRoute(
    path: '/patterns/:family',
    builder: (_, state) => PatternPage(
      family: state.pathParameters['family']!,
      findingId: int.tryParse(state.uri.queryParameters['finding'] ?? ''),
    ),
  ),
];

void main() {
  testWidgets('known family shows what / spot / avoid', (tester) async {
    await pumpRouted(
      tester,
      initial: '/patterns/sql_injection',
      routes: _routes(),
    );
    expect(find.text('SQL built from strings'), findsOneWidget);
    for (final h in ['What it is', 'How to spot it', 'How to avoid it']) {
      expect(find.text(h), findsOneWidget);
    }
    final e = kExplainers['sql_injection']!;
    expect(find.text(e.what), findsOneWidget);
    expect(find.text(e.spot), findsOneWidget);
    expect(find.text(e.avoid), findsOneWidget);
  });

  testWidgets('unknown family opened from a finding shows its remediation', (
    tester,
  ) async {
    await pumpRouted(
      tester,
      initial: '/patterns/rule:Z1?finding=7',
      routes: _routes(),
      overrides: [
        findingProvider.overrideWith(
          (ref, id) async => fakeFinding(id: id, ruleId: 'Z1'),
        ),
        ruleCountProvider.overrideWith((ref, key) async => 1),
      ],
    );
    expect(find.text('Z1'), findsWidgets);
    expect(find.text('What the scanner says'), findsOneWidget);
    expect(
      find.text('Use query parameters instead of f-strings.'),
      findsOneWidget,
    );
    expect(find.text('Open scanner documentation'), findsOneWidget);
  });

  testWidgets('unknown family from Home has no write-up yet', (tester) async {
    await pumpRouted(tester, initial: '/patterns/rule:Z1', routes: _routes());
    expect(find.text('Z1'), findsWidgets);
    expect(find.text('No write-up for this pattern yet.'), findsOneWidget);
    expect(
      find.text('Open a finding of this kind to see the scanner’s advice.'),
      findsOneWidget,
    );
    expect(find.text('What the scanner says'), findsNothing);
  });

  testWidgets('hostile family path is escaped', (tester) async {
    await pumpRouted(
      tester,
      initial: '/patterns/rule:%E2%80%AEx',
      routes: _routes(),
    );
    expect(find.text('\\u202Ex'), findsWidgets);
    expect(find.text('\u202Ex'), findsNothing);
  });

  testWidgets('Back from a deep-linked explainer goes home', (tester) async {
    final router = await pumpRouted(
      tester,
      initial: '/patterns/sql_injection',
      routes: _routes(),
    );
    await tester.tap(find.byKey(const Key('app-back')));
    await tester.pump();
    await tester.pump();
    expect(locationOf(router), '/');
    expect(find.text('HOME'), findsOneWidget);
  });
}
