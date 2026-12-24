import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/features/results/finding_row.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

/// An analyzer finding of scan `s1` linked to route `rt_1`
/// (`fakeFinding` has no evidence parameter, so it is built from JSON).
Finding analyzerFinding() {
  final json = findingJson();
  json['scan_id'] = 's1';
  json['source_tool'] = 'analyzer';
  json['rule_id'] = 'vibescan.api_auth.unprotected_mutation';
  json['evidence'] = <String, Object?>{
    'route_ids': ['rt_1'],
  };
  return Finding.fromJson(json);
}

/// Pumps [f] as an expanded row at `/`; `/scans/:id/routes` is a stub.
Future<GoRouter> pumpFinding(WidgetTester tester, Finding f) {
  final row = FindingRow(
    finding: f,
    expanded: true,
    onToggle: () {},
    onTriage: (_) async {},
  );
  return pumpRouted(
    tester,
    initial: '/',
    height: 2000,
    routes: [
      GoRoute(
        path: '/',
        builder: (_, _) => Scaffold(body: SingleChildScrollView(child: row)),
      ),
      GoRoute(
        path: '/scans/:id/routes',
        builder: (_, s) => Scaffold(body: Text('ROUTES ${s.uri}')),
      ),
    ],
  );
}

Future<void> openDetails(WidgetTester tester) async {
  await tester.tap(find.text('Scanner details'));
  await tester.pump(const Duration(milliseconds: 300));
}

void main() {
  testWidgets('analyzer findings name the detector and link to their route', (
    tester,
  ) async {
    await pumpFinding(tester, analyzerFinding());
    await openDetails(tester);
    expect(find.text('VibeScan route checks'), findsOneWidget);
    expect(find.text('View route'), findsOneWidget);
    await tester.tap(find.byKey(const Key('finding-view-route')));
    await tester.pumpAndSettle();
    // A push: the router's base location stays, the pushed page is on top.
    expect(find.text('ROUTES /scans/s1/routes?route=rt_1'), findsOneWidget);
  });

  testWidgets('a Bandit finding shows neither', (tester) async {
    await pumpFinding(tester, fakeFinding());
    await openDetails(tester);
    expect(find.text('VibeScan route checks'), findsNothing);
    expect(find.byKey(const Key('finding-view-route')), findsNothing);
  });
}
