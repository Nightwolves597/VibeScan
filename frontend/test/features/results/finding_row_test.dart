import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/explainers.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';
import 'package:vibescan_frontend/core/theme/vs_shapes.dart';
import 'package:vibescan_frontend/features/results/finding_row.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

Widget scrolled(Widget child) => SingleChildScrollView(child: child);

Container lineBox(WidgetTester tester, int line) {
  return tester.widget<Container>(find.byKey(Key('code-line-$line')));
}

FindingRow expandedRow(Finding f, {List<Uri>? launched}) {
  return FindingRow(
    finding: f,
    expanded: true,
    onToggle: () {},
    onTriage: (_) async {},
    launcher: (uri) async {
      launched?.add(uri);
      return true;
    },
  );
}

void main() {
  // Review Focus 1: a 5,000-character title and a 300-character file name.
  testWidgets('5000-char title: no overflow, full text', (tester) async {
    final title = '${'A' * 4990}TAILMARKER';
    final f = fakeFinding(title: title, ruleId: 'Z9', file: 'p' * 300);
    var expanded = false;
    final row = StatefulBuilder(
      builder: (context, set) {
        return FindingRow(
          finding: f,
          expanded: expanded,
          onToggle: () => set(() => expanded = !expanded),
          onTriage: (_) async {},
        );
      },
    );
    await pumpHost(tester, scrolled(row), width: 390);
    expect(tester.takeException(), isNull);
    final collapsed = tester.widget<Text>(find.textContaining('TAILMARKER'));
    expect(collapsed.maxLines, 2);
    await tester.tap(find.textContaining('TAILMARKER'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(tester.takeException(), isNull);
    final open = tester.widget<Text>(find.textContaining('TAILMARKER').first);
    expect(open.maxLines, isNull);
  });

  testWidgets('meta line: escaped file, line, category', (tester) async {
    final rows = Column(
      children: [
        FindingRow(
          finding: fakeFinding(file: 'evil\u202E.py'),
          expanded: false,
          onToggle: () {},
          onTriage: (_) async {},
        ),
        FindingRow(
          finding: fakeFinding(file: null, lineStart: null),
          expanded: false,
          onToggle: () {},
          onTriage: (_) async {},
        ),
        FindingRow(
          finding: fakeFinding(category: 'cat\u202Egory'),
          expanded: false,
          onToggle: () {},
          onTriage: (_) async {},
        ),
      ],
    );
    await pumpHost(tester, scrolled(rows));
    expect(
      find.text(r'evil\u202E.py · line 12 · Injection / SQLi'),
      findsOneWidget,
    );
    expect(find.text('no file · Injection / SQLi'), findsOneWidget);
    expect(find.text(r'app.py · line 12 · cat\u202Egory'), findsOneWidget);
    expect(find.textContaining('\u202E'), findsNothing);
  });

  testWidgets('offending lines carry the tint border', (tester) async {
    await pumpHost(tester, scrolled(expandedRow(fakeFinding())));
    final decoration = lineBox(tester, 12).decoration! as BoxDecoration;
    final border = decoration.border! as Border;
    expect(border.left.color, VsColors.light.tint);
    expect(border.left.width, 3);
    final wash = Color.alphaBlend(
      VsColors.light.tint.withValues(alpha: 0.12),
      VsColors.light.codeBackground,
    );
    expect(decoration.color, wash);
    expect(lineBox(tester, 13).decoration, isNotNull);
    for (final n in [5, 14]) {
      expect(lineBox(tester, n).decoration, isNull, reason: 'line $n');
    }
  });

  testWidgets('the chevron turns in 250 ms', (tester) async {
    await pumpHost(tester, scrolled(expandedRow(fakeFinding())));
    final turn = tester.widget<AnimatedRotation>(find.byType(AnimatedRotation));
    expect(turn.duration, VsShapes.normal);
    expect(turn.turns, 0.25);
  });

  testWidgets('reduce motion: the chevron does not animate', (tester) async {
    await pumpHost(
      tester,
      scrolled(expandedRow(fakeFinding())),
      disableAnimations: true,
    );
    final turn = tester.widget<AnimatedRotation>(find.byType(AnimatedRotation));
    expect(turn.duration, Duration.zero);
  });

  testWidgets('fix box: text after the first paragraph', (tester) async {
    final f = fakeFinding(
      remediation: 'Why it matters.\n\nUse parameters.\nNever format SQL.',
    );
    await pumpHost(tester, scrolled(expandedRow(f)));
    expect(find.text('Why it matters.'), findsOneWidget);
    expect(find.text('FIX'), findsOneWidget);
    expect(find.text('Use parameters.\nNever format SQL.'), findsOneWidget);
    final plain = fakeFinding(remediation: 'Only a why.', ruleId: 'Z9');
    await pumpHost(tester, scrolled(expandedRow(plain)));
    expect(find.text('Only a why.'), findsOneWidget);
    expect(find.text('FIX'), findsNothing);
  });

  testWidgets('scanner details fold away the raw data', (tester) async {
    await pumpHost(tester, scrolled(expandedRow(fakeFinding())), height: 2000);
    expect(find.text('Rule'), findsNothing);
    await tester.tap(find.text('Scanner details'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('Rule'), findsOneWidget);
    expect(find.text('Scanner'), findsOneWidget);
    expect(find.text('Confidence'), findsOneWidget);
    expect(find.text('Possible SQL injection'), findsOneWidget);
    expect(find.text('Open scanner documentation'), findsOneWidget);
    await tester.tap(find.text('Scanner details'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('Rule'), findsNothing);
  });

  testWidgets('documentation link asks before it opens', (tester) async {
    final launched = <Uri>[];
    final row = expandedRow(fakeFinding(), launched: launched);
    await pumpHost(tester, scrolled(row), height: 2000);
    await tester.tap(find.text('Scanner details'));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.tap(find.text('Open scanner documentation'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('link-confirm-dialog')), findsOneWidget);
    expect(launched, isEmpty);
    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    expect(launched, hasLength(1));
    expect(launched.single.host, 'bandit.readthedocs.io');
  });

  testWidgets('triage buttons follow the status', (tester) async {
    final sent = <String>[];
    Future<void> record(String status) async => sent.add(status);
    final open = fakeFinding();
    final fixed = fakeFinding(status: 'fixed');
    await pumpHost(
      tester,
      scrolled(
        FindingRow(
          finding: open,
          expanded: true,
          onToggle: () {},
          onTriage: record,
        ),
      ),
      height: 2000,
    );
    expect(find.byKey(const Key('triage-reopen')), findsNothing);
    await tester.tap(find.byKey(const Key('triage-false-positive')));
    await tester.tap(find.byKey(const Key('triage-fixed')));
    expect(sent, ['false_positive', 'fixed']);
    await pumpHost(
      tester,
      scrolled(
        FindingRow(
          finding: fixed,
          expanded: true,
          onToggle: () {},
          onTriage: record,
        ),
      ),
      height: 2000,
    );
    expect(find.byKey(const Key('triage-fixed')), findsNothing);
    expect(find.text('Fixed'), findsOneWidget);
    await tester.tap(find.byKey(const Key('triage-reopen')));
    expect(sent.last, 'open');
  });

  testWidgets('busy rows cannot be triaged again', (tester) async {
    final row = FindingRow(
      finding: fakeFinding(),
      expanded: true,
      busy: true,
      onToggle: () {},
      onTriage: (_) async {},
    );
    await pumpHost(tester, scrolled(row), height: 2000);
    final button = tester.widget<FilledButton>(
      find.byKey(const Key('triage-fixed')),
    );
    expect(button.onPressed, isNull);
  });

  testWidgets('no fix paragraph: Fix box shows the family advice', (
    tester,
  ) async {
    final f = fakeFinding(ruleId: 'B608');
    await pumpHost(tester, scrolled(expandedRow(f)), height: 2000);
    expect(find.text('FIX'), findsOneWidget);
    expect(find.text(kExplainers['sql_injection']!.avoid), findsOneWidget);
  });

  testWidgets('a written fix paragraph wins over the family advice', (
    tester,
  ) async {
    final f = fakeFinding(
      ruleId: 'B608',
      remediation: 'Why it matters.\n\nUse parameters.',
    );
    await pumpHost(tester, scrolled(expandedRow(f)), height: 2000);
    expect(find.text('Use parameters.'), findsOneWidget);
    expect(find.text(kExplainers['sql_injection']!.avoid), findsNothing);
  });

  testWidgets('unknown rule without a fix paragraph has no Fix box', (
    tester,
  ) async {
    final f = fakeFinding(ruleId: 'Z9');
    await pumpHost(tester, scrolled(expandedRow(f)), height: 2000);
    expect(find.text('FIX'), findsNothing);
  });

  testWidgets('About this pattern opens the explainer for this finding', (
    tester,
  ) async {
    GoRouterState? opened;
    final router = await pumpRouted(
      tester,
      initial: '/',
      height: 2000,
      routes: [
        GoRoute(
          path: '/',
          builder: (_, _) => Scaffold(
            body: scrolled(expandedRow(fakeFinding(ruleId: 'B608'))),
          ),
        ),
        GoRoute(
          path: '/patterns/:family',
          builder: (_, state) {
            opened = state;
            return const Scaffold(body: Text('PATTERN'));
          },
        ),
      ],
    );
    await tester.tap(find.byKey(const Key('row-pattern-link')));
    await tester.pump();
    await tester.pump();
    expect(find.text('PATTERN'), findsOneWidget);
    expect(opened!.pathParameters['family'], 'sql_injection');
    expect(opened!.uri.queryParameters['finding'], '7');
    expect(router.canPop(), isTrue);
  });

  testWidgets('About this pattern for an unknown rule uses the rule id', (
    tester,
  ) async {
    GoRouterState? opened;
    await pumpRouted(
      tester,
      initial: '/',
      height: 2000,
      routes: [
        GoRoute(
          path: '/',
          builder: (_, _) =>
              Scaffold(body: scrolled(expandedRow(fakeFinding(ruleId: 'Z9')))),
        ),
        GoRoute(
          path: '/patterns/:family',
          builder: (_, state) {
            opened = state;
            return const Scaffold(body: Text('PATTERN'));
          },
        ),
      ],
    );
    await tester.tap(find.byKey(const Key('row-pattern-link')));
    await tester.pump();
    await tester.pump();
    expect(opened!.pathParameters['family'], 'rule:Z9');
    expect(opened!.uri.queryParameters['finding'], '7');
  });
}
