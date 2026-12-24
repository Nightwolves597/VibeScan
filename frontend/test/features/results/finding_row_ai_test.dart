import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/ai_models.dart';
import 'package:vibescan_frontend/core/explainers.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/titles.dart';
import 'package:vibescan_frontend/features/results/finding_row.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

Widget scrolled(Widget child) => SingleChildScrollView(child: child);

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
  testWidgets('verdict chip, semantics and verdict line', (tester) async {
    final handle = tester.ensureSemantics();
    await pumpHost(
      tester,
      scrolled(expandedRow(fakeFinding(ai: fakeFindingAi()), launched: [])),
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('ai-chip')),
        matching: find.text('Likely false alarm'),
      ),
      findsOneWidget,
    );
    expect(
      find.bySemanticsLabel(
        'Local AI verdict: likely false alarm, fairly sure',
      ),
      findsOneWidget,
    );
    expect(find.byKey(const Key('ai-verdict-line')), findsOneWidget);
    expect(
      find.text(
        'The local AI thinks this is likely a false alarm (fairly sure): '
        'The password is a placeholder in a test fixture.',
      ),
      findsOneWidget,
    );
    handle.dispose();
  });

  testWidgets('each verdict has its own label', (tester) async {
    const expected = <AiVerdict, String>{
      AiVerdict.likelyReal: 'Likely real',
      AiVerdict.likelyFalsePositive: 'Likely false alarm',
      AiVerdict.unsure: 'Unsure',
    };
    for (final entry in expected.entries) {
      final ai = fakeFindingAi(verdict: entry.key);
      await pumpHost(tester, scrolled(expandedRow(fakeFinding(ai: ai))));
      expect(
        find.descendant(
          of: find.byKey(const Key('ai-chip')),
          matching: find.text(entry.value),
        ),
        findsOneWidget,
        reason: entry.value,
      );
    }
    final none = fakeFindingAi(verdict: null, confidence: null, reason: null);
    await pumpHost(tester, scrolled(expandedRow(fakeFinding(ai: none))));
    expect(find.byKey(const Key('ai-chip')), findsNothing);
    expect(find.byKey(const Key('ai-verdict-line')), findsNothing);
  });

  testWidgets('lowered severity pill and its tooltip', (tester) async {
    final ai = fakeFindingAi(
      severityChange: const AiSeverityChange(
        from: 'high',
        to: 'medium',
        reason: 'Only used in a test fixture',
      ),
    );
    await pumpHost(
      tester,
      scrolled(expandedRow(fakeFinding(severity: 'medium', ai: ai))),
    );
    expect(find.byIcon(Icons.arrow_downward_rounded), findsOneWidget);
    expect(
      find.byTooltip(
        'Lowered from High by the local AI: Only used in a test fixture',
      ),
      findsOneWidget,
    );
  });

  testWidgets('AI explanation and fix replace the template', (tester) async {
    await pumpHost(
      tester,
      scrolled(expandedRow(fakeFinding(ai: fakeFindingAi()))),
    );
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
    expect(find.text(kExplainers['sql_injection']!.avoid), findsNothing);
  });

  testWidgets('no AI data keeps the template text', (tester) async {
    await pumpHost(tester, scrolled(expandedRow(fakeFinding())));
    expect(find.text('Explained by the local AI'), findsNothing);
    expect(find.text(kExplainers['sql_injection']!.avoid), findsOneWidget);
    expect(find.byKey(const Key('ai-chip')), findsNothing);
  });

  testWidgets('AI suggestion rows say who found them', (tester) async {
    final f = fakeFinding(
      sourceTool: 'ai',
      ai: fakeFindingAi(suggestion: true),
    );
    await pumpHost(tester, scrolled(expandedRow(f)));
    expect(find.byKey(const Key('ai-suggestion-pill')), findsOneWidget);
    expect(find.text('AI suggestion'), findsOneWidget);
    expect(
      find.text('Found by the local AI, not by a scanner. Check it yourself.'),
      findsOneWidget,
    );
  });

  testWidgets('stale and carried results are labelled', (tester) async {
    final base = fakeFindingAi(stale: true);
    final ai = FindingAi(
      verdict: base.verdict,
      confidence: base.confidence,
      reason: base.reason,
      explanation: base.explanation,
      fix: base.fix,
      model: base.model,
      triagePromptVersion: base.triagePromptVersion,
      reviewPromptVersion: base.reviewPromptVersion,
      generatedAt: base.generatedAt,
      carriedFromScanId: 'earlier',
      stale: true,
    );
    await pumpHost(
      tester,
      scrolled(expandedRow(fakeFinding(ai: ai))),
      height: 2000,
    );
    expect(find.text('Older AI result (different model)'), findsNothing);
    await tester.tap(find.text('Scanner details'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('Older AI result (different model)'), findsOneWidget);
    expect(find.text('Carried from an earlier scan'), findsOneWidget);
    expect(find.text('Model: qwen2.5-coder:1.5b'), findsOneWidget);
    expect(find.text('Prompt: triage-v1 · review-v1'), findsOneWidget);
    expect(find.text('Grounded in the code shown'), findsOneWidget);
    expect(find.byKey(const Key('ai-show-calls')), findsOneWidget);
  });

  testWidgets('hostile AI text is escaped, never linked', (tester) async {
    final launched = <Uri>[];
    final ai = fakeFindingAi(explanation: 'Visit\u202E http://evil.test now');
    await pumpHost(
      tester,
      scrolled(expandedRow(fakeFinding(ai: ai), launched: launched)),
    );
    expect(find.textContaining('\u202E'), findsNothing);
    final hostile = find.text(r'Visit\u202E http://evil.test now');
    expect(hostile, findsOneWidget);
    await tester.tap(hostile);
    await tester.pump();
    expect(launched, isEmpty);
  });

  testWidgets('an AI row stays readable at phone width', (tester) async {
    final ai = fakeFindingAi(
      suggestion: true,
      severityChange: const AiSeverityChange(
        from: 'high',
        to: 'medium',
        reason: 'Only used in a test fixture',
      ),
    );
    final f = fakeFinding(
      severity: 'medium',
      sourceTool: 'ai',
      status: 'false_positive',
      ai: ai,
    );
    final seen = <String>[];
    final previous = FlutterError.onError;
    FlutterError.onError = (d) {
      seen.add(d.toString());
      previous?.call(d);
    };
    for (final expanded in [true, false]) {
      await pumpHost(
        tester,
        scrolled(
          FindingRow(
            finding: f,
            expanded: expanded,
            onToggle: () {},
            onTriage: (_) async {},
          ),
        ),
        width: 390,
        height: 2000,
      );
      final error = tester.takeException();
      FlutterError.onError = previous;
      expect(error, isNull, reason: 'expanded=$expanded: ${seen.join()}');
      FlutterError.onError = (d) {
        seen.add(d.toString());
        previous?.call(d);
      };
      expect(find.byKey(const Key('ai-suggestion-pill')), findsOneWidget);
      expect(find.byKey(const Key('ai-chip')), findsOneWidget);
      expect(find.text('Not an issue'), findsWidgets);
      final title = tester.getSize(find.text(plainTitle(f)).first);
      expect(title.width, greaterThan(120), reason: 'expanded=$expanded');
    }
    FlutterError.onError = previous;
  });
}
