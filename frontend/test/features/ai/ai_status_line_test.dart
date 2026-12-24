import 'package:flutter/material.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/ai_copy.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';
import 'package:vibescan_frontend/features/ai/ai_status_line.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

Future<GoRouter> pumpLine(
  WidgetTester tester,
  ScanSummary scan, {
  List<Override> overrides = const <Override>[],
}) {
  return pumpRouted(
    tester,
    initial: '/',
    overrides: overrides,
    routes: [
      GoRoute(
        path: '/',
        builder: (_, _) => Scaffold(body: AiStatusLine(scan: scan)),
      ),
      stubRoute('/settings', 'SETTINGS'),
    ],
  );
}

ScanSummary _withAi(
  String state, {
  String? reason,
  String? phase = 'ai_triage',
  int doneCount = 6,
  int total = 14,
  int? etaS = 240,
  int notReached = 0,
}) {
  return fakeScan(
    status: 'done',
    ai: fakeScanAi(
      state: state,
      reason: reason,
      phase: phase,
      doneCount: doneCount,
      total: total,
      etaS: etaS,
      notReached: notReached,
    ),
  );
}

void main() {
  testWidgets('queued, warm-up and running lines', (tester) async {
    await pumpLine(tester, _withAi('queued'));
    expect(
      find.text('Local AI: waiting for the current scan to finish'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('ai-stop')), findsOneWidget);
    expect(find.text('Stop AI'), findsOneWidget);

    await pumpLine(tester, _withAi('running', phase: 'ai_warmup'));
    expect(find.text('Local AI: loading the model…'), findsOneWidget);
    expect(find.byKey(const Key('ai-stop')), findsOneWidget);

    await pumpLine(tester, _withAi('running'));
    expect(
      find.text('Local AI: checking findings · 6 of 14 · about 4 min left'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('ai-stop')), findsOneWidget);

    await pumpLine(tester, _withAi('running', etaS: null));
    expect(find.text('Local AI: checking findings · 6 of 14'), findsOneWidget);
  });

  testWidgets('Stop AI posts ai-cancel', (tester) async {
    final log = <http.Request>[];
    final mock = recordingClient(log, (r) => {'state': 'cancelled'});
    await pumpLine(
      tester,
      _withAi('running'),
      overrides: [apiClientProvider.overrideWithValue(apiWith(mock))],
    );
    await tester.tap(find.byKey(const Key('ai-stop')));
    await tester.pump();
    expect(
      (log.single.method, log.single.url.path),
      ('POST', '/api/scans/abc/ai-cancel'),
    );
    expect(log.single.body, '{}');
  });

  testWidgets('a finished run shows its counts', (tester) async {
    await pumpLine(tester, _withAi('done', doneCount: 14, etaS: null));
    expect(find.text('Local AI checked 14 of 14 findings'), findsOneWidget);
    expect(find.byKey(const Key('ai-stop')), findsNothing);
    expect(find.byKey(const Key('ai-raise-budget')), findsNothing);
  });

  testWidgets('budget line links to Settings', (tester) async {
    final router = await pumpLine(
      tester,
      _withAi(
        'done',
        reason: 'budget_exhausted',
        doneCount: 18,
        total: 22,
        notReached: 4,
        etaS: null,
      ),
    );
    expect(
      find.text(
        'Local AI checked 18 of 22 findings · 4 not reached (time budget) · ',
      ),
      findsOneWidget,
    );
    expect(find.byKey(const Key('ai-raise-budget')), findsOneWidget);
    expect(find.text('Raise it in Settings'), findsOneWidget);
    await tester.tap(find.byKey(const Key('ai-raise-budget')));
    await tester.pump();
    await tester.pump();
    expect(locationOf(router), '/settings');
  });

  testWidgets('no eligible findings shows its copy', (tester) async {
    await pumpLine(
      tester,
      _withAi('done', reason: 'no_eligible_findings', doneCount: 0, total: 0),
    );
    expect(find.text(aiReasonCopy('no_eligible_findings')), findsOneWidget);
  });

  testWidgets('skipped and degraded show amber reason copy', (tester) async {
    await pumpLine(tester, _withAi('skipped', reason: 'low_memory'));
    final copy = find.text(aiReasonCopy('low_memory'));
    expect(copy, findsOneWidget);
    expect(find.text('!'), findsOneWidget);
    final amber = VsColors.light.amberText;
    expect(tester.widget<Text>(copy).style?.color, amber);

    await pumpLine(tester, _withAi('degraded', reason: 'repeated_failures'));
    expect(find.text(aiReasonCopy('repeated_failures')), findsOneWidget);
    expect(find.text('!'), findsOneWidget);
  });

  testWidgets('cancelled shows the stopped copy in the quiet colour', (
    tester,
  ) async {
    await pumpLine(tester, _withAi('cancelled', reason: 'cancelled_by_user'));
    final copy = find.text(aiReasonCopy('cancelled_by_user'));
    expect(copy, findsOneWidget);
    final quiet = VsColors.light.secondaryLabel;
    expect(tester.widget<Text>(copy).style?.color, quiet);
  });

  testWidgets('a scan without AI, or one that never asked, shows nothing', (
    tester,
  ) async {
    await pumpLine(tester, fakeScan(status: 'done'));
    expect(find.byKey(const Key('results-ai-line')), findsNothing);
    await pumpLine(tester, _withAi('skipped', reason: 'not_requested'));
    expect(find.byKey(const Key('results-ai-line')), findsNothing);
  });
}
