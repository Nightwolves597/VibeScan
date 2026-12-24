import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/results/finding_row.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

Widget row() {
  return SingleChildScrollView(
    child: FindingRow(
      finding: fakeFinding(ai: fakeFindingAi()),
      expanded: true,
      onToggle: () {},
      onTriage: (_) async {},
    ),
  );
}

Future<void> openSheet(WidgetTester tester) async {
  await tester.tap(find.text('Scanner details'));
  await tester.pump(const Duration(milliseconds: 300));
  await tester.tap(find.byKey(const Key('ai-show-calls')));
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 400));
  await tester.pump(const Duration(milliseconds: 400));
}

void main() {
  testWidgets('the sheet loads lazily, shows escaped text', (tester) async {
    final log = <http.Request>[];
    final mock = recordingClient(
      log,
      (req) => {
        'items': [
          {
            'kind': 'triage',
            'at': '2026-10-30T12:00:00Z',
            'model': 'qwen2.5-coder:1.5b',
            'prompt': 'REF 1: x\u202Ey https://evil.test',
            'response': '{"items": []}',
            'outcome': 'ok',
          },
        ],
      },
    );
    await pumpHost(
      tester,
      row(),
      height: 2000,
      overrides: [apiClientProvider.overrideWithValue(apiWith(mock))],
    );
    expect(log, isEmpty);
    await openSheet(tester);
    expect(log.single.url.path, '/api/findings/7/ai/calls');
    expect(find.text('What the local AI saw'), findsOneWidget);
    expect(find.text('Triage · qwen2.5-coder:1.5b · ok'), findsOneWidget);
    expect(find.text('Prompt'), findsOneWidget);
    expect(find.text('Reply'), findsOneWidget);
    expect(find.text(r'REF 1: x\u202Ey https://evil.test'), findsOneWidget);
    expect(find.text('{"items": []}'), findsOneWidget);
    expect(find.textContaining('\u202E'), findsNothing);
  });

  testWidgets('no calls stored', (tester) async {
    final log = <http.Request>[];
    final mock = recordingClient(log, (req) => {'items': <Object?>[]});
    await pumpHost(
      tester,
      row(),
      height: 2000,
      overrides: [apiClientProvider.overrideWithValue(apiWith(mock))],
    );
    await openSheet(tester);
    expect(
      find.text('No AI calls are stored for this finding.'),
      findsOneWidget,
    );
  });

  testWidgets('a failed load says so', (tester) async {
    final log = <http.Request>[];
    final mock = recordingClient(log, (req) => 'not an object');
    await pumpHost(
      tester,
      row(),
      height: 2000,
      overrides: [apiClientProvider.overrideWithValue(apiWith(mock))],
    );
    await openSheet(tester);
    expect(find.text('Could not load the AI calls.'), findsOneWidget);
  });
}
