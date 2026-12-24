import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/ai_copy.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/ai/rerun_button.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

void main() {
  final hidden = <(String, ScanSummary)>[
    ('the scan is still running', fakeScan(status: 'running')),
    (
      'the AI is running',
      fakeScan(
        status: 'done',
        ai: fakeScanAi(state: 'running'),
      ),
    ),
    (
      'the AI is queued',
      fakeScan(
        status: 'done',
        ai: fakeScanAi(state: 'queued'),
      ),
    ),
    ('the mode is not scanned by AI', fakeScan(status: 'done', mode: 'diff')),
  ];
  for (final (why, scan) in hidden) {
    testWidgets('hidden when $why', (tester) async {
      await pumpHost(
        tester,
        RerunAiButton(scan: scan),
        overrides: [healthProvider.overrideWith((ref) async => fakeHealth())],
      );
      await tester.pump();
      expect(find.byKey(const Key('results-ai-rerun')), findsNothing);
    });
  }

  testWidgets('shown for a done scan in targeted mode', (tester) async {
    await pumpHost(
      tester,
      RerunAiButton(
        scan: fakeScan(status: 'done', mode: 'targeted'),
      ),
      overrides: [healthProvider.overrideWith((ref) async => fakeHealth())],
    );
    await tester.pump();
    expect(find.byKey(const Key('results-ai-rerun')), findsOneWidget);
    expect(find.text('Re-run AI'), findsOneWidget);
  });

  testWidgets('disabled with the reason copy when AI is not ready', (
    tester,
  ) async {
    final health = fakeHealth(aiReady: false, aiReason: 'ollama_outdated');
    await pumpHost(
      tester,
      RerunAiButton(scan: fakeScan(status: 'done')),
      overrides: [healthProvider.overrideWith((ref) async => health)],
    );
    await tester.pump();
    expect(
      tester
          .widget<OutlinedButton>(find.byKey(const Key('results-ai-rerun')))
          .onPressed,
      isNull,
    );
    expect(
      find.byTooltip(aiReasonCopy('ollama_outdated', version: '0.40.5')),
      findsOneWidget,
    );
  });

  testWidgets('press queues a re-run and shows Queued', (tester) async {
    final log = <http.Request>[];
    final mock = recordingClient(
      log,
      (r) => {'scan_id': 'abc', 'ai_run_id': 3, 'state': 'queued'},
    );
    await pumpHost(
      tester,
      RerunAiButton(scan: fakeScan(status: 'done')),
      overrides: [
        healthProvider.overrideWith((ref) async => fakeHealth()),
        apiClientProvider.overrideWithValue(apiWith(mock)),
      ],
    );
    await tester.pump();
    await tester.tap(find.byKey(const Key('results-ai-rerun')));
    await tester.pump();
    expect(
      (log.single.method, log.single.url.path),
      ('POST', '/api/scans/abc/ai-rerun'),
    );
    expect(find.text('Queued'), findsOneWidget);
    expect(
      tester
          .widget<OutlinedButton>(find.byKey(const Key('results-ai-rerun')))
          .onPressed,
      isNull,
    );
  });

  testWidgets('a refused re-run shows the message and restores the button', (
    tester,
  ) async {
    final mock = MockClient((req) async {
      return http.Response(
        jsonEncode({
          'error': {
            'code': 'ai_busy',
            'message': 'The AI is already working.',
            'hint': 'Wait for it to finish.',
          },
        }),
        409,
        headers: const {'content-type': 'application/json; charset=utf-8'},
      );
    });
    await pumpHost(
      tester,
      RerunAiButton(scan: fakeScan(status: 'done')),
      overrides: [
        healthProvider.overrideWith((ref) async => fakeHealth()),
        apiClientProvider.overrideWithValue(apiWith(mock)),
      ],
    );
    await tester.pump();
    await tester.tap(find.byKey(const Key('results-ai-rerun')));
    await tester.pump();
    await tester.pump();
    expect(
      find.text('The AI is already working. Wait for it to finish.'),
      findsOneWidget,
    );
    expect(find.text('Re-run AI'), findsOneWidget);
    expect(find.text('Queued'), findsNothing);
  });

  testWidgets('off with the hint once the code was cleaned up', (tester) async {
    await pumpHost(
      tester,
      RerunAiButton(scan: fakeScan(status: 'done', codeAvailable: false)),
      overrides: [
        healthProvider.overrideWith((ref) async => fakeHealth()),
        settingsProvider.overrideWith(
          (ref) async => fakeSettings(retentionHours: 48),
        ),
      ],
    );
    await tester.pump();
    final button = find.byKey(const Key('results-ai-rerun'));
    expect(tester.widget<OutlinedButton>(button).onPressed, isNull);
    expect(
      find.byTooltip(
        'The scanned code was cleaned up after 48 hours; rescan to explain it '
        'again',
      ),
      findsOneWidget,
    );
  });

  test('code_available is read from the scan, true when absent', () {
    final gone = ScanSummary.fromJson({
      ...scanJson(status: 'done'),
      'code_available': false,
    });
    expect(gone.codeAvailable, isFalse);
    expect(
      ScanSummary.fromJson(scanJson(status: 'done')).codeAvailable,
      isTrue,
    );
  });
}
