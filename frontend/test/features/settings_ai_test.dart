import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/ai_copy.dart';
import 'package:vibescan_frontend/core/ai_models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme.dart';
import 'package:vibescan_frontend/features/settings/settings_page.dart';

import '../support/fakes.dart';
import '../support/harness.dart' show apiWith, recordingClient;

Map<String, Object?> statusJson({
  String calibrationJob = 'idle',
  bool ready = true,
  String? busyKind,
  bool calibrated = true,
  bool ramOk = true,
}) => <String, Object?>{
  'ready': ready,
  'reason': ready ? null : 'ollama_outdated',
  'ollama': {
    'reachable': true,
    'version': ready ? '0.40.5' : '0.34.3',
    'version_ok': ready,
    'min_version': '0.40.4',
  },
  'models': [
    {
      'tag': 'qwen2.5-coder:7b',
      'installed': false,
      'recommended': true,
      'ram_ok': true,
    },
    {
      'tag': 'qwen2.5-coder:1.5b',
      'installed': true,
      'recommended': false,
      'ram_ok': ramOk,
      'calibration': calibrated
          ? {
              'gen_tok_s': 12.3,
              'prefill_tok_s': 120.0,
              'calibrated_at': '2026-10-30T12:00:00Z',
            }
          : null,
    },
  ],
  'selected': 'qwen2.5-coder:1.5b',
  'force_cpu': true,
  'ram': {'total_bytes': 1, 'available_bytes': 1},
  'busy': busyKind == null
      ? null
      : {'kind': busyKind, 'key': 'k', 'scan_id': 'k'},
  'calibration_job': calibrationJob,
  'calibration_error': calibrationJob == 'failed' ? 'invalid_json' : null,
};

AiStatus status({
  String calibrationJob = 'idle',
  bool ready = true,
  String? busyKind,
  bool calibrated = true,
  bool ramOk = true,
}) => AiStatus.fromJson(
  statusJson(
    calibrationJob: calibrationJob,
    ready: ready,
    busyKind: busyKind,
    calibrated: calibrated,
    ramOk: ramOk,
  ),
);

/// Pumps the Settings page against a MockClient that serves `/api/ai/status`
/// from [statusFor]; every request is appended to [log].
Future<void> pumpSettings(
  WidgetTester tester,
  List<http.Request> log,
  Map<String, Object?> Function(http.Request req) statusFor, {
  int budget = 10,
}) async {
  tester.view.physicalSize = const Size(1400, 1800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  final api = apiWith(
    recordingClient(log, (req) {
      if (req.url.path == '/api/ai/status') return statusFor(req);
      return <String, Object?>{};
    }),
  );
  await tester.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [
        apiClientProvider.overrideWithValue(api),
        healthProvider.overrideWith((ref) async => fakeHealth()),
        settingsProvider.overrideWith(
          (ref) async => fakeSettings(aiTimeBudgetMin: budget),
        ),
      ],
      child: MaterialApp(theme: buildTheme(), home: const SettingsPage()),
    ),
  );
  for (var i = 0; i < 4; i++) {
    await tester.pump();
  }
}

/// Unmounts the page so a pending status refresh timer is cancelled.
Future<void> unmount(WidgetTester tester) async {
  await tester.pumpWidget(const SizedBox());
}

FilledButton testButton(WidgetTester tester) =>
    tester.widget<FilledButton>(find.byKey(const Key('settings-ai-test')));

void main() {
  test('model menu entries: recommended, RAM warning, not installed', () {
    final entries = modelMenuEntries(status(ramOk: false));
    expect(entries.map((e) => (e.label, e.enabled)), [
      ('qwen2.5-coder:7b — Not installed — run setup again', false),
      ('qwen2.5-coder:1.5b · Needs more memory than this PC has free', true),
    ]);
    expect(modelMenuEntries(null), isEmpty);
    final both = AiStatus.fromJson({
      'models': [
        {
          'tag': 'qwen2.5-coder:7b',
          'installed': true,
          'recommended': true,
          'ram_ok': true,
        },
      ],
    });
    expect(
      modelMenuEntries(both).single.label,
      ['qwen2.5-coder:7b', ' · Recommended for this PC'].join(),
    );
  });

  testWidgets('speed line and budget estimate use the stored calibration', (
    tester,
  ) async {
    final log = <http.Request>[];
    await pumpSettings(tester, log, (_) => statusJson());
    expect(
      find.text(
        'Speed: 12.3 tokens/s · a 10-minute budget explains about 40 findings',
      ),
      findsOneWidget,
    );
    expect(find.byKey(const Key('settings-ai-speed')), findsOneWidget);
    expect(
      find.text(
        "Up to 10 min of AI per scan; about 40 findings at this PC's "
        'speed',
      ),
      findsOneWidget,
    );
    expect(
      findsEstimateCheck(),
      40,
      reason: 'the Dart formula matches the backend pin',
    );
    final menu = tester.widget<DropdownMenu<String>>(
      find.byKey(const Key('settings-model')),
    );
    expect(menu.enabled, isTrue);
    await unmount(tester);

    await pumpSettings(tester, log, (_) => statusJson(calibrated: false));
    expect(find.text('Up to 10 min of AI per scan'), findsOneWidget);
    expect(find.byKey(const Key('settings-ai-speed')), findsNothing);
    await unmount(tester);
  });

  testWidgets('Test the AI posts calibrate and shows Testing…', (tester) async {
    final log = <http.Request>[];
    await pumpSettings(tester, log, (req) {
      final posted = log.any((r) => r.method == 'POST');
      return statusJson(calibrationJob: posted ? 'running' : 'idle');
    });
    expect(find.text('Test the AI'), findsOneWidget);
    expect(testButton(tester).onPressed, isNotNull);

    await tester.tap(find.byKey(const Key('settings-ai-test')));
    for (var i = 0; i < 4; i++) {
      await tester.pump();
    }
    final post = log.singleWhere((r) => r.method == 'POST');
    expect(post.url.path, '/api/ai/calibrate');
    expect(post.body, '{}');
    expect(find.text('Testing… (up to 2 min)'), findsOneWidget);
    expect(testButton(tester).onPressed, isNull);
    await unmount(tester);
  });

  testWidgets('Test the AI is disabled with a reason when not ready or busy', (
    tester,
  ) async {
    final log = <http.Request>[];
    await pumpSettings(tester, log, (_) => statusJson(ready: false));
    expect(
      find.byTooltip(aiReasonCopy('ollama_outdated', version: '0.34.3')),
      findsOneWidget,
    );
    expect(testButton(tester).onPressed, isNull);
    await unmount(tester);

    await pumpSettings(tester, log, (_) => statusJson(busyKind: 'scan'));
    expect(
      find.byTooltip('Busy: wait for the current scan or AI run to finish'),
      findsOneWidget,
    );
    expect(testButton(tester).onPressed, isNull);
    await unmount(tester);
  });

  testWidgets('a failed test says why', (tester) async {
    final log = <http.Request>[];
    await pumpSettings(
      tester,
      log,
      (_) => statusJson(calibrationJob: 'failed'),
    );
    expect(
      find.text(
        'The AI test failed: The local AI stopped (invalid_json). Press '
        'Re-run AI.',
      ),
      findsOneWidget,
    );
    expect(testButton(tester).onPressed, isNotNull);
    await unmount(tester);
  });
}

int findsEstimateCheck() => findingsEstimate(
  budgetMin: 10,
  genTokS: 12.3,
  prefillTokS: 120.0,
  model: 'qwen2.5-coder:1.5b',
);
