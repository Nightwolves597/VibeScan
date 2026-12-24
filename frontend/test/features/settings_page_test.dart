import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/app.dart';
import 'package:vibescan_frontend/core/ai_copy.dart' show aiReasonCopy;
import 'package:vibescan_frontend/core/ai_models.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/models.dart' show AppSettings, Health;
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme.dart';
import 'package:vibescan_frontend/features/ai/ai_providers.dart';
import 'package:vibescan_frontend/features/settings/settings_page.dart';

import '../support/fakes.dart';
import '../support/harness.dart' show recordingClient;

http.Response jsonResponse(Object body, [int status = 200]) {
  return http.Response(
    jsonEncode(body),
    status,
    headers: {'content-type': 'application/json'},
  );
}

Map<String, Object?> settingsJson({
  bool forceCpu = true,
  int retention = 24,
  int budget = 10,
}) {
  return <String, Object?>{
    'theme': 'system',
    'glass': 'floating',
    'display_name': '',
    'model_tag': 'qwen2.5-coder:7b',
    'ai_force_cpu': forceCpu,
    'allow_dns_live': false,
    'ai_time_budget_min': budget,
    'retention_hours': retention,
  };
}

/// `GET /api/network/policy` (R90): the fake clients of the Network and DNS
/// tests answer it, so the M5 card, which reads the policy, passes them
/// unchanged.
const Map<String, Object?> kNetworkPolicyJson = {
  'enabled': true,
  'hard_off': false,
  'wording': {
    'version': 'net-v1',
    'text': 'Only check devices you own.',
    'public_text': '',
  },
  'allowlist': <Object?>[],
  'caps': <String, Object?>{},
  'ports': <Object?>[],
  'never_send_ports': <Object?>[],
  'local_tls': {'legacy_versions': null, 'weak_ciphers': null},
};

/// The error envelope of any other path in the DNS note tests.
const Map<String, Object?> kNotFoundJson = {
  'error': {'code': 'not_found', 'message': '', 'hint': ''},
};

/// `/api/ai/status` with the 7b model installed and no calibration.
AiStatus aiStatusFor({bool installed = true}) {
  return AiStatus(
    ready: installed,
    reachable: installed,
    version: installed ? '0.40.5' : null,
    versionOk: installed,
    models: [
      AiModelOption(
        tag: 'qwen2.5-coder:7b',
        installed: installed,
        recommended: true,
        ramOk: true,
      ),
      const AiModelOption(tag: 'qwen2.5-coder:1.5b', ramOk: true),
    ],
    selected: 'qwen2.5-coder:7b',
  );
}

Override aiStatusOverride([AiStatus? status]) {
  return aiStatusProvider.overrideWith((ref) async => status ?? aiStatusFor());
}

/// Riverpod 3 retries failed providers with timers; switch that off so no
/// timer is left pending.
Widget harness(List<Override> overrides, {AiStatus? ai}) {
  return ProviderScope(
    overrides: [aiStatusOverride(ai), ...overrides],
    retry: (_, _) => null,
    child: MaterialApp(theme: buildTheme(), home: const SettingsPage()),
  );
}

ApiClient apiWith(http.Client inner) {
  return ApiClient(base: Uri.parse('http://127.0.0.1:8000'), inner: inner);
}

/// Scrolls the retention Save button into view, then taps it: the cards
/// above it (Network checks, and M5's allowed servers) push it down.
Future<void> tapRetentionSave(WidgetTester tester) async {
  final save = find.byKey(const Key('settings-retention-save'));
  await tester.ensureVisible(save);
  await tester.pump();
  await tester.tap(save);
}

void useWideView(WidgetTester tester) {
  tester.view.physicalSize = const Size(1400, 1600);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
}

void main() {
  final neverCalled = MockClient((_) async => fail('no HTTP call expected'));

  testWidgets('Settings has a Back arrow that returns home', (tester) async {
    useWideView(tester);
    final router = GoRouter(
      initialLocation: '/settings',
      routes: [
        GoRoute(
          path: '/',
          builder: (_, _) => const Scaffold(body: Text('HOME ROUTE')),
        ),
        GoRoute(path: '/settings', builder: (_, _) => const SettingsPage()),
      ],
    );
    addTearDown(router.dispose);
    await tester.pumpWidget(
      ProviderScope(
        retry: (_, _) => null,
        overrides: [
          aiStatusOverride(),
          apiClientProvider.overrideWithValue(apiWith(neverCalled)),
          healthProvider.overrideWith((ref) async => fakeHealth()),
          settingsProvider.overrideWith((ref) async => fakeSettings()),
        ],
        child: MaterialApp.router(theme: buildTheme(), routerConfig: router),
      ),
    );
    await tester.pump();
    await tester.pump();
    await tester.tap(find.byKey(const Key('app-back')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text('HOME ROUTE'), findsOneWidget);
  });

  testWidgets(
    'unavailable Semgrep shows the install hint; available Bandit shows its '
    'version',
    (tester) async {
      useWideView(tester);
      await tester.pumpWidget(
        harness([
          apiClientProvider.overrideWithValue(apiWith(neverCalled)),
          healthProvider.overrideWith(
            (ref) async => fakeHealth(semgrepAvailable: false),
          ),
          settingsProvider.overrideWith((ref) async => fakeSettings()),
        ]),
      );
      await tester.pump();
      await tester.pump();
      expect(find.byKey(const Key('capability-semgrep')), findsOneWidget);
      expect(
        find.textContaining('uv sync --frozen --extra semgrep'),
        findsOneWidget,
      );
      expect(find.textContaining('not installed'), findsOneWidget);
      expect(find.textContaining('1.9.4'), findsOneWidget);
      expect(find.byKey(const Key('capability-db')), findsOneWidget);
      expect(find.byKey(const Key('capability-ollama')), findsOneWidget);
      expect(find.byKey(const Key('capability-bandit')), findsOneWidget);
    },
  );

  testWidgets('capability version and reason are control-char escaped', (
    tester,
  ) async {
    useWideView(tester);
    await tester.pumpWidget(
      ProviderScope(
        retry: (_, _) => null,
        overrides: [
          aiStatusOverride(),
          settingsProvider.overrideWith((ref) async => fakeSettings()),
        ],
        child: MaterialApp(
          theme: buildTheme(),
          home: const Scaffold(
            body: Column(
              children: [
                CapabilityCard(
                  id: 'x',
                  title: 'X',
                  available: true,
                  hint: 'h',
                  version: 'v1\u202E2',
                ),
                CapabilityCard(
                  id: 'y',
                  title: 'Y',
                  available: false,
                  hint: 'h',
                  reason: 'bad\u202Ereason',
                ),
              ],
            ),
          ),
        ),
      ),
    );
    expect(find.textContaining('\u202E'), findsNothing);
    expect(find.text(r'Ready · v1\u202E2'), findsOneWidget);
    expect(find.text(r'bad\u202Ereason'), findsOneWidget);
  });

  testWidgets(
    'model menu is enabled with the installed tag when Ollama is reachable, '
    'disabled otherwise',
    (tester) async {
      useWideView(tester);
      await tester.pumpWidget(
        harness([
          apiClientProvider.overrideWithValue(apiWith(neverCalled)),
          healthProvider.overrideWith((ref) async => fakeHealth()),
          settingsProvider.overrideWith((ref) async => fakeSettings()),
        ]),
      );
      await tester.pump();
      await tester.pump();
      final enabled = tester.widget<DropdownMenu<String>>(
        find.byKey(const Key('settings-model')),
      );
      expect(enabled.enabled, isTrue);
      expect(enabled.dropdownMenuEntries.map((e) => (e.value, e.enabled)), [
        ('qwen2.5-coder:7b', true),
        ('qwen2.5-coder:1.5b', false),
      ]);

      // Unmount first: a ProviderScope reused in place keeps its cached
      // provider values and would ignore the new overrides.
      await tester.pumpWidget(const SizedBox());

      final overrides = <Override>[
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        healthProvider.overrideWith(
          (ref) async => fakeHealth(ollamaReachable: false),
        ),
        settingsProvider.overrideWith((ref) async => fakeSettings()),
      ];
      final noModel = aiStatusFor(installed: false);
      await tester.pumpWidget(harness(overrides, ai: noModel));
      await tester.pump();
      await tester.pump();
      final disabled = tester.widget<DropdownMenu<String>>(
        find.byKey(const Key('settings-model')),
      );
      expect(disabled.enabled, isFalse);
      expect(find.textContaining('Start Ollama'), findsWidgets);
    },
  );

  testWidgets(
    'switching force CPU and saving retention PATCH one key each and refresh '
    'settings',
    (tester) async {
      useWideView(tester);
      final calls = <String>[];
      final patchHeaders = <Map<String, String>>[];
      var forceCpu = true;
      var retention = 24;
      final api = apiWith(
        MockClient((req) async {
          calls.add('${req.method} ${req.url.path} ${req.body}');
          if (req.method == 'PATCH') {
            patchHeaders.add(req.headers);
            final body = jsonDecode(req.body) as Map<String, Object?>;
            if (body.containsKey('ai_force_cpu')) {
              forceCpu = body['ai_force_cpu']! as bool;
            }
            if (body.containsKey('retention_hours')) {
              retention = body['retention_hours']! as int;
            }
          }
          return jsonResponse(
            settingsJson(forceCpu: forceCpu, retention: retention),
          );
        }),
      );
      await tester.pumpWidget(
        harness([
          apiClientProvider.overrideWithValue(api),
          healthProvider.overrideWith((ref) async => fakeHealth()),
        ]),
      );
      await tester.pump();
      await tester.pump();
      await tester.tap(find.byKey(const Key('settings-force-cpu')));
      await tester.pump();
      await tester.pump();
      expect(calls, contains('PATCH /api/settings {"ai_force_cpu":false}'));
      expect(patchHeaders, isNotEmpty);
      final headers = patchHeaders.first.map(
        (k, v) => MapEntry(k.toLowerCase(), v),
      );
      expect(headers['x-vibescan'], '1');
      expect(headers['content-type'], startsWith('application/json'));
      final cpuSwitch = tester.widget<SwitchListTile>(
        find.byKey(const Key('settings-force-cpu')),
      );
      expect(cpuSwitch.value, isFalse);

      await tester.enterText(find.byKey(const Key('settings-retention')), '48');
      await tapRetentionSave(tester);
      await tester.pump();
      await tester.pump();
      expect(calls, contains('PATCH /api/settings {"retention_hours":48}'));
      expect(
        calls.where((c) => c.startsWith('GET /api/settings')).length,
        greaterThanOrEqualTo(2),
      );
    },
  );

  testWidgets('a failed PATCH shows the backend message in a snackbar', (
    tester,
  ) async {
    useWideView(tester);
    final api = apiWith(
      MockClient((req) async {
        if (req.method == 'PATCH') {
          return jsonResponse({
            'error': {
              'code': 'validation_error',
              'message': 'ai_force_cpu rejected.',
              'hint': 'Try again.',
            },
          }, 422);
        }
        return jsonResponse(settingsJson());
      }),
    );
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(api),
        healthProvider.overrideWith((ref) async => fakeHealth()),
      ]),
    );
    await tester.pump();
    await tester.pump();
    await tester.tap(find.byKey(const Key('settings-force-cpu')));
    await tester.pump();
    await tester.pump();
    expect(
      find.textContaining('ai_force_cpu rejected. Try again.'),
      findsOneWidget,
    );
    final cpuSwitch = tester.widget<SwitchListTile>(
      find.byKey(const Key('settings-force-cpu')),
    );
    expect(cpuSwitch.value, isTrue);
  });

  testWidgets('an unexpected error shows a generic snackbar and snaps back', (
    tester,
  ) async {
    useWideView(tester);
    final api = apiWith(
      MockClient((req) async {
        if (req.method == 'PATCH') throw StateError('boom');
        return jsonResponse(settingsJson());
      }),
    );
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(api),
        healthProvider.overrideWith((ref) async => fakeHealth()),
      ]),
    );
    await tester.pump();
    await tester.pump();
    await tester.tap(find.byKey(const Key('settings-force-cpu')));
    await tester.pump();
    await tester.pump();
    expect(find.text('Could not save setting'), findsOneWidget);
    final cpuSwitch = tester.widget<SwitchListTile>(
      find.byKey(const Key('settings-force-cpu')),
    );
    expect(cpuSwitch.value, isTrue);
  });

  testWidgets('retention outside 1..720 is rejected locally with no PATCH', (
    tester,
  ) async {
    useWideView(tester);
    final calls = <String>[];
    final api = apiWith(
      MockClient((req) async {
        calls.add('${req.method} ${req.url.path}');
        return jsonResponse(settingsJson());
      }),
    );
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(api),
        healthProvider.overrideWith((ref) async => fakeHealth()),
      ]),
    );
    await tester.pump();
    await tester.pump();
    for (final bad in ['9999', '0', '721']) {
      await tester.enterText(find.byKey(const Key('settings-retention')), bad);
      await tapRetentionSave(tester);
      await tester.pump();
      expect(
        find.text('Enter a number of hours between 1 and 720'),
        findsOneWidget,
        reason: 'value $bad',
      );
      ScaffoldMessenger.of(tester.element(find.byType(Scaffold).first))
          .clearSnackBars();
      await tester.pump();
    }
    expect(calls.where((c) => c.startsWith('PATCH')), isEmpty);
  });

  testWidgets('retention at the 1 and 720 boundaries is sent', (tester) async {
    useWideView(tester);
    final bodies = <String>[];
    final api = apiWith(
      MockClient((req) async {
        if (req.method == 'PATCH') bodies.add(req.body);
        return jsonResponse(settingsJson());
      }),
    );
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(api),
        healthProvider.overrideWith((ref) async => fakeHealth()),
      ]),
    );
    await tester.pump();
    await tester.pump();
    for (final ok in ['720', '1']) {
      await tester.enterText(find.byKey(const Key('settings-retention')), ok);
      await tapRetentionSave(tester);
      await tester.pump();
      await tester.pump();
    }
    expect(bodies, ['{"retention_hours":720}', '{"retention_hours":1}']);
  });

  testWidgets('moving the AI budget slider PATCHes a value within 1..120', (
    tester,
  ) async {
    useWideView(tester);
    final budgets = <int>[];
    var budget = 10;
    final api = apiWith(
      MockClient((req) async {
        if (req.method == 'PATCH') {
          final body = jsonDecode(req.body) as Map<String, Object?>;
          budget = body['ai_time_budget_min']! as int;
          budgets.add(budget);
        }
        return jsonResponse(settingsJson(budget: budget));
      }),
    );
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(api),
        healthProvider.overrideWith((ref) async => fakeHealth()),
      ]),
    );
    await tester.pump();
    await tester.pump();
    final slider = tester.widget<Slider>(
      find.byKey(const Key('settings-ai-budget')),
    );
    expect(slider.min, 1);
    expect(slider.max, 120);
    expect(slider.divisions, 119);
    expect(find.text('Up to 10 min of AI per scan'), findsOneWidget);

    await tester.drag(
      find.byKey(const Key('settings-ai-budget')),
      const Offset(-5000, 0),
    );
    await tester.pump();
    await tester.pump();
    await tester.drag(
      find.byKey(const Key('settings-ai-budget')),
      const Offset(5000, 0),
    );
    await tester.pump();
    await tester.pump();
    expect(budgets, isNotEmpty);
    for (final b in budgets) {
      expect(b, inInclusiveRange(1, 120));
    }
    expect(budgets.first, 1);
    expect(budgets.last, 120);
  });

  testWidgets('a stored AI budget of 90 minutes is displayed as 90', (
    tester,
  ) async {
    useWideView(tester);
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        healthProvider.overrideWith((ref) async => fakeHealth()),
        settingsProvider.overrideWith(
          (ref) async => fakeSettings(aiTimeBudgetMin: 90),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump();
    expect(find.text('AI time budget: 90 min'), findsOneWidget);
    final slider = tester.widget<Slider>(
      find.byKey(const Key('settings-ai-budget')),
    );
    expect(slider.value, 90);
  });

  group('appearance', () {
    late List<http.Request> log;
    setUp(() => log = <http.Request>[]);

    Future<void> pumpSettingsApp(
      WidgetTester tester, {
      required Map<String, Object?> initial,
      Health? health,
      bool reduceTransparency = false,
      MockClient? client,
    }) async {
      useWideView(tester);
      var current = <String, Object?>{...settingsJson(), ...initial};
      final api = apiWith(
        client ??
            recordingClient(log, (req) {
              if (req.method == 'PATCH') {
                current = <String, Object?>{
                  ...current,
                  ...(jsonDecode(req.body) as Map<String, Object?>),
                };
              }
              return current;
            }),
      );
      final router = GoRouter(
        initialLocation: '/settings',
        routes: [
          GoRoute(path: '/settings', builder: (_, _) => const SettingsPage()),
        ],
      );
      addTearDown(router.dispose);
      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            aiStatusOverride(),
            apiClientProvider.overrideWithValue(api),
            healthProvider.overrideWith((ref) async => health ?? fakeHealth()),
            reduceTransparencyProvider.overrideWithValue(reduceTransparency),
          ],
          child: VibeScanApp(router: router),
        ),
      );
      await tester.pump();
      await tester.pump();
      await tester.pump();
    }

    Brightness brightness(WidgetTester tester) =>
        Theme.of(tester.element(find.byType(SettingsPage))).brightness;

    testWidgets('choosing Dark persists theme=dark and the app turns dark', (
      tester,
    ) async {
      await pumpSettingsApp(
        tester,
        initial: {'theme': 'light', 'glass': 'floating', 'display_name': ''},
      );
      expect(brightness(tester), Brightness.light);
      await tester.tap(
        find.descendant(
          of: find.byKey(const Key('settings-theme')),
          matching: find.text('Dark'),
        ),
      );
      await tester.pump();
      await tester.pump();
      final patch = log.singleWhere((r) => r.method == 'PATCH');
      expect(patch.headers['X-VibeScan'], '1');
      expect(jsonDecode(patch.body), {'theme': 'dark'});
      await tester.pump(const Duration(milliseconds: 300));
      expect(brightness(tester), Brightness.dark);
    });

    testWidgets('Glass: Everywhere sends glass=everywhere', (tester) async {
      await pumpSettingsApp(tester, initial: {'glass': 'floating'});
      expect(
        find.text('Frosted panels. Off is lightest on older laptops.'),
        findsOneWidget,
      );
      await tester.tap(
        find.descendant(
          of: find.byKey(const Key('settings-glass')),
          matching: find.text('Everywhere'),
        ),
      );
      await tester.pump();
      await tester.pump();
      final patch = log.singleWhere((r) => r.method == 'PATCH');
      expect(jsonDecode(patch.body), {'glass': 'everywhere'});
    });

    testWidgets('display name is trimmed and saved', (tester) async {
      await pumpSettingsApp(tester, initial: {'display_name': ''});
      await tester.enterText(
        find.byKey(const Key('settings-display-name')),
        '  Ali  ',
      );
      await tester.tap(find.byKey(const Key('settings-display-name-save')));
      await tester.pump();
      await tester.pump();
      final patch = log.singleWhere((r) => r.method == 'PATCH');
      expect(jsonDecode(patch.body), {'display_name': 'Ali'});
    });

    testWidgets('display name with a control character is refused before PATCH '
        '(Review Focus 3)', (tester) async {
      await pumpSettingsApp(tester, initial: {'display_name': ''});
      await tester.enterText(
        find.byKey(const Key('settings-display-name')),
        'a\u0007b',
      );
      await tester.tap(find.byKey(const Key('settings-display-name-save')));
      await tester.pump();
      expect(
        find.text('Names can’t contain control or direction characters.'),
        findsOneWidget,
      );
      expect(log.where((r) => r.method == 'PATCH'), isEmpty);
    });

    testWidgets('a failed theme PATCH shows the escaped message and reverts', (
      tester,
    ) async {
      final client = MockClient((req) async {
        if (req.method == 'PATCH') {
          return jsonResponse({
            'error': {
              'code': 'validation_error',
              'message': 'theme\u202E rejected.',
              'hint': 'Try again.',
            },
          }, 422);
        }
        return jsonResponse(settingsJson()..['theme'] = 'light');
      });
      await pumpSettingsApp(tester, initial: const {}, client: client);
      await tester.tap(
        find.descendant(
          of: find.byKey(const Key('settings-theme')),
          matching: find.text('Dark'),
        ),
      );
      await tester.pump();
      await tester.pump();
      expect(find.textContaining(r'theme\u202E rejected.'), findsOneWidget);
      final seg = tester.widget<SegmentedButton<String>>(
        find.byKey(const Key('settings-theme')),
      );
      expect(seg.selected, {'light'});
      expect(brightness(tester), Brightness.light);
    });

    testWidgets('capability cards carry glyph + words, not colour alone', (
      tester,
    ) async {
      await pumpSettingsApp(
        tester,
        initial: const {},
        health: fakeHealth(banditAvailable: false, semgrepAvailable: false),
      );
      final bandit = find.byKey(const Key('capability-bandit'));
      expect(
        find.descendant(of: bandit, matching: find.byIcon(Icons.close_rounded)),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: bandit,
          matching: find.text('Missing — scans cannot run'),
        ),
        findsOneWidget,
      );
      final semgrep = find.byKey(const Key('capability-semgrep'));
      expect(
        find.descendant(of: semgrep, matching: find.text('!')),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: semgrep,
          matching: find.text('Optional — not installed'),
        ),
        findsOneWidget,
      );
    });

    testWidgets('an available capability reads Ready with its version', (
      tester,
    ) async {
      await pumpSettingsApp(tester, initial: const {});
      expect(
        find.descendant(
          of: find.byKey(const Key('capability-bandit')),
          matching: find.text('Ready · 1.9.4'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: find.byKey(const Key('capability-bandit')),
          matching: find.byIcon(Icons.check_rounded),
        ),
        findsOneWidget,
      );
    });

    testWidgets('reduce transparency explains why glass is off', (
      tester,
    ) async {
      await pumpSettingsApp(
        tester,
        initial: const {},
        reduceTransparency: true,
      );
      expect(
        find.text(
          'Your system asks for less transparency, so glass stays off.',
        ),
        findsOneWidget,
      );
    });
  });

  test('validateDisplayName', () {
    expect(validateDisplayName('x' * 41), 'Use at most 40 characters.');
    expect(validateDisplayName('x' * 40), isNull);
    expect(validateDisplayName('😀' * 40), isNull);
    expect(validateDisplayName('😀' * 41), 'Use at most 40 characters.');
    expect(
      validateDisplayName('Ali\u200B'),
      'Names can’t contain control or direction characters.',
    );
    expect(validateDisplayName(''), isNull);
    expect(
      validateDisplayName('Ali\u202E'),
      'Names can’t contain control or direction characters.',
    );
  });

  test('modelMenuEntries and capabilityHint', () {
    expect(modelMenuEntries(aiStatusFor()).map((e) => (e.value, e.enabled)), [
      ('qwen2.5-coder:7b', true),
      ('qwen2.5-coder:1.5b', false),
    ]);
    expect(modelMenuEntries(null), isEmpty);
    expect(kAllowedModels, ['qwen2.5-coder:7b', 'qwen2.5-coder:1.5b']);
    expect(
      capabilityHint('semgrep', fakeHealth(semgrepAvailable: false)),
      contains('uv sync --frozen --extra semgrep'),
    );
    expect(
      capabilityHint('semgrep', fakeHealth(semgrepAvailable: true)),
      'Installed. Semgrep scans alongside Bandit on every upload.',
    );
    expect(
      capabilityHint('bandit', fakeHealth(banditAvailable: false)),
      contains('setup.cmd / setup.sh'),
    );
    expect(
      capabilityHint('ollama', fakeHealth(ollamaReachable: false)),
      contains('Start Ollama'),
    );
    expect(
      capabilityHint('db', fakeHealth(db: false)),
      contains('data/vibescan.db'),
    );
    expect(capabilityHint('ollama', fakeHealth()), contains('9.5 tok/s'));
    expect(
      capabilityHint(
        'ollama',
        fakeHealth(aiReady: false, aiReason: 'ollama_outdated'),
      ),
      aiReasonCopy('ollama_outdated', version: '0.40.5'),
    );
  });

  test('Semgrep card copy', () {
    expect(
      capabilityHint('semgrep', fakeHealth(semgrepAvailable: true)),
      'Installed. Semgrep scans alongside Bandit on every upload.',
    );
    expect(
      capabilityHint(
        'semgrep',
        fakeHealth(semgrepAvailable: true, semgrepRulesAvailable: false),
      ),
      'Installed, but its rule packs are missing. Run setup again while '
      'online.',
    );
    expect(
      capabilityHint(
        'semgrep',
        fakeHealth(semgrepReason: 'the semgrep extra did not resolve on ARM64'),
      ),
      "Semgrep doesn't run on ARM-based Windows. Bandit and the built-in "
      'checks still run.',
    );
    expect(
      capabilityHint('semgrep', fakeHealth()),
      startsWith('Semgrep is optional. Install it with:'),
    );
  });

  testWidgets('the DNS tile explains the email check lookups', (tester) async {
    useWideView(tester);
    final policyOnly = MockClient((req) async {
      if (req.method == 'GET' && req.url.path == '/api/network/policy') {
        return jsonResponse(kNetworkPolicyJson);
      }
      return fail('no HTTP call expected: ${req.method} ${req.url.path}');
    });
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(policyOnly)),
        healthProvider.overrideWith((ref) async => fakeHealth()),
        settingsProvider.overrideWith((ref) async => fakeSettings()),
      ]),
    );
    await tester.pump();
    await tester.pump();
    final tile = tester.widget<SwitchListTile>(
      find.byKey(const Key('settings-dns')),
    );
    expect((tile.subtitle! as Text).data, kDnsSubtitle);
    expect(
      kDnsSubtitle,
      'Lets an email check look up SPF, DKIM and DMARC records for the '
      "domains you enter, through this PC's DNS resolver. Nothing is looked "
      'up until you start a check. Off by default.',
    );
  });

  testWidgets('the hard off shows on the DNS tile too', (tester) async {
    // R106: VIBESCAN_NETWORK_OFF also stops live DNS; the stored switch is on,
    // the tile is off, locked and reads the Network tile's copy.
    useWideView(tester);
    final client = MockClient((req) async {
      if (req.url.path == '/api/network/policy') {
        return jsonResponse({...kNetworkPolicyJson, 'hard_off': true});
      }
      return jsonResponse(kNotFoundJson, 404);
    });
    final stored = {...settingsJson(), 'allow_dns_live': true};
    await tester.pumpWidget(
      harness([
        healthProvider.overrideWith((ref) async => fakeHealth()),
        apiClientProvider.overrideWithValue(apiWith(client)),
        settingsProvider.overrideWith(
          (ref) async => AppSettings.fromJson(stored),
        ),
      ]),
    );
    await tester.pumpAndSettle();
    final tile = tester.widget<SwitchListTile>(
      find.byKey(const Key('settings-dns')),
    );
    expect(
      (tile.subtitle! as Text).data,
      'Turned off on this computer by VIBESCAN_NETWORK_OFF',
    );
    final network = tester.widget<SwitchListTile>(
      find.byKey(const Key('settings-network')),
    );
    expect((tile.subtitle! as Text).data, (network.subtitle! as Text).data);
    expect(tile.value, isFalse);
    expect(tile.onChanged, isNull);
    expect(find.byKey(const Key('settings-dns-note')), findsNothing);
    expect(find.text(kDnsSubtitle), findsNothing);
  });

  testWidgets('the Network switch is on and PATCHes off', (tester) async {
    useWideView(tester);
    final calls = <String>[];
    final api = apiWith(
      MockClient((req) async {
        if (req.method == 'GET' && req.url.path == '/api/network/policy') {
          return jsonResponse(kNetworkPolicyJson);
        }
        calls.add('${req.method} ${req.url.path} ${req.body}');
        return jsonResponse(settingsJson());
      }),
    );
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(api),
        healthProvider.overrideWith((ref) async => fakeHealth()),
      ]),
    );
    await tester.pump();
    await tester.pump();
    final network = find.byKey(const Key('settings-network'));
    expect(tester.widget<SwitchListTile>(network).value, isTrue);
    final title = find.text('Allow network checks');
    expect(find.descendant(of: network, matching: title), findsOneWidget);
    await tester.ensureVisible(network);
    await tester.pump();
    await tester.tap(network);
    await tester.pump();
    await tester.pump();
    expect(calls, contains('PATCH /api/settings {"network_enabled":false}'));
  });

  for (final on in [true, false]) {
    final shown = on ? 'shown' : 'hidden';
    final state = on ? 'on' : 'off';
    testWidgets('the DNS note is $shown when live lookups are $state', (
      tester,
    ) async {
      useWideView(tester);
      final client = MockClient((req) async {
        if (req.url.path == '/api/network/policy') {
          return jsonResponse(kNetworkPolicyJson);
        }
        return jsonResponse(kNotFoundJson, 404);
      });
      final stored = {...settingsJson(), 'allow_dns_live': on};
      await tester.pumpWidget(
        harness([
          healthProvider.overrideWith((ref) async => fakeHealth()),
          apiClientProvider.overrideWithValue(apiWith(client)),
          settingsProvider.overrideWith(
            (ref) async => AppSettings.fromJson(stored),
          ),
        ]),
      );
      await tester.pumpAndSettle();
      final note = find.byKey(const Key('settings-dns-note'));
      if (on) {
        expect(
          tester.widget<Text>(note).data,
          'DNS lookups go to your usual resolver (your router or provider) '
          'and reveal which domains you checked, as any website visit would.',
        );
        expect(kDnsLiveNote, tester.widget<Text>(note).data);
      } else {
        expect(note, findsNothing);
      }
    });
  }
}
