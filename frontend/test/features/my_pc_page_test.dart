import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/machine/my_pc_page.dart';

import '../support/harness.dart';

Map<String, Object?> specsJson({bool ready = false, bool installed = false}) =>
    {
      'specs': {
        'os': 'Windows 11 (build 26200)',
        'cpu': 'AMD Ryzen 7 7840HS',
        'cores_physical': 8,
        'cores_logical': 16,
        'cpu_ghz': 3.8,
        'ram_total_gb': 13.7,
        'ram_free_gb': 6.2,
        'disk_free_gb': 210.0,
        'gpus': [
          {
            'name': 'NVIDIA GeForce RTX 4060 Laptop GPU',
            'vram_gb': 8.0,
            'vendor': 'nvidia',
            'usable_for_ai': true,
          },
        ],
      },
      'ai': {
        'ollama_running': true,
        'ollama_version': '0.40.25',
        'ollama_ok': true,
        'min_version': '0.40.4',
        'installed': installed ? ['qwen2.5-coder:7b'] : ['qwen2.5-coder:1.5b'],
        'active_model': installed ? 'qwen2.5-coder:7b' : 'qwen2.5-coder:1.5b',
        'force_cpu': !ready,
        'ready': true,
        'reason': null,
      },
      'recommendation': {
        'model': 'qwen2.5-coder:7b',
        'label': 'Qwen2.5 Coder 7B',
        'run_on': 'gpu',
        'reason':
            'Your NVIDIA GeForce RTX 4060 Laptop GPU has 8 GB of video memory.',
        'ready': ready,
        'actions': ready
            ? []
            : [
                {
                  'kind': 'pull',
                  'model': 'qwen2.5-coder:7b',
                  'label': 'Download Qwen2.5 Coder 7B',
                },
                {
                  'kind': 'use',
                  'model': 'qwen2.5-coder:7b',
                  'label': 'Use Qwen2.5 Coder 7B',
                },
                {'kind': 'gpu_on', 'label': 'Turn on the GPU for AI'},
              ],
        'models': [
          {
            'tag': 'qwen2.5-coder:1.5b',
            'label': 'Qwen2.5 Coder 1.5B',
            'download_gb': 1.0,
            'needs_gb': 1.6,
            'quality': 'Good.',
            'fits': true,
            'fit': 'Runs fast on your GPU',
            'installed': !installed,
            'active': !installed,
            'recommended': false,
          },
          {
            'tag': 'qwen2.5-coder:7b',
            'label': 'Qwen2.5 Coder 7B',
            'download_gb': 4.7,
            'needs_gb': 5.5,
            'quality': 'Better.',
            'fits': true,
            'fit': 'Runs fast on your GPU',
            'installed': installed,
            'active': installed,
            'recommended': true,
          },
        ],
        'generic': [
          {
            'size': '7B',
            'needs_gb': 4.9,
            'verdict': 'Runs fast on your GPU',
            'level': 'great',
          },
          {
            'size': '70B',
            'needs_gb': 42.0,
            'verdict': 'Too big for this PC',
            'level': 'no',
          },
        ],
      },
      'pull': {'model': null, 'status': 'idle', 'percent': null},
    };

void main() {
  testWidgets(
    'shows the specs and the recommendation, and the actions call the API',
    (tester) async {
      final log = <http.Request>[];
      final api = apiWith(
        MockClient((req) async {
          log.add(req);
          if (req.url.path == '/api/system/specs') {
            return http.Response(
              jsonEncode(specsJson()),
              200,
              headers: {'content-type': 'application/json'},
            );
          }
          if (req.url.path == '/api/system/models/pull') {
            return http.Response(
              jsonEncode({'model': 'qwen2.5-coder:7b', 'status': 'starting'}),
              202,
              headers: {'content-type': 'application/json'},
            );
          }
          return http.Response(
            '{}',
            200,
            headers: {'content-type': 'application/json'},
          );
        }),
      );
      await pumpHost(
        tester,
        const MyPcPage(),
        overrides: [apiClientProvider.overrideWithValue(api)],
        height: 2600,
      );
      await tester.pump();
      expect(find.text('AMD Ryzen 7 7840HS'), findsOneWidget);
      expect(find.text('NVIDIA GeForce RTX 4060 Laptop GPU'), findsOneWidget);
      expect(
        find.textContaining('Qwen2.5 Coder 7B on your graphics card'),
        findsOneWidget,
      );
      expect(find.text('Not set up yet'), findsOneWidget);
      expect(find.text('Too big for this PC'), findsOneWidget);

      await tester.tap(find.byKey(const Key('action-gpu')));
      await tester.pump();
      final patch = log.lastWhere((r) => r.method == 'PATCH');
      expect(jsonDecode(patch.body), {'ai_force_cpu': false});

      await tester.tap(find.byKey(const Key('action-pull')));
      await tester.pump();
      final pull = log.lastWhere(
        (r) => r.method == 'POST' && r.url.path == '/api/system/models/pull',
      );
      expect(jsonDecode(pull.body), {'model': 'qwen2.5-coder:7b'});
      expect(
        find.textContaining('Downloading qwen2.5-coder:7b'),
        findsOneWidget,
      );
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('startup mode has Continue and the startup toggle', (
    tester,
  ) async {
    final api = apiWith(
      MockClient(
        (req) async => http.Response(
          jsonEncode(specsJson(ready: true, installed: true)),
          200,
          headers: {'content-type': 'application/json'},
        ),
      ),
    );
    final router = await pumpRouted(
      tester,
      initial: '/my-pc',
      routes: [
        GoRoute(
          path: '/my-pc',
          builder: (_, _) => const MyPcPage(startup: true),
        ),
        stubRoute('/', 'dashboard'),
      ],
      overrides: [apiClientProvider.overrideWithValue(api)],
      height: 2600,
    );
    await tester.pump();
    expect(find.text('Welcome to VibeScan'), findsOneWidget);
    expect(find.text('Set up'), findsOneWidget);
    expect(showSpecsAtStartup(), isTrue);
    await tester.tap(find.byKey(const Key('startup-toggle')));
    await tester.pump();
    expect(showSpecsAtStartup(), isFalse);
    setShowSpecsAtStartup(true);
    await tester.ensureVisible(find.byKey(const Key('startup-continue')));
    await tester.tap(find.byKey(const Key('startup-continue')));
    await tester.pumpAndSettle();
    expect(locationOf(router), '/');
  });

  testWidgets('another AI can be picked and then heads the page', (
    tester,
  ) async {
    const server = 'http://127.0.0.1:1234';
    Map<String, Object?>? patch;
    var reason = null as String?;
    final api = apiWith(
      MockClient((req) async {
        Object doc = <String, Object?>{};
        if (req.url.path == '/api/system/specs') {
          final specs = specsJson();
          if (patch != null) {
            (specs['ai']! as Map<String, Object?>).addAll({
              'server': server,
              'server_name': 'LM Studio',
              'active_model': 'dolphin-uncensored',
              'ready': reason == null,
              'reason': reason,
            });
          }
          doc = specs;
        } else if (req.url.path == '/api/system/local-ai') {
          doc = {
            'complete': true,
            'items': [
              {
                'id': 'lmstudio',
                'name': 'LM Studio',
                'running': true,
                'use': 'ready',
                'server': server,
                'model_count': 1,
                'models': [
                  {'name': 'dolphin-uncensored', 'usable': true},
                ],
              },
            ],
          };
        } else if (req.method == 'PATCH') {
          patch = jsonDecode(req.body) as Map<String, Object?>;
        }
        return http.Response(
          jsonEncode(doc),
          200,
          headers: {'content-type': 'application/json'},
        );
      }),
    );
    await pumpHost(
      tester,
      const MyPcPage(),
      overrides: [apiClientProvider.overrideWithValue(api)],
      height: 3000,
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('recommendation')), findsOneWidget);
    await tester.tap(find.byKey(const Key('use-$server-dolphin-uncensored')));
    await tester.pumpAndSettle();
    expect(patch, {'ai_server': server, 'model_tag': 'dolphin-uncensored'});
    expect(find.byKey(const Key('recommendation')), findsNothing);
    expect(find.text('dolphin-uncensored in LM Studio'), findsOneWidget);
    expect(find.text('VibeScan now uses dolphin-uncensored.'), findsOneWidget);

    reason = 'server_unreachable';
    await tester.tap(find.byTooltip('Refresh'));
    await tester.pumpAndSettle();
    expect(find.text('Not answering'), findsOneWidget);
    expect(find.textContaining('start its local server'), findsOneWidget);
  });
}
