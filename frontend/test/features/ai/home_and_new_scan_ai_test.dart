import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/ai_copy.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/dashboard/dashboard_page.dart';
import 'package:vibescan_frontend/features/scan_new/archive_drop_zone.dart';
import 'package:vibescan_frontend/features/scan_new/new_scan_page.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

const _upload = {
  'upload_id': 'upl1',
  'display_name': 'app.zip',
  'size_bytes': 4,
  'sha256': 'x',
  'kind': 'zip',
  'entry_count': 1,
  'declared_bytes': 10,
  'skipped': <Object>[],
  'nested_archives': <Object>[],
};

void main() {
  test('the Home banner uses the AI reason copy', () {
    expect(HealthBanner.messagesFor(fakeHealth()), isEmpty);
    expect(HealthBanner.messagesFor(fakeHealth(ollamaReachable: false)), [
      kOllamaDownMessage,
    ]);
    expect(
      kOllamaDownMessage,
      'The local AI (Ollama) is not running. Start VibeScan with run.cmd, '
      'then press Re-run AI.',
    );
    expect(kOllamaDownMessage, aiReasonCopy('ollama_unreachable'));
    expect(
      HealthBanner.messagesFor(
        fakeHealth(aiReady: false, aiReason: 'ollama_outdated'),
      ),
      [
        'Ollama 0.40.5 is too old for AI explanations (needs 0.40.4 or newer). '
            'Run setup again to update it.',
      ],
    );
    expect(
      HealthBanner.messagesFor(
        fakeHealth(aiReady: false, aiReason: 'model_missing'),
      ),
      ['No AI model is installed. Run setup again to download it.'],
    );
    expect(
      HealthBanner.messagesFor(
        fakeHealth(aiReady: false, aiReason: 'low_memory'),
      ),
      isEmpty,
    );
    expect(kOllamaDownMessage, isNot(contains('later version')));
  });

  group('New scan AI switch', () {
    late List<http.Request> log;

    Future<void> pumpNew(WidgetTester tester, Health health) async {
      log = <http.Request>[];
      final List<Override> overrides = [
        categoriesProvider.overrideWith((ref) async => fakeCategories),
        projectsProvider.overrideWith((ref) async => const <Project>[]),
        healthProvider.overrideWith((ref) async => health),
        apiClientProvider.overrideWithValue(
          apiWith(
            recordingClient(log, (req) {
              if (req.url.path == '/api/uploads') return _upload;
              if (req.url.path == '/api/scans') return {'scan_id': 's1'};
              return <String, Object?>{};
            }),
          ),
        ),
      ];
      await pumpRouted(
        tester,
        initial: '/scan/new',
        routes: [
          GoRoute(path: '/scan/new', builder: (_, _) => const NewScanPage()),
          stubRoute('/scans/:id', 'WAIT'),
          stubRoute('/', 'HOME'),
        ],
        overrides: overrides,
        height: 1800,
      );
      await tester.pump();
      await tester.pump();
    }

    Future<Map<String, Object?>> startAndRead(WidgetTester tester) async {
      final container = ProviderScope.containerOf(
        tester.element(find.byType(NewScanPage)),
      );
      final controller = container.read(newScanControllerProvider.notifier);
      controller.pick(
        PickedArchive(
          name: 'shop.zip',
          size: 10,
          read: () async => Uint8List(10),
        ),
      );
      await tester.pump();
      await tester.ensureVisible(find.byKey(const Key('new-scan-start')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('new-scan-start')));
      await tester.pump();
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      final create = log.singleWhere((q) => q.url.path == '/api/scans');
      return jsonDecode(create.body) as Map<String, Object?>;
    }

    SwitchListTile aiSwitch(WidgetTester tester) =>
        tester.widget<SwitchListTile>(find.byKey(const Key('new-scan-ai')));

    testWidgets('defaults on when AI is ready and sends both passes', (
      tester,
    ) async {
      await pumpNew(tester, fakeHealth());
      expect(find.text('Explain findings with the local AI'), findsOneWidget);
      expect(find.byTooltip('coming later'), findsNothing);
      expect(find.byType(SwitchListTile), findsOneWidget);
      expect(aiSwitch(tester).value, isTrue);
      expect(aiSwitch(tester).onChanged, isNotNull);
      expect(
        find.text(
          'The local AI checks the results after the scan, on this PC.',
        ),
        findsOneWidget,
      );
      final body = await startAndRead(tester);
      expect(body['ai'], {'triage': true, 'review': true});
    });

    testWidgets('switched off, the scan is created without AI', (tester) async {
      await pumpNew(tester, fakeHealth());
      await tester.ensureVisible(find.byKey(const Key('new-scan-ai')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('new-scan-ai')));
      await tester.pump();
      expect(aiSwitch(tester).value, isFalse);
      final body = await startAndRead(tester);
      expect(body['ai'], {'triage': false, 'review': false});
    });

    testWidgets('off and disabled with the reason when AI is not ready', (
      tester,
    ) async {
      await pumpNew(tester, fakeHealth(aiReady: false, aiReason: 'low_memory'));
      expect(aiSwitch(tester).onChanged, isNull);
      expect(aiSwitch(tester).value, isFalse);
      expect(find.text(aiReasonCopy('low_memory')), findsOneWidget);
      final body = await startAndRead(tester);
      expect(body['ai'], {'triage': false, 'review': false});
    });
  });
}
