import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/machine/local_ai_panel.dart';

import '../support/harness.dart';

Map<String, Object?> _row(
  String id,
  String name, {
  bool installed = true,
  bool running = false,
  String use = 'no',
  String note = '',
  int? port,
  int models = 0,
}) => {
  'id': id,
  'name': name,
  'installed': installed,
  'running': running,
  'version': null,
  'location': null,
  'port': port,
  'models': [
    for (var i = 1; i <= models; i++)
      {'name': '$id-model-$i', 'size_bytes': 4700000000},
  ],
  'model_count': models,
  'size_bytes': models * 4700000000,
  'use': use,
  'note': note,
};

http.Response _json(Object doc, [int status = 200]) => http.Response(
  jsonEncode(doc),
  status,
  headers: {'content-type': 'application/json'},
);

Future<void> _pump(WidgetTester tester, MockClient client) async {
  await pumpHost(
    tester,
    const SingleChildScrollView(child: LocalAiPanel()),
    overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
    height: 1600,
  );
  await tester.pump();
}

void main() {
  testWidgets('lists what was found and whether VibeScan can use it', (
    tester,
  ) async {
    await _pump(
      tester,
      MockClient(
        (_) async => _json({
          'complete': true,
          'items': [
            _row(
              'ollama',
              'Ollama',
              running: true,
              use: 'ready',
              port: 11434,
              note: 'VibeScan uses this one.',
              models: 1,
            ),
            _row('lmstudio', 'LM Studio', models: 6),
            _row('huggingface', 'Hugging Face downloads', installed: false),
          ],
        }),
      ),
    );
    expect(find.text('Running'), findsOneWidget);
    expect(find.text('Works with VibeScan'), findsOneWidget);
    expect(find.text('Installed, not running'), findsOneWidget);
    expect(find.text('Files only'), findsOneWidget);
    expect(find.text('Port 11434  ·  1 model  ·  4.7 GB'), findsOneWidget);
    expect(find.text('lmstudio-model-5'), findsNothing);
    await tester.tap(find.text('Show all 6 models'));
    await tester.pump();
    expect(find.text('lmstudio-model-6'), findsOneWidget);
  });

  testWidgets('says so when nothing is found, and can search again', (
    tester,
  ) async {
    final urls = <Uri>[];
    await _pump(
      tester,
      MockClient((req) async {
        urls.add(req.url);
        return _json({
          'complete': true,
          'items': urls.length == 1 ? [] : [_row('jan', 'Jan')],
        });
      }),
    );
    expect(find.textContaining('No local AI was found'), findsOneWidget);
    await tester.tap(find.byKey(const Key('local-ai-search')));
    await tester.pumpAndSettle();
    expect(urls.last.queryParameters, {'refresh': 'true'});
    expect(find.text('Jan'), findsOneWidget);
  });

  testWidgets('a failed search is not shown as nothing found', (tester) async {
    await _pump(
      tester,
      MockClient((_) async => _json({'message': 'broken'}, 500)),
    );
    expect(find.textContaining('did not finish'), findsOneWidget);
    expect(find.textContaining('No local AI was found'), findsNothing);
  });
}
