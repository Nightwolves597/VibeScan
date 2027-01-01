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
  String? server,
  bool usable = false,
}) => {
  'id': id,
  'name': name,
  'installed': installed,
  'running': running,
  'version': null,
  'location': null,
  'port': port,
  'server': server,
  'models': [
    for (var i = 1; i <= models; i++)
      {'name': '$id-model-$i', 'size_bytes': 4700000000, 'usable': usable},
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

Future<void> _pump(
  WidgetTester tester,
  MockClient client, {
  List<(String, String?)>? used,
}) async {
  await pumpHost(
    tester,
    SingleChildScrollView(
      child: LocalAiPanel(
        activeModel: 'jan-model-1',
        activeServer: 'http://127.0.0.1:1337',
        busy: false,
        onUse: (model, server) => used?.add((model, server)),
      ),
    ),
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

  testWidgets('any model of a running app can be picked', (tester) async {
    final used = <(String, String?)>[];
    await _pump(
      tester,
      MockClient(
        (_) async => _json({
          'complete': true,
          'items': [
            _row('ollama', 'Ollama', running: true, models: 1, usable: true),
            _row(
              'jan',
              'Jan',
              running: true,
              models: 2,
              usable: true,
              server: 'http://127.0.0.1:1337',
            ),
            _row('gpt4all', 'GPT4All', models: 1),
          ],
        }),
      ),
      used: used,
    );
    expect(find.text('Use'), findsNWidgets(2));
    expect(find.text('In use'), findsOneWidget);
    await tester.tap(find.byKey(const Key('use-ollama-ollama-model-1')));
    await tester.tap(
      find.byKey(const Key('use-http://127.0.0.1:1337-jan-model-2')),
    );
    expect(used, [
      ('ollama-model-1', null),
      ('jan-model-2', 'http://127.0.0.1:1337'),
    ]);
  });

  testWidgets('another AI can be added by its address', (tester) async {
    final used = <(String, String?)>[];
    var answers = false;
    final bodies = <Object?>[];
    await _pump(
      tester,
      MockClient((req) async {
        if (req.method == 'GET') return _json({'complete': true, 'items': []});
        bodies.add(jsonDecode(req.body));
        return answers
            ? _json({
                'server': 'http://127.0.0.1:7777',
                'name': 'Another AI server',
                'models': [
                  {'name': 'my-own-model'},
                ],
              })
            : _json({
                'error': {
                  'code': 'no_answer',
                  'message': 'No AI answered at http://127.0.0.1:7777.',
                  'hint': 'Start it.',
                },
              }, 409);
      }),
      used: used,
    );
    await tester.enterText(
      find.byKey(const Key('ai-address')),
      '127.0.0.1:7777',
    );
    await tester.tap(find.byKey(const Key('ai-address-check')));
    await tester.pumpAndSettle();
    expect(
      find.text('No AI answered at http://127.0.0.1:7777. Start it.'),
      findsOneWidget,
    );
    answers = true;
    await tester.tap(find.byKey(const Key('ai-address-check')));
    await tester.pumpAndSettle();
    expect(find.textContaining('No AI answered'), findsNothing);
    expect(find.textContaining('will send it your code'), findsOneWidget);
    await tester.tap(find.text('Use'));
    expect(used, [('my-own-model', 'http://127.0.0.1:7777')]);
    expect(bodies.last, {'address': '127.0.0.1:7777'});
  });
}
