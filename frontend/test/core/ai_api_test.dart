import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/ai_api.dart';

import '../support/harness.dart';

void main() {
  test('AI calls hit the contract routes with JSON bodies', () async {
    final log = <http.Request>[];
    final api = apiWith(
      recordingClient(
        log,
        (req) => switch (req.url.path) {
          '/api/scans/a%20b/ai-rerun' => {
            'scan_id': 'a b',
            'ai_run_id': 5,
            'state': 'queued',
          },
          '/api/scans/abc/findings' => {'total': 3, 'items': <Object>[]},
          '/api/findings/7/ai/calls' => {'items': <Object>[]},
          _ => {'status': 'cancelling'},
        },
      ),
    );
    expect(await api.aiRerun('a b'), 5);
    expect(jsonDecode(log.last.body), {
      'triage': true,
      'review': true,
      'force': false,
    });
    await api.aiCancel('abc');
    expect(log.last.method, 'POST');
    expect(log.last.url.path, '/api/scans/abc/ai-cancel');
    expect(log.last.body, '{}');
    expect(await api.ruleCount('abc', 'B608'), 3);
    expect(log.last.url.queryParameters, {'rule': 'B608', 'limit': '1'});
    expect(await api.findingAiCalls(7), isEmpty);
    expect(log.every((r) => r.headers['X-VibeScan'] == '1'), isTrue);
  });
}
