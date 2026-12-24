import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/models.dart';

import '../support/fakes.dart';
import '../support/harness.dart' show apiWith, recordingClient;

Finding _finding(Map<String, Object?> extra) {
  return Finding.fromJson({
    'id': 1,
    'scan_id': 's',
    'title': 't',
    'severity': 'high',
    'category': 'exposure',
    'status': 'open',
    ...extra,
  });
}

Object? _respond(http.Request req) {
  if (req.method == 'POST') return {'scan_id': 's9'};
  return {
    'kind': 'email',
    'text_version': 'email-v1',
    'explanation': null,
    'statement': 'I own these domains or I am authorised to check them.',
    'public_text': null,
  };
}

void main() {
  test('old scan JSON is a code scan; kind fields are read', () {
    final base = <String, Object?>{
      'id': 's1',
      'mode': 'full',
      'status': 'done',
      'phase': 'done',
      'progress_pct': 100,
      'categories': <Object?>[],
      'events': <Object?>[],
    };
    final old = ScanSummary.fromJson(base);
    expect(old.kind, 'code');
    expect(old.isCode, isTrue);
    expect(old.target, isNull);
    final net = ScanSummary.fromJson({
      ...base,
      'kind': 'network',
      'mode': 'network',
      'target': {'label': 'nas.local'},
      'network': {'open_ports': 3},
    });
    expect(net.isCode, isFalse);
    expect(net.target!['label'], 'nas.local');
    expect(net.network!['open_ports'], 3);
    expect(net.email, isNull);
  });

  test('a summary keeps its whole map for the keys a kind adds', () {
    const counts = {'open_ports': 2};
    final s = RiskSummary.fromJson({'risk': 1, 'network': counts});
    expect(s.raw['network'], counts);
    expect(fakeSummary().raw, isEmpty);
  });

  test('findingLocation: file:line, then evidence.location, then no file', () {
    final code = _finding({'file': 'app.py', 'line_start': 12});
    expect(findingLocation(code), 'app.py:12');
    expect(findingLocation(_finding({'file': 'compose.yml'})), 'compose.yml');
    const where = {'location': 'nas.local:6379'};
    expect(findingLocation(_finding({'evidence': where})), 'nas.local:6379');
    expect(findingLocation(_finding({})), 'no file');
  });

  test('egress events and the network setting', () {
    final event = ScanEvent.fromJson(const {
      'phase': 'net_ports',
      'level': 'info',
      'message': 'm',
      'type': 'egress',
      'file': '10.0.0.5:22',
    });
    expect(event.isEgress, isTrue);
    expect(ScanEvent.fromJson(const {'message': 'm'}).isEgress, isFalse);
    final unset = AppSettings.fromJson(const <String, Object?>{});
    expect(unset.networkEnabled, isTrue);
    final off = AppSettings.fromJson({'network_enabled': false});
    expect(off.networkEnabled, isFalse);
  });

  test('createKindScan posts the body; attestationText reads it', () async {
    final log = <http.Request>[];
    final api = apiWith(recordingClient(log, _respond));
    const body = <String, Object?>{
      'kind': 'email',
      'target': {
        'domains': ['shop.dev'],
      },
    };
    expect(await api.createKindScan(body), 's9');
    expect(jsonDecode(log.first.body), body);
    final text = await api.attestationText('email');
    expect((text.textVersion, text.explanation), ('email-v1', null));
    expect(text.statement, startsWith('I own these domains'));
    expect(log.last.url.path, '/api/attestations/email');
  });
}
