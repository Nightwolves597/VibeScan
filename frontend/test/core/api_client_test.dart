import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/api_client.dart';

import '../support/fakes.dart' show projectJson;

final Uri testBase = Uri.parse('http://127.0.0.1:8000');

const healthJson = {
  'status': 'ok',
  'db': true,
  'schema_ok': true,
  'data_dir': '/d',
  'ollama': {
    'reachable': true,
    'version': '0.40.5',
    'model': 'qwen2.5-coder:7b',
    'tok_s': 9.5,
    'cpu_only': true,
  },
  'semgrep': {'available': false, 'version': null, 'reason': 'not installed'},
  'bandit': {'available': true, 'version': '1.9.4'},
};

const uploadJson = {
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

const findingJson = {
  'id': 7,
  'scan_id': 'abc',
  'category': 'injection',
  'title': 't',
  'severity': 'high',
  'confidence': 'high',
  'snippet': '',
  'context': <Object>[],
  'evidence': <String, Object?>{},
  'remediation': '',
  'source_tool': 'bandit',
  'rule_id': 'B608',
  'status': 'false_positive',
  'note': 'test code',
};

Map<String, Object?> scanJson({String status = 'running'}) {
  final done = status == 'done';
  return {
    'id': 'abc',
    'upload_id': 'upl1',
    'display_name': 'app.zip',
    'mode': 'full',
    'categories': <Object>[],
    'status': status,
    'phase': done ? 'done' : 'bandit',
    'progress_pct': done ? 100 : 50,
    'created_at': '2026-10-16T12:00:00Z',
    'started_at': null,
    'finished_at': null,
    'error': null,
    'summary': null,
    'coverage': null,
    'events': <Object>[],
  };
}

http.Response json(Object body, [int status = 200]) {
  return http.Response(
    jsonEncode(body),
    status,
    headers: {'content-type': 'application/json'},
  );
}

ApiClient clientWith(Future<http.Response> Function(http.Request) handler) {
  return ApiClient(base: testBase, inner: MockClient(handler));
}

Future<ApiException> failure(Future<Object?> call) async {
  try {
    await call;
  } on ApiException catch (e) {
    return e;
  }
  fail('expected an ApiException');
}

void main() {
  test('sends X-VibeScan and Accept headers to the base origin', () async {
    late final http.Request seen;
    final api = clientWith((req) async {
      seen = req;
      return json(healthJson);
    });
    final health = await api.health();
    expect(seen.headers['X-VibeScan'], '1');
    expect(seen.headers['Accept'], 'application/json');
    expect(seen.url.toString(), 'http://127.0.0.1:8000/api/health');
    expect(health.ollama.model, 'qwen2.5-coder:7b');
  });

  test('error envelope becomes ApiException with code and hint', () async {
    final body = {
      'error': {
        'code': 'not_found',
        'message': 'No such scan.',
        'hint': 'Go back to the dashboard.',
      },
    };
    final api = clientWith((_) async => json(body, 404));
    final e = await failure(api.scan('nope'));
    expect(e.status, 404);
    expect(e.code, 'not_found');
    expect(e.message, 'No such scan.');
    expect(e.hint, 'Go back to the dashboard.');
    expect(e.display, 'No such scan. Go back to the dashboard.');
  });

  test('error status without an envelope becomes http_<status>', () async {
    final api = clientWith((_) async => http.Response('Bad Gateway', 502));
    final e = await failure(api.scans());
    expect(e.status, 502);
    expect(e.code, 'http_502');
    expect(e.display, isNotEmpty);
  });

  test('non-JSON body becomes bad_response (SPA fallback HTML)', () async {
    final api = clientWith((_) async {
      return http.Response(
        '<!DOCTYPE html><html></html>',
        200,
        headers: {'content-type': 'text/html'},
      );
    });
    final e = await failure(api.settings());
    expect(e.code, 'bad_response');
  });

  test('JSON array body becomes bad_response', () async {
    final api = clientWith((_) async => json(<Object>[]));
    final e = await failure(api.scan('abc'));
    expect(e.code, 'bad_response');
  });

  test('transport failure becomes network_error', () async {
    final api = clientWith((_) async {
      throw http.ClientException('Connection refused');
    });
    final e = await failure(api.health());
    expect(e.code, 'network_error');
    expect(e.status, 0);
  });

  test('upload posts multipart/form-data with field "file"', () async {
    late final http.Request seen;
    final api = clientWith((req) async {
      seen = req;
      return json(uploadJson, 201);
    });
    final bytes = Uint8List.fromList([80, 75, 3, 4]);
    final result = await api.upload('app.zip', bytes);
    expect(seen.method, 'POST');
    expect(seen.url.path, '/api/uploads');
    expect(seen.headers['X-VibeScan'], '1');
    expect(
      seen.headers['content-type'],
      startsWith('multipart/form-data; boundary='),
    );
    final body = utf8.decode(seen.bodyBytes, allowMalformed: true);
    expect(body, contains('name="file"'));
    expect(body, contains('filename="app.zip"'));
    expect(result.uploadId, 'upl1');
  });

  test('createScan posts the ScanCreateIn JSON, returns scan_id', () async {
    late final http.Request seen;
    final api = clientWith((req) async {
      seen = req;
      return json({'scan_id': 'scan123'}, 202);
    });
    final id = await api.createScan(
      uploadId: 'upl1',
      mode: 'targeted',
      categories: ['jwt'],
      aiTriage: true,
    );
    expect(id, 'scan123');
    expect(seen.method, 'POST');
    expect(seen.headers['content-type'], startsWith('application/json'));
    final expected = {
      'upload_id': 'upl1',
      'mode': 'targeted',
      'categories': ['jwt'],
      'ai': {'triage': true, 'review': false},
    };
    expect(jsonDecode(seen.body), expected);
  });

  test('createScan adds project_id only when a project is given', () async {
    final bodies = <Object?>[];
    final api = clientWith((req) async {
      bodies.add(jsonDecode(req.body));
      return json({'scan_id': 'scan123'}, 202);
    });
    await api.createScan(uploadId: 'upl1', mode: 'full', projectId: 'p2');
    await api.createScan(uploadId: 'upl1', mode: 'full');
    expect(bodies[0], containsPair('project_id', 'p2'));
    expect(bodies[1], isNot(contains('project_id')));
  });

  test('findings builds the query string and omits empty filters', () async {
    late final http.Request seen;
    final api = clientWith((req) async {
      seen = req;
      return json({'total': 0, 'items': <Object>[]});
    });
    await api.findings('abc', offset: 50, severity: 'high', q: 'sql');
    expect(seen.url.path, '/api/scans/abc/findings');
    final expected = {
      'offset': '50',
      'limit': '50',
      'sort': 'severity',
      'severity': 'high',
      'q': 'sql',
    };
    expect(seen.url.queryParameters, expected);
  });

  test('updateFinding PATCHes; cancel and delete hit their routes', () async {
    final seen = <String>[];
    final api = clientWith((req) async {
      seen.add('${req.method} ${req.url.path} ${req.body}');
      if (req.method == 'DELETE') return http.Response('', 204);
      if (req.url.path.endsWith('/cancel')) {
        return json({'status': 'cancelling'}, 202);
      }
      return json(findingJson);
    });
    final f = await api.updateFinding(7, status: 'fixed');
    expect(f.id, 7);
    await api.cancelScan('abc');
    await api.deleteScan('abc');
    expect(seen[0], 'PATCH /api/findings/7 {"status":"fixed"}');
    expect(seen[1], startsWith('POST /api/scans/abc/cancel'));
    expect(seen[2], 'DELETE /api/scans/abc ');
  });

  test('scan and scans parse typed models', () async {
    final api = clientWith((req) async {
      if (req.url.path == '/api/scans') {
        return json({
          'items': [scanJson(status: 'done')],
        });
      }
      return json(scanJson());
    });
    final one = await api.scan('abc');
    expect(one.status, 'running');
    expect(one.progressPct, 50);
    final all = await api.scans();
    expect(all, hasLength(1));
    expect(all.single.status, 'done');
    expect(all.single.progressPct, 100);
  });

  test('incomplete summary arrives with a null grade', () async {
    final body = scanJson(status: 'done');
    body['summary'] = {
      'risk': 0,
      'grade': null,
      'incomplete': true,
      'by_severity': <String, Object?>{},
      'by_category': <String, Object?>{},
      'total': 0,
      'top': <Object>[],
      'scanner_errors': <Object>[],
    };
    final api = clientWith((_) async => json(body));
    final scan = await api.scan('abc');
    expect(scan.summary?.grade, isNull);
    expect(scan.summary?.isIncomplete, isTrue);
  });

  test('ids with slashes and dots are percent-encoded into the path', () async {
    final seen = <String>[];
    final api = clientWith((req) async {
      final target = req.url.toString().substring(testBase.origin.length);
      seen.add('${req.method} $target');
      if (req.url.path.endsWith('/findings')) {
        return json({'total': 0, 'items': <Object>[]});
      }
      if (req.url.path.contains('/api/findings/')) return json(findingJson);
      return json(scanJson());
    });
    const evil = '../x/y';
    await api.scan(evil);
    await api.cancelScan(evil);
    await api.deleteScan(evil);
    await api.findings(evil);
    for (final line in seen) {
      expect(line, contains('..%2Fx%2Fy'));
      expect(line, isNot(contains('/x/y')));
    }
    expect(seen, hasLength(4));
    expect(seen[0], 'GET /api/scans/..%2Fx%2Fy');
    expect(seen[1], 'POST /api/scans/..%2Fx%2Fy/cancel');
    expect(seen[2], 'DELETE /api/scans/..%2Fx%2Fy');
    expect(seen[3], startsWith('GET /api/scans/..%2Fx%2Fy/findings?'));
  });

  test('dot-segment and empty ids are rejected, not rewritten', () async {
    final api = clientWith((_) async => fail('no request expected'));
    for (final id in ['.', '..', '']) {
      final e = await failure(api.scan(id));
      expect(e.code, 'invalid_id');
    }
  });

  test('projects GETs /api/projects and parses ProjectOut', () async {
    late final http.Request seen;
    final api = clientWith((req) async {
      seen = req;
      return json({
        'items': [
          projectJson(grades: [null, 'D', 'B']),
        ],
      });
    });
    final items = await api.projects();
    expect(seen.method, 'GET');
    expect(seen.url.toString(), 'http://127.0.0.1:8000/api/projects');
    expect(seen.headers['X-VibeScan'], '1');
    final p = items.single;
    expect(p.id, 'p1');
    expect(p.grades, [null, 'D', 'B']);
    expect(p.lastScannedAt, DateTime.utc(2026, 10, 16, 12));
    expect(p.lastScannedAt!.isUtc, isTrue);
  });

  test('statsOverview GETs /api/stats/overview and parses it', () async {
    late final http.Request seen;
    final api = clientWith((req) async {
      seen = req;
      return json({
        'has_scans': true,
        'open_by_severity': {'critical': 1},
        'fixed_last_7_days': 2,
        'top_rules': [
          {'rule_id': 'B608', 'scanner': 'bandit', 'count': 3, 'title': 'SQL'},
        ],
        'projects': {'count': 2, 'best_grade': 'B', 'worst_grade': null},
      });
    });
    final stats = await api.statsOverview();
    expect(seen.method, 'GET');
    expect(seen.url.toString(), 'http://127.0.0.1:8000/api/stats/overview');
    expect(seen.headers['X-VibeScan'], '1');
    expect(stats.hasScans, isTrue);
    expect(stats.openBySeverity, {'critical': 1});
    expect(stats.fixedLast7Days, 2);
    final rule = stats.topRules.single;
    expect(rule.ruleId, 'B608');
    expect(rule.scanner, 'bandit');
    expect(rule.count, 3);
    expect(rule.title, 'SQL');
    expect(stats.projectCount, 2);
    expect(stats.bestGrade, 'B');
    expect(stats.worstGrade, isNull);
  });

  test('statsOverview tolerates a missing body: nothing scanned yet', () async {
    final api = clientWith((_) async => json(<String, Object?>{}));
    final stats = await api.statsOverview();
    expect(stats.hasScans, isFalse);
    expect(stats.openBySeverity, isEmpty);
    expect(stats.topRules, isEmpty);
    expect(stats.projectCount, 0);
    expect(stats.bestGrade, isNull);
  });

  test('project GETs /api/projects/{id} and parses the scans', () async {
    late final http.Request seen;
    final api = clientWith((req) async {
      seen = req;
      return json({
        ...projectJson(id: 'p 1'),
        'scans': [
          {...scanJson(status: 'done'), 'id': 's2'},
          {...scanJson(), 'id': 's1'},
        ],
      });
    });
    final detail = await api.project('p 1');
    expect(seen.method, 'GET');
    expect(seen.url.path, '/api/projects/p%201');
    expect(seen.headers['X-VibeScan'], '1');
    expect(detail.project.id, 'p 1');
    expect(detail.project.name, 'flask-vibe');
    expect(detail.scans.map((s) => s.id), ['s2', 's1']);
  });

  test('renameProject PATCHes the name as JSON', () async {
    late final http.Request seen;
    final api = clientWith((req) async {
      seen = req;
      return json(projectJson(name: 'Shop'));
    });
    final p = await api.renameProject('p1', 'Shop');
    expect(seen.method, 'PATCH');
    expect(seen.url.path, '/api/projects/p1');
    expect(seen.headers['X-VibeScan'], '1');
    expect(seen.headers['Content-Type'], startsWith('application/json'));
    expect(jsonDecode(seen.body), {'name': 'Shop'});
    expect(p.name, 'Shop');
  });

  test('mergeProject POSTs {from} to the target project', () async {
    late final http.Request seen;
    final api = clientWith((req) async {
      seen = req;
      return json(projectJson(id: 'p2', name: 'target'));
    });
    final p = await api.mergeProject('p2', from: 'p1');
    expect(seen.method, 'POST');
    expect(seen.url.path, '/api/projects/p2/merge');
    expect(seen.headers['X-VibeScan'], '1');
    expect(seen.headers['Content-Type'], startsWith('application/json'));
    expect(jsonDecode(seen.body), {'from': 'p1'});
    expect(p.id, 'p2');
  });

  test('project ids go through the segment guard', () async {
    final api = clientWith((_) async => fail('no request expected'));
    final e = await failure(api.project('..'));
    expect(e.code, 'invalid_id');
    expect((await failure(api.renameProject('.', 'x'))).code, 'invalid_id');
    expect(
      (await failure(api.mergeProject('', from: 'p1'))).code,
      'invalid_id',
    );
  });
}
