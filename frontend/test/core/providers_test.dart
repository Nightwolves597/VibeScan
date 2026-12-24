import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/providers.dart';

import '../support/fakes.dart';

final Uri testBase = Uri.parse('http://127.0.0.1:8000');

http.Response json(Object body, [int status = 200]) {
  return http.Response(
    jsonEncode(body),
    status,
    headers: {'content-type': 'application/json'},
  );
}

http.Response jsonText(String text) {
  return http.Response(
    text,
    200,
    headers: {'content-type': 'application/json'},
  );
}

/// A container whose intervals are milliseconds and whose failed providers do
/// not auto-retry, so an API error is observable instead of being re-run.
ProviderContainer makeContainer(MockClient mock) {
  const poll = Duration(milliseconds: 10);
  const refresh = Duration(milliseconds: 20);
  final api = ApiClient(base: testBase, inner: mock);
  final overrides = [
    apiClientProvider.overrideWithValue(api),
    scanPollIntervalProvider.overrideWithValue(poll),
    healthRefreshIntervalProvider.overrideWithValue(refresh),
    scansRefreshIntervalProvider.overrideWithValue(refresh),
  ];
  final container = ProviderContainer(
    overrides: overrides,
    retry: (_, _) => null,
  );
  addTearDown(container.dispose);
  return container;
}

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

const notFoundJson = {
  'error': {'code': 'not_found', 'message': 'No such scan.', 'hint': ''},
};

const emptyPageText = '{"total": 0, "items": []}';

void main() {
  group('healthProvider', () {
    test('re-fetches on its interval while listened', () async {
      var calls = 0;
      final mock = MockClient((_) async {
        calls++;
        return json(healthJson);
      });
      final container = makeContainer(mock);
      final sub = container.listen(healthProvider, (_, _) {});
      addTearDown(sub.close);
      final first = await container.read(healthProvider.future);
      expect(first.bandit.version, '1.9.4');
      await Future<void>.delayed(const Duration(milliseconds: 90));
      expect(calls, greaterThanOrEqualTo(3));
    });
  });

  group('scanProvider', () {
    test('polls on its interval and stops once the scan is done', () async {
      var calls = 0;
      final mock = MockClient((req) async {
        calls++;
        expect(req.url.path, '/api/scans/abc');
        return json(scanJson(status: calls < 3 ? 'running' : 'done'));
      });
      final container = makeContainer(mock);
      final sub = container.listen(scanProvider('abc'), (_, _) {});
      addTearDown(sub.close);
      final first = await container.read(scanProvider('abc').future);
      expect(first.status, 'running');
      await Future<void>.delayed(const Duration(milliseconds: 120));
      expect(calls, 3, reason: 'polling must stop after the scan is done');
      expect(container.read(scanProvider('abc')).value?.status, 'done');
    });

    test('survives one transport error and stops after done', () async {
      var calls = 0;
      final mock = MockClient((_) async {
        calls++;
        if (calls == 2) throw http.ClientException('Connection reset');
        return json(scanJson(status: calls < 4 ? 'running' : 'done'));
      });
      final container = makeContainer(mock);
      final sub = container.listen(scanProvider('abc'), (_, _) {});
      addTearDown(sub.close);
      await container.read(scanProvider('abc').future);
      await Future<void>.delayed(const Duration(milliseconds: 150));
      final state = container.read(scanProvider('abc'));
      expect(state.hasError, isFalse, reason: 'transient error');
      expect(state.value?.status, 'done');
      expect(calls, 4);
    });

    test('surfaces a real API error (deleted scan)', () async {
      final mock = MockClient((_) async => json(notFoundJson, 404));
      final container = makeContainer(mock);
      final sub = container.listen(scanProvider('gone'), (_, _) {});
      addTearDown(sub.close);
      await expectLater(
        container.read(scanProvider('gone').future),
        throwsA(isA<ApiException>()),
      );
    });
  });

  group('scansProvider', () {
    test('refreshes while a scan is active', () async {
      var calls = 0;
      final items = [scanJson()];
      final mock = MockClient((_) async {
        calls++;
        return json({'items': items});
      });
      final container = makeContainer(mock);
      final sub = container.listen(scansProvider, (_, _) {});
      addTearDown(sub.close);
      await container.read(scansProvider.future);
      await Future<void>.delayed(const Duration(milliseconds: 70));
      expect(calls, greaterThanOrEqualTo(2));
    });
  });

  group('findings providers', () {
    test('FindingsFilters and FindingsKey have value equality', () {
      const a = FindingsFilters(severity: 'high', offset: 50);
      const b = FindingsFilters(severity: 'high', offset: 50);
      expect(a, equals(b));
      expect(a.hashCode, b.hashCode);
      expect(a.copyWith(q: 'sql'), isNot(equals(b)));
      final FindingsKey k1 = (scanId: 'abc', filters: a);
      final FindingsKey k2 = (scanId: 'abc', filters: b);
      expect(k1, equals(k2));
      expect(const FindingsFilters().hasAny, isFalse);
      expect(a.hasAny, isTrue);
    });

    test('findingsProvider forwards filters as query parameters', () async {
      late final http.Request seen;
      final mock = MockClient((req) async {
        seen = req;
        return jsonText(emptyPageText);
      });
      final container = makeContainer(mock);
      const filters = FindingsFilters(
        severity: 'high',
        category: 'jwt',
        offset: 50,
        q: 'token',
      );
      final key = (scanId: 'abc', filters: filters);
      final page = await container.read(findingsProvider(key).future);
      expect(page.total, 0);
      const expected = {
        'offset': '50',
        'limit': '50',
        'sort': 'severity',
        'severity': 'high',
        'category': 'jwt',
        'q': 'token',
      };
      expect(seen.url.queryParameters, expected);
    });
  });
}
