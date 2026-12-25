import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/attack/attack_page.dart';

import '../support/harness.dart';

http.Response j(Object body, [int status = 200]) => http.Response(
  jsonEncode(body),
  status,
  headers: {'content-type': 'application/json'},
);

final Map<String, Object?> doneRun = {
  'id': 'r1',
  'target': 'http://localhost:3000/',
  'status': 'done',
  'grade': 'F',
  'progress': 1.0,
  'requests': 140,
  'counts': {'critical': 1, 'high': 1, 'medium': 0, 'low': 0, 'info': 0},
  'notes': ['This looks like a Vite dev server.'],
  'pages': [
    {'path': '/', 'status': 200, 'type': 'text/html'},
  ],
  'endpoints': [
    {'path': '/api/users', 'status': 200, 'type': 'application/json'},
  ],
  'phases': [
    {'id': 'connect', 'label': 'Connecting to your app'},
  ],
  'findings': [
    {
      'check': 'sqli',
      'title': 'SQL injection',
      'severity': 'critical',
      'url': "/item?id=1'",
      'evidence': 'sqlite3.OperationalError',
      'detail': 'Quote breaks the query.',
      'fix': 'Use parameters.',
      'owasp': 'A03 Injection',
      'confidence': 'high',
    },
    {
      'check': 'xss-reflected',
      'title': 'Reflected cross-site scripting (XSS)',
      'severity': 'high',
      'url': '/search?q=x',
      'evidence': '<b>',
      'detail': 'Raw HTML.',
      'fix': 'Escape output.',
      'owasp': 'A03 Injection',
      'confidence': 'high',
    },
  ],
};

void main() {
  testWidgets(
    'one tap on a detected app starts the attack; manual entry needs the box',
    (tester) async {
      final log = <http.Request>[];
      final api = apiWith(
        MockClient((req) async {
          log.add(req);
          if (req.url.path == '/api/attack/targets') {
            return j({
              'items': [
                {
                  'port': 5173,
                  'process': 'node.exe',
                  'url': 'http://localhost:5173',
                  'own': null,
                  'is_web': true,
                  'title': 'My Shop',
                  'framework': 'vite',
                  'framework_name': 'Vite',
                },
                {
                  'port': 8000,
                  'process': 'python.exe',
                  'url': 'http://localhost:8000',
                  'own': 'VibeScan',
                },
              ],
            });
          }
          if (req.url.path == '/api/attack' && req.method == 'GET') {
            return j({
              'items': [doneRun],
            });
          }
          if (req.url.path == '/api/attack' && req.method == 'POST') {
            return j({'id': 'r2', 'status': 'running'}, 202);
          }
          return j(doneRun);
        }),
      );
      final router = await pumpRouted(
        tester,
        initial: '/attack',
        routes: [
          GoRoute(path: '/attack', builder: (_, _) => const AttackPage()),
          GoRoute(
            path: '/attack/:id',
            builder: (_, s) => Text('run ${s.pathParameters['id']}'),
          ),
        ],
        overrides: [apiClientProvider.overrideWithValue(api)],
        height: 2600,
      );
      await tester.pump();
      // The detected app shows as a one-click card; VibeScan itself is hidden.
      expect(find.byKey(const Key('attack-scan-5173')), findsOneWidget);
      expect(find.text('My Shop'), findsOneWidget);
      expect(find.byKey(const Key('attack-scan-8000')), findsNothing);
      expect(
        find.text('http://localhost:3000/'),
        findsOneWidget,
      ); // history row

      // Picking the detected app is the consent: it starts right away.
      await tester.tap(find.byKey(const Key('attack-scan-5173')));
      await tester.pumpAndSettle();
      final post = log.lastWhere((r) => r.method == 'POST');
      expect(jsonDecode(post.body), {
        'url': 'http://localhost:5173',
        'confirm_own_app': true,
        'test_user': '',
        'test_password': '',
      });
      expect(locationOf(router), '/attack/r2');
    },
  );

  testWidgets('manual address needs the confirmation box before it starts', (
    tester,
  ) async {
    final log = <http.Request>[];
    final api = apiWith(
      MockClient((req) async {
        log.add(req);
        if (req.url.path == '/api/attack/targets') {
          return j({'items': <Object?>[]});
        }
        if (req.url.path == '/api/attack' && req.method == 'GET') {
          return j({'items': <Object?>[]});
        }
        if (req.url.path == '/api/attack' && req.method == 'POST') {
          return j({'id': 'r9', 'status': 'running'}, 202);
        }
        return j(doneRun);
      }),
    );
    final router = await pumpRouted(
      tester,
      initial: '/attack',
      routes: [
        GoRoute(path: '/attack', builder: (_, _) => const AttackPage()),
        GoRoute(
          path: '/attack/:id',
          builder: (_, s) => Text('run ${s.pathParameters['id']}'),
        ),
      ],
      overrides: [apiClientProvider.overrideWithValue(api)],
      height: 2600,
    );
    await tester.pump();

    await tester.tap(find.byKey(const Key('attack-manual-toggle')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('attack-url')),
      'http://localhost:4000',
    );
    await tester.tap(find.byKey(const Key('attack-start')));
    await tester.pump();
    expect(find.textContaining('confirm this is your own app'), findsOneWidget);
    expect(log.where((r) => r.method == 'POST'), isEmpty);

    await tester.tap(find.byKey(const Key('attack-confirm')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('attack-start')));
    await tester.pumpAndSettle();
    final post = log.lastWhere((r) => r.method == 'POST');
    expect((jsonDecode(post.body) as Map)['url'], 'http://localhost:4000');
    expect(locationOf(router), '/attack/r9');
  });

  testWidgets(
    'a finished attack shows the grade, notes and findings with fixes',
    (tester) async {
      final api = apiWith(MockClient((req) async => j(doneRun)));
      await pumpRouted(
        tester,
        initial: '/attack/r1',
        routes: [
          GoRoute(
            path: '/attack/:id',
            builder: (_, s) => AttackRunPage(runId: s.pathParameters['id']!),
          ),
          GoRoute(path: '/attack', builder: (_, _) => const Text('list')),
        ],
        overrides: [apiClientProvider.overrideWithValue(api)],
        height: 2600,
      );
      await tester.pump();
      expect(find.text('F'), findsOneWidget);
      expect(find.textContaining('Critical: fix these'), findsOneWidget);
      expect(find.text('This looks like a Vite dev server.'), findsOneWidget);
      expect(find.text('SQL injection'), findsOneWidget);
      expect(
        find.text('Use parameters.'),
        findsOneWidget,
      ); // open by default (3 or fewer findings)
      expect(
        find.textContaining('API endpoints called without logging in'),
        findsOneWidget,
      );
      await tester.pumpWidget(const SizedBox());
    },
  );
}
