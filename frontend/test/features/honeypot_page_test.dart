import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/honeypot/honeypot_detail_page.dart';
import 'package:vibescan_frontend/features/honeypot/honeypot_page.dart';

import '../support/harness.dart';

const Map<String, Object?> pot = {
  'id': 'h1',
  'name': 'Front door',
  'type': 'ssh',
  'type_label': 'SSH login (brute force)',
  'port': 2222,
  'exposure': 'local',
  'response': 'block',
  'keep_passwords': true,
  'running': true,
  'testing': false,
  'error': null,
  'counts': {'events': 2, 'logins': 2, 'attackers': 1, 'brute_force': 1},
};

const Map<String, Object?> listing = {
  'items': [pot],
  'types': [
    {
      'id': 'ssh',
      'label': 'SSH login (brute force)',
      'summary': 'A fake SSH server.',
      'default_port': 2222,
      'options': [
        {
          'id': 'let_in',
          'label': 'Let attackers in?',
          'default': 'never',
          'help': 'Nothing is ever run.',
          'choices': [
            {'value': 'never', 'label': 'Never'},
            {'value': '3', 'label': 'After 3 tries'},
          ],
        },
      ],
    },
    {
      'id': 'custom',
      'label': 'Any port',
      'summary': 'Listens on a port you pick.',
      'default_port': 9999,
      'options': [
        {
          'id': 'greeting',
          'label': 'Greeting',
          'default': '',
          'help': '',
          'choices': <Object?>[],
        },
      ],
    },
  ],
};

Future<GoRouter> open(
  WidgetTester tester,
  List<http.Request> log, {
  String at = '/honeypot',
  double width = 1200,
  Map<String, Object?> detail = const {...pot, 'events': <Object?>[]},
}) => pumpRouted(
  tester,
  initial: at,
  width: width,
  height: 2600,
  routes: [
    GoRoute(path: '/honeypot', builder: (_, _) => const HoneypotPage()),
    GoRoute(
      path: '/honeypot/:id',
      builder: (_, s) => HoneypotDetailPage(id: s.pathParameters['id']!),
    ),
  ],
  overrides: [
    apiClientProvider.overrideWithValue(
      apiWith(
        recordingClient(log, (req) {
          if (req.method == 'DELETE') return null;
          if (req.url.path.endsWith('/website-code')) {
            return {
              'files': [
                {
                  'name': 'honeypot.js',
                  'where': 'New file',
                  'code': 'protect()',
                },
              ],
              'notes': ['Remove what you use.'],
            };
          }
          if (req.url.path == '/api/honeypots' && req.method == 'GET') {
            return listing;
          }
          return req.method == 'POST' ? pot : detail;
        }),
      ),
    ),
  ],
);

Future<void> pick(WidgetTester tester, String key, String label) async {
  await tester.tap(find.byKey(Key(key)));
  await tester.pumpAndSettle();
  await tester.tap(find.text(label).last);
  await tester.pumpAndSettle();
}

Map<String, Object?> lastPost(List<http.Request> log) =>
    jsonDecode(log.lastWhere((r) => r.method == 'POST').body)
        as Map<String, Object?>;

void main() {
  testWidgets('an SSH honeypot starts with the chosen options', (tester) async {
    final log = <http.Request>[];
    final router = await open(tester, log);
    await tester.pump();
    expect(find.text('Front door'), findsOneWidget);
    expect(find.textContaining('1 brute-forcing'), findsOneWidget);

    await pick(tester, 'honeypot-option-ssh-let_in', 'After 3 tries');
    // Response now lives under "More options".
    await tester.tap(find.byKey(const Key('honeypot-advanced-toggle')));
    await tester.pumpAndSettle();
    await pick(tester, 'honeypot-response', 'Block them for an hour');
    await pick(
      tester,
      'honeypot-exposure',
      'Other devices too (catches real attackers)',
    );
    await tester.tap(find.byKey(const Key('honeypot-start')));
    await tester.pump();
    expect(find.textContaining('Tick the box to let'), findsOneWidget);
    expect(log.where((r) => r.method == 'POST'), isEmpty);

    await tester.tap(find.byKey(const Key('honeypot-confirm')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('honeypot-start')));
    await tester.pumpAndSettle();
    expect(lastPost(log), {
      'type': 'ssh',
      'name': '',
      'port': 2222,
      'exposure': 'network',
      'confirm_exposed': true,
      'response': 'block',
      'alert_after': 5,
      'keep_passwords': true,
      'autostart': false,
      'options': {'let_in': '3'},
    });
    expect(locationOf(router), '/honeypot/h1');
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('switching the type swaps its port and options', (tester) async {
    final log = <http.Request>[];
    await open(tester, log, width: 390);
    await tester.pump();
    await tester.tap(find.byKey(const Key('honeypot-type-custom')));
    await tester.pump();
    expect(find.text('9999'), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('honeypot-option-greeting')),
      'hi',
    );
    await tester.enterText(find.byKey(const Key('honeypot-port')), '70000');
    await tester.tap(find.byKey(const Key('honeypot-start')));
    await tester.pump();
    expect(find.textContaining('between 1 and 65535'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('honeypot-port')), '7000');
    await tester.tap(find.byKey(const Key('honeypot-start')));
    await tester.pumpAndSettle();
    expect(lastPost(log)['options'], {'greeting': 'hi'});
    expect(lastPost(log)['port'], 7000);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('website trap: asks for the picked traps and shows the code', (
    tester,
  ) async {
    final log = <http.Request>[];
    await open(tester, log);
    await tester.pump();
    await tester.tap(find.text('My website or server'));
    await tester.pump();
    await tester.tap(find.byKey(const Key('trap-files')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('trap-build')));
    await tester.pumpAndSettle();
    expect(lastPost(log), {
      'target': 'express',
      'traps': ['login', 'form'],
      'response': 'watch',
      'visitor': 'direct',
      'ssh_port': 2222,
    });
    expect(find.text('protect()'), findsOneWidget);
    expect(find.text('Remove what you use.'), findsOneWidget);

    // SSH can also slow attackers down; going back to a website drops that.
    await pick(
      tester,
      'trap-target',
      'My server: fake SSH login (brute force)',
    );
    expect(find.text('protect()'), findsNothing);
    expect(find.byKey(const Key('trap-login')), findsNothing);
    await pick(tester, 'trap-response-true', 'Slow them down (5 s per try)');
    await pick(tester, 'trap-target', 'Flask');
    await tester.tap(find.byKey(const Key('trap-build')));
    await tester.pumpAndSettle();
    expect(lastPost(log)['response'], 'watch');
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('the log shows tries, escapes them, and the buttons work', (
    tester,
  ) async {
    final log = <http.Request>[];
    final router = await open(
      tester,
      log,
      at: '/honeypot/h1',
      detail: const {
        ...pot,
        'refused': 3,
        'top_usernames': [
          {'value': 'root', 'count': 2},
        ],
        'top_passwords': [
          {'value': 'hunter2', 'count': 1},
        ],
        'attackers': [
          {
            'ip': '203.0.113.9',
            'events': 2,
            'brute_force': true,
            'blocked': true,
          },
        ],
        'events': [
          {
            'n': 2,
            'at': 1700000000.0,
            'ip': '203.0.113.9',
            'kind': 'login',
            'username': 'root',
            'password': 'evil\u202Epw',
            'brute_force': true,
          },
        ],
      },
    );
    await tester.pump();
    expect(find.text('Listening on port 2222'), findsOneWidget);
    expect(find.text('Brute force'), findsOneWidget);
    expect(find.text('Blocked'), findsOneWidget);
    expect(find.text('hunter2'), findsOneWidget);
    expect(find.text('root  /  evil\\u202Epw'), findsOneWidget);
    expect(find.textContaining('3 blocked connections'), findsOneWidget);

    await tester.tap(find.byKey(const Key('honeypot-test')));
    await tester.pump();
    expect(log.last.url.path, anyOf(endsWith('/test'), endsWith('/h1')));
    expect(log.where((r) => r.url.path.endsWith('/test')), hasLength(1));
    await tester.pump();
    await tester.tap(find.byKey(const Key('honeypot-toggle')));
    await tester.pump();
    expect(log.where((r) => r.url.path.endsWith('/stop')), hasLength(1));
    await tester.pump();

    await tester.tap(find.byKey(const Key('honeypot-delete')));
    await tester.pumpAndSettle();
    expect(log.where((r) => r.method == 'DELETE'), isEmpty);
    await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
    await tester.pumpAndSettle();
    expect(log.where((r) => r.method == 'DELETE'), hasLength(1));
    expect(locationOf(router), '/honeypot');
    await tester.pumpWidget(const SizedBox());
  });
}
