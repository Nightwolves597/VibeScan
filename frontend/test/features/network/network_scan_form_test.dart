import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/network/network_scan_form.dart';

import '../../support/harness.dart'
    show apiWith, locationOf, pumpRouted, recordingClient, stubRoute;
import 'network_fixtures.dart';

const Map<String, Object?> _attestJson = {
  'kind': 'network',
  'text_version': 'net-v1',
  'explanation': 'VibeScan will connect from this computer to the device.',
  'statement': 'I own this device, or I have written permission to test it.',
  'public_text': '{host} is on the public internet ({ip}).',
};

Object? _fixtures(http.Request req) {
  return switch (req.url.path) {
    '/api/network/self' => kSelfJson,
    '/api/network/policy' => kPolicyJson,
    '/api/attestations/network' => _attestJson,
    '/api/scans' => {'scan_id': 'n1'},
    _ => <String, Object?>{},
  };
}

http.Response _json(Object? body, [int status = 200]) {
  return http.Response.bytes(
    utf8.encode(jsonEncode(body)),
    status,
    headers: const {'content-type': 'application/json; charset=utf-8'},
  );
}

http.Response _refusal(int status, String code, String message) {
  final error = {'code': code, 'message': message, 'hint': 'Hint for $code'};
  return _json({'error': error}, status);
}

/// Like `recordingClient(log, _fixtures)`, but each `POST /api/scans` takes
/// the next of [answers] (then `{"scan_id": "n1"}` once they run out).
MockClient _backend(List<http.Request> log, List<http.Response> answers) {
  return MockClient((req) async {
    log.add(req);
    if (req.method == 'POST' && answers.isNotEmpty) return answers.removeAt(0);
    return _json(_fixtures(req));
  });
}

Future<GoRouter> _pump(
  WidgetTester tester,
  MockClient client, {
  String initial = '/scan/new',
}) async {
  final router = await pumpRouted(
    tester,
    initial: initial,
    height: 2400,
    routes: [
      GoRoute(
        path: '/scan/new',
        builder: (_, state) => Scaffold(
          body: SingleChildScrollView(
            child: NetworkScanForm(query: state.uri.queryParameters),
          ),
        ),
      ),
      stubRoute('/scans/:id', 'scan page'),
      stubRoute('/settings', 'settings page'),
    ],
    overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
  );
  await tester.pumpAndSettle();
  return router;
}

bool _startEnabled(WidgetTester tester) {
  final start = find.byKey(const Key('net-start'));
  return tester.widget<ButtonStyleButton>(start).onPressed != null;
}

/// Types [text] one character at a time (the retype field refuses a paste).
Future<void> _type(WidgetTester tester, Finder field, String text) async {
  for (var i = 1; i <= text.length; i++) {
    await tester.enterText(field, text.substring(0, i));
  }
  await tester.pump();
}

/// Picks "Another device or server", types [host] and ticks the box.
Future<void> _hostAttested(
  WidgetTester tester,
  String host, {
  String? retyped,
}) async {
  await tester.tap(find.byKey(const Key('net-host-mode')));
  await tester.pump();
  await tester.enterText(find.byKey(const Key('net-host')), host);
  await tester.pump();
  await tester.tap(find.byKey(const Key('attest-owned')));
  await tester.pump();
  final retype = find.byKey(const Key('attest-retype'));
  await _type(tester, retype, retyped ?? host);
}

List<Map<String, Object?>> _posts(List<http.Request> log) {
  final posts = <Map<String, Object?>>[];
  for (final req in log) {
    if (req.method != 'POST') continue;
    posts.add(jsonDecode(req.body) as Map<String, Object?>);
  }
  return posts;
}

void main() {
  testWidgets('this computer: Start waits for the box, then posts', (
    tester,
  ) async {
    final log = <http.Request>[];
    final router = await _pump(tester, recordingClient(log, _fixtures));
    expect(find.text('Check this computer'), findsOneWidget);
    expect(find.byKey(const Key('net-host')), findsNothing);
    expect(_startEnabled(tester), isFalse);
    await tester.tap(find.byKey(const Key('attest-owned')));
    await tester.pump();
    expect(_startEnabled(tester), isTrue);
    await tester.tap(find.byKey(const Key('net-start')));
    await tester.pumpAndSettle();
    final body = _posts(log).single;
    expect(body, {
      'kind': 'network',
      'target': {'mode': 'this_machine'},
      'attestation': {
        'owned': true,
        'text_version': 'net-v1',
        'retyped': null,
        'confirmed_public': false,
      },
      'probes': {
        'banners': true,
        'http': true,
        'tls': true,
        'rate_limit': false,
      },
      'custom_ports': <int>[],
    });
    expect(locationOf(router), '/scans/n1');
  });

  testWidgets('the this-computer card reads the self summary', (tester) async {
    await _pump(tester, recordingClient(<http.Request>[], _fixtures));
    const line = '192.168.1.14 · 127.0.0.1 · 9 programs listening';
    final card = find.byKey(const Key('net-this-machine'));
    final text = find.descendant(of: card, matching: find.text(line));
    expect(text, findsOneWidget);
  });

  testWidgets('a host retyped differently keeps Start disabled', (
    tester,
  ) async {
    final log = <http.Request>[];
    await _pump(tester, recordingClient(log, _fixtures));
    await _hostAttested(tester, 'nas.local', retyped: 'nas.lan');
    expect(find.text('Check this device'), findsOneWidget);
    expect(_startEnabled(tester), isFalse);
    final retype = find.byKey(const Key('attest-retype'));
    await _type(tester, retype, 'nas.local');
    expect(_startEnabled(tester), isTrue);
    await tester.tap(find.byKey(const Key('net-start')));
    await tester.pumpAndSettle();
    final body = _posts(log).single;
    expect(body['target'], {'mode': 'host', 'host': 'nas.local'});
    expect(body['attestation'], {
      'owned': true,
      'text_version': 'net-v1',
      'retyped': 'nas.local',
      'confirmed_public': false,
    });
  });

  testWidgets('a URL in the host field shows the URL hint', (tester) async {
    await _pump(tester, recordingClient(<http.Request>[], _fixtures));
    await _hostAttested(tester, 'http://nas.local');
    const hint = 'Type only the device name or IP, without http:// or a path';
    expect(find.text(hint), findsOneWidget);
    expect(_startEnabled(tester), isFalse);
  });

  testWidgets('a public host asks first, then resends confirmed', (
    tester,
  ) async {
    final log = <http.Request>[];
    const message = 'vps.example.net is a public address (203.0.113.5)';
    final answers = [
      _refusal(409, 'public_confirmation_required', message),
      _json({'scan_id': 'n2'}, 202),
    ];
    final router = await _pump(tester, _backend(log, answers));
    await _hostAttested(tester, 'vps.example.net');
    await tester.tap(find.byKey(const Key('net-start')));
    await tester.pumpAndSettle();
    final dialog = find.byKey(const Key('net-public-dialog'));
    expect(dialog, findsOneWidget);
    final ip = find.textContaining('203.0.113.5');
    expect(find.descendant(of: dialog, matching: ip), findsOneWidget);
    expect(find.text('This server is on the internet'), findsOneWidget);
    expect(_posts(log), hasLength(1));
    await tester.tap(find.text('Check my server'));
    await tester.pumpAndSettle();
    final posts = _posts(log);
    expect(posts, hasLength(2));
    final first = posts.first['attestation'] as Map<String, Object?>;
    final second = posts.last['attestation'] as Map<String, Object?>;
    expect(first['confirmed_public'], isFalse);
    expect(second['confirmed_public'], isTrue);
    expect(locationOf(router), '/scans/n2');
  });

  testWidgets('Cancel on the public dialog sends nothing more', (tester) async {
    final log = <http.Request>[];
    const message = 'vps.example.net is a public address (203.0.113.5)';
    final answers = [_refusal(409, 'public_confirmation_required', message)];
    await _pump(tester, _backend(log, answers));
    await _hostAttested(tester, 'vps.example.net');
    await tester.tap(find.byKey(const Key('net-start')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('net-public-cancel')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('net-public-dialog')), findsNothing);
    expect(_posts(log), hasLength(1));
    expect(_startEnabled(tester), isTrue);
  });

  testWidgets('a server not on the list offers to add it', (tester) async {
    final log = <http.Request>[];
    const message =
        'vps.example.net is on the internet and not on your list of allowed '
        'servers';
    final answers = [_refusal(403, 'public_not_allowed', message)];
    final router = await _pump(tester, _backend(log, answers));
    await _hostAttested(tester, 'vps.example.net');
    await tester.tap(find.byKey(const Key('net-start')));
    await tester.pumpAndSettle();
    expect(find.text(message), findsOneWidget);
    expect(find.text('Hint for public_not_allowed'), findsOneWidget);
    await tester.tap(find.byKey(const Key('net-add-allowed')));
    await tester.pumpAndSettle();
    expect(locationOf(router), '/settings?add_server=vps.example.net');
  });

  testWidgets('network off links to Settings; other errors show the card', (
    tester,
  ) async {
    final log = <http.Request>[];
    const off = 'Network checks are turned off in Settings';
    final answers = [
      _refusal(403, 'network_disabled', off),
      _refusal(409, 'conflict', 'A check of This computer is already running'),
    ];
    await _pump(tester, _backend(log, answers));
    await tester.tap(find.byKey(const Key('attest-owned')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('net-start')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('net-open-settings')), findsOneWidget);
    await tester.tap(find.byKey(const Key('net-start')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('net-open-settings')), findsNothing);
    expect(find.text('Could not start the check'), findsOneWidget);
    expect(find.textContaining('Hint for conflict'), findsOneWidget);
  });

  testWidgets('a never-send port is marked connect only', (tester) async {
    final log = <http.Request>[];
    await _pump(tester, recordingClient(log, _fixtures));
    await tester.tap(find.text('More ports'));
    await tester.pumpAndSettle();
    final ports = find.byKey(const Key('net-ports'));
    final add = find.byKey(const Key('net-ports-add'));
    await tester.enterText(ports, '9100');
    await tester.tap(add);
    await tester.pump();
    expect(find.byKey(const Key('net-port-9100')), findsOneWidget);
    expect(find.text('connect only'), findsOneWidget);
    await tester.enterText(ports, '8081');
    await tester.tap(add);
    await tester.pump();
    expect(find.byKey(const Key('net-port-8081')), findsOneWidget);
    expect(find.text('connect only'), findsOneWidget);
    await tester.enterText(ports, '70000');
    await tester.tap(add);
    await tester.pump();
    expect(find.text('Type a port number from 1 to 65535'), findsOneWidget);
    await tester.tap(find.byKey(const Key('attest-owned')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('net-start')));
    await tester.pumpAndSettle();
    expect(_posts(log).single['custom_ports'], [9100, 8081]);
  });

  testWidgets('a host in the query pre-fills the field, not the box', (
    tester,
  ) async {
    final client = recordingClient(<http.Request>[], _fixtures);
    await _pump(tester, client, initial: '/scan/new?host=nas.local');
    final field = tester.widget<TextField>(find.byKey(const Key('net-host')));
    expect(field.controller!.text, 'nas.local');
    final box = tester.widget<CheckboxListTile>(
      find.byKey(const Key('attest-owned')),
    );
    expect(box.value, isFalse);
    expect(_startEnabled(tester), isFalse);
  });
}
