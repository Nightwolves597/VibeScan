import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/network/network_providers.dart';
import 'package:vibescan_frontend/features/network/network_settings_card.dart';

import '../../support/harness.dart'
    show apiWith, pumpHost, pumpRouted, recordingClient;
import 'network_fixtures.dart';

const _subtitle =
    'Lets a network check connect to a device you own, after you confirm it '
    'is yours. Code scans never connect anywhere. On by default.';

const _limits =
    'This computer and local network: 8 at a time, up to 400 connections · '
    'Internet: 4 at a time, up to 250 connections';

const _invalidMessage = 'Only internet addresses need to be on this list';
const _invalidHint =
    'This computer and your local network are allowed without it';

Object? _fixtures(http.Request req) {
  return switch (req.url.path) {
    '/api/network/policy' => kPolicyJson,
    '/api/network/allowlist' => {
      'allowlist': ['srv.example.org', 'vps.example.net'],
    },
    '/api/network/allowlist/vps.example.net' => {'allowlist': <String>[]},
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

/// Answers the policy with [policy] and everything else from [_fixtures].
MockClient _withPolicy(List<http.Request> log, Map<String, Object?> policy) {
  return recordingClient(log, (req) {
    if (req.url.path == '/api/network/policy') return policy;
    return _fixtures(req);
  });
}

Widget _card({ValueChanged<bool>? onChanged}) {
  return SingleChildScrollView(
    child: NetworkSettingsCard(
      enabled: true,
      busy: false,
      onChanged: onChanged ?? (_) {},
    ),
  );
}

Future<void> _pump(
  WidgetTester tester,
  MockClient client, {
  ValueChanged<bool>? onChanged,
}) async {
  await pumpHost(
    tester,
    _card(onChanged: onChanged),
    overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
  );
  await tester.pumpAndSettle();
}

List<String> _calls(List<http.Request> log) {
  return [for (final r in log) '${r.method} ${r.url.path}'];
}

bool _addEnabled(WidgetTester tester) {
  final add = find.byKey(const Key('allowlist-submit'));
  return tester.widget<ButtonStyleButton>(add).onPressed != null;
}

void main() {
  testWidgets('the switch reads the contract copy', (tester) async {
    final log = <http.Request>[];
    final changes = <bool>[];
    final client = recordingClient(log, _fixtures);
    await _pump(tester, client, onChanged: changes.add);
    expect(find.text('Network checks'), findsOneWidget);
    final network = find.byKey(const Key('settings-network'));
    final tile = tester.widget<SwitchListTile>(network);
    expect((tile.title! as Text).data, 'Allow network checks');
    expect((tile.subtitle! as Text).data, _subtitle);
    expect(tile.value, isTrue);
    await tester.tap(network);
    await tester.pump();
    expect(changes, [false]);
  });

  testWidgets('VIBESCAN_NETWORK_OFF disables the switch', (tester) async {
    final log = <http.Request>[];
    final changes = <bool>[];
    final policy = {...kPolicyJson, 'hard_off': true};
    await _pump(tester, _withPolicy(log, policy), onChanged: changes.add);
    final network = find.byKey(const Key('settings-network'));
    final tile = tester.widget<SwitchListTile>(network);
    expect(tile.onChanged, isNull);
    expect(
      (tile.subtitle! as Text).data,
      'Turned off on this computer by VIBESCAN_NETWORK_OFF',
    );
    expect(find.text(_subtitle), findsNothing);
    await tester.tap(network);
    await tester.pump();
    expect(changes, isEmpty);
  });

  testWidgets('the allowed servers list shows the policy', (tester) async {
    final log = <http.Request>[];
    await _pump(tester, recordingClient(log, _fixtures));
    expect(find.text('Allowed servers'), findsOneWidget);
    expect(
      find.text(
        'Public servers you own. A network check of an internet address '
        'only runs for servers on this list.',
      ),
      findsOneWidget,
    );
    expect(find.text('vps.example.net'), findsOneWidget);
    final remove = find.byKey(const Key('allowlist-remove-vps.example.net'));
    expect(remove, findsOneWidget);
    expect(find.byKey(const Key('allowlist-add')), findsOneWidget);
    expect(find.text('Add a server'), findsOneWidget);
  });

  testWidgets('remove sends DELETE for that server', (tester) async {
    final log = <http.Request>[];
    await _pump(tester, recordingClient(log, _fixtures));
    final remove = find.byKey(const Key('allowlist-remove-vps.example.net'));
    await tester.tap(remove);
    await tester.pumpAndSettle();
    expect(
      _calls(log),
      contains('DELETE /api/network/allowlist/vps.example.net'),
    );
    // The policy is read again after the change.
    final reads = _calls(log).where((c) => c == 'GET /api/network/policy');
    expect(reads.length, greaterThanOrEqualTo(2));
  });

  testWidgets('Add waits for the ownership box', (tester) async {
    final log = <http.Request>[];
    await _pump(tester, recordingClient(log, _fixtures));
    await tester.tap(find.byKey(const Key('allowlist-add')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('allowlist-host')), findsOneWidget);
    expect(
      find.text('I own this server, or I have written permission to test it'),
      findsOneWidget,
    );
    expect(_addEnabled(tester), isFalse);
    await tester.tap(find.byKey(const Key('allowlist-confirm')));
    await tester.pump();
    expect(_addEnabled(tester), isFalse, reason: 'the field is empty');
    final field = find.byKey(const Key('allowlist-host'));
    await tester.enterText(field, 'srv.example.org');
    await tester.pump();
    expect(_addEnabled(tester), isTrue);
    await tester.tap(find.byKey(const Key('allowlist-confirm')));
    await tester.pump();
    expect(_addEnabled(tester), isFalse, reason: 'the box is unticked');
    expect(log.where((r) => r.method == 'POST'), isEmpty);
    await tester.tap(find.byKey(const Key('allowlist-confirm')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('allowlist-submit')));
    await tester.pumpAndSettle();
    final post = log.singleWhere((r) => r.method == 'POST');
    expect(post.url.path, '/api/network/allowlist');
    final body = jsonDecode(post.body);
    expect(body, {'host': 'srv.example.org', 'confirm': true});
    expect(find.byKey(const Key('allowlist-host')), findsNothing);
  });

  testWidgets('a refused server shows the reason', (tester) async {
    final log = <http.Request>[];
    final client = MockClient((req) async {
      log.add(req);
      if (req.method != 'POST') return _json(_fixtures(req));
      final error = {
        'code': 'invalid_target',
        'message': _invalidMessage,
        'hint': _invalidHint,
      };
      return _json({'error': error}, 422);
    });
    await _pump(tester, client);
    await tester.tap(find.byKey(const Key('allowlist-add')));
    await tester.pumpAndSettle();
    final field = find.byKey(const Key('allowlist-host'));
    await tester.enterText(field, '192.168.1.20');
    await tester.tap(find.byKey(const Key('allowlist-confirm')));
    await tester.pump();
    await tester.tap(find.byKey(const Key('allowlist-submit')));
    await tester.pumpAndSettle();
    expect(log.where((r) => r.method == 'POST').length, 1);
    final shown = find.byKey(const Key('allowlist-error'));
    expect(tester.widget<Text>(shown).data, '$_invalidMessage $_invalidHint');
    expect(field, findsOneWidget, reason: 'the dialog stays open');
  });

  testWidgets('the limits and legacy TLS lines', (tester) async {
    final log = <http.Request>[];
    await _pump(tester, recordingClient(log, _fixtures));
    expect(find.text(_limits), findsOneWidget);
    expect(
      find.text('Legacy TLS testing on this computer: available'),
      findsOneWidget,
    );
  });

  test('legacyTlsLine words true, false and null', () {
    const prefix = 'Legacy TLS testing on this computer:';
    expect(legacyTlsLine(true), '$prefix available');
    expect(legacyTlsLine(false), '$prefix not available');
    expect(legacyTlsLine(null), '$prefix unknown');
  });

  testWidgets('legacy TLS not available is worded', (tester) async {
    final log = <http.Request>[];
    const tls = {'legacy_versions': false, 'weak_ciphers': true};
    final policy = {...kPolicyJson, 'local_tls': tls};
    await _pump(tester, _withPolicy(log, policy));
    expect(
      find.text('Legacy TLS testing on this computer: not available'),
      findsOneWidget,
    );
  });

  testWidgets('a failed policy keeps the switch working', (tester) async {
    final changes = <bool>[];
    final never = MockClient((_) async => fail('no HTTP call expected'));
    await pumpHost(
      tester,
      _card(onChanged: changes.add),
      overrides: [
        apiClientProvider.overrideWithValue(apiWith(never)),
        networkPolicyProvider.overrideWith(
          (ref) async => throw StateError('policy down'),
        ),
      ],
    );
    await tester.pumpAndSettle();
    final network = find.byKey(const Key('settings-network'));
    expect(network, findsOneWidget);
    expect(tester.widget<SwitchListTile>(network).onChanged, isNotNull);
    await tester.tap(network);
    await tester.pump();
    expect(changes, [false]);
    expect(find.byKey(const Key('network-policy-error')), findsOneWidget);
    expect(find.text('Try again'), findsOneWidget);
    expect(find.byKey(const Key('allowlist-add')), findsNothing);
    expect(find.byKey(const Key('network-limits')), findsNothing);
  });

  testWidgets('?add_server= opens the dialog pre-filled', (tester) async {
    final log = <http.Request>[];
    final client = recordingClient(log, _fixtures);
    await pumpRouted(
      tester,
      initial: '/settings?add_server=srv.example.org',
      routes: [
        GoRoute(
          path: '/settings',
          builder: (_, _) => Scaffold(body: _card()),
        ),
      ],
      overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
    );
    await tester.pumpAndSettle();
    final field = find.byKey(const Key('allowlist-host'));
    expect(field, findsOneWidget);
    final text = tester.widget<TextField>(field).controller!.text;
    expect(text, 'srv.example.org');
    expect(_addEnabled(tester), isFalse, reason: 'the box starts unticked');
    await tester.tap(find.byKey(const Key('allowlist-cancel')));
    await tester.pumpAndSettle();
    expect(field, findsNothing);
    await tester.pump(const Duration(seconds: 1));
    expect(field, findsNothing, reason: 'the dialog opens once');
    expect(log.where((r) => r.method == 'POST'), isEmpty);
  });
}
