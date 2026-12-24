import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/scan_kinds/attestation_panel.dart';

import '../../support/harness.dart' show apiWith, pumpHost, recordingClient;

const String _netStatement =
    'I own this device, or I have written permission from its owner to test '
    'it.';
const String _emailStatement =
    'I own these domains or I am authorised to check them.';

Object? _network(http.Request req) {
  return {
    'kind': 'network',
    'text_version': 'net-v1',
    'explanation': 'VibeScan will connect from this computer…',
    'statement': _netStatement,
    'public_text': '{host} is on the public internet ({ip}).',
  };
}

Object? _email(http.Request req) {
  return {
    'kind': 'email',
    'text_version': 'email-v1',
    'explanation': null,
    'statement': _emailStatement,
    'public_text': null,
  };
}

http.Response _ok(Object? body) {
  return http.Response.bytes(
    utf8.encode(jsonEncode(body)),
    200,
    headers: const {'content-type': 'application/json; charset=utf-8'},
  );
}

/// Types [text] one character at a time, as a person does (a paste of the
/// whole text at once is refused).
Future<void> _type(WidgetTester tester, Finder field, String text) async {
  for (var i = 1; i <= text.length; i++) {
    await tester.enterText(field, text.substring(0, i));
  }
  await tester.pump();
}

String _textOf(WidgetTester tester, Finder field) {
  return tester.widget<TextField>(field).controller!.text;
}

void main() {
  testWidgets('the panel shows the server wording, unticked', (tester) async {
    final log = <http.Request>[];
    final api = apiWith(recordingClient(log, _network));
    AttestationValue? last;
    await pumpHost(
      tester,
      AttestationPanel(
        kind: 'network',
        retypeTarget: 'NAS.local',
        onChanged: (v) => last = v,
      ),
      overrides: [apiClientProvider.overrideWithValue(api)],
    );
    await tester.pumpAndSettle();
    expect(find.text('Only check devices you own.'), findsOneWidget);
    expect(find.text(_netStatement), findsOneWidget);
    final box = tester.widget<CheckboxListTile>(
      find.byKey(const Key('attest-owned')),
    );
    expect(box.value, isFalse);
    await tester.tap(find.byKey(const Key('attest-owned')));
    final retype = find.byKey(const Key('attest-retype'));
    await _type(tester, retype, 'nas.local.');
    await tester.pump();
    expect(last!.owned, isTrue);
    expect(last!.retypeMatches, isTrue);
    expect(last!.toJson(), {
      'owned': true,
      'text_version': 'net-v1',
      'retyped': 'nas.local.',
      'confirmed_public': false,
    });
    expect(last!.toJson(confirmedPublic: true)['confirmed_public'], isTrue);
    expect(log.single.url.path, '/api/attestations/network');
  });

  test('a different retyped host does not match', () {
    expect(sameRetypedHost('nas.lan', 'NAS.local'), isFalse);
    expect(sameRetypedHost('NAS.LOCAL', 'nas.local.'), isTrue);
    expect(sameRetypedHost('nas.local..', 'nas.local'), isFalse);
  });

  testWidgets('the email panel asks for no retype', (tester) async {
    final log = <http.Request>[];
    final api = apiWith(recordingClient(log, _email));
    AttestationValue? last;
    await pumpHost(
      tester,
      AttestationPanel(kind: 'email', onChanged: (v) => last = v),
      overrides: [apiClientProvider.overrideWithValue(api)],
    );
    await tester.pumpAndSettle();
    expect(find.text(_emailStatement), findsOneWidget);
    expect(find.text('Only check devices you own.'), findsNothing);
    expect(find.byKey(const Key('attest-retype')), findsNothing);
    await tester.tap(find.byKey(const Key('attest-owned')));
    await tester.pump();
    expect(last!.owned, isTrue);
    expect(last!.toJson(), {
      'owned': true,
      'text_version': 'email-v1',
      'confirmed_public': false,
    });
  });

  test('only one inserted character at a time gets through', () {
    const formatter = TypedOnlyFormatter();
    String edit(String before, String after) {
      final value = formatter.formatEditUpdate(
        TextEditingValue(text: before),
        TextEditingValue(text: after),
      );
      return value.text;
    }

    expect(edit('nas', 'nas.'), 'nas.');
    expect(edit('nas', 'nas.local'), 'nas');
    expect(edit('', 'nas.local'), '');
    expect(edit('nas.local', 'nas'), 'nas');
    expect(edit('nxs', 'nas'), 'nas');
    expect(insertedLength('aa', 'aaa'), 1);
    expect(insertedLength('abc', 'aXYc'), 2);
  });

  testWidgets('the retype field refuses a paste and takes typing', (
    tester,
  ) async {
    final api = apiWith(recordingClient(<http.Request>[], _network));
    AttestationValue? last;
    await pumpHost(
      tester,
      AttestationPanel(
        kind: 'network',
        retypeTarget: 'nas.local',
        onChanged: (v) => last = v,
      ),
      overrides: [apiClientProvider.overrideWithValue(api)],
    );
    await tester.pumpAndSettle();
    final retype = find.byKey(const Key('attest-retype'));
    await tester.enterText(retype, 'nas.local');
    await tester.pump();
    expect(_textOf(tester, retype), '');
    await _type(tester, retype, 'nas');
    await tester.enterText(retype, 'nas.local');
    await tester.pump();
    expect(_textOf(tester, retype), 'nas');
    await _type(tester, retype, 'nas.local');
    expect(_textOf(tester, retype), 'nas.local');
    expect(last!.retypeMatches, isTrue);
  });

  testWidgets('the browser menu is off while the retype field has focus', (
    tester,
  ) async {
    final calls = <bool>[];
    final previous = setBrowserMenu;
    setBrowserMenu = calls.add;
    addTearDown(() => setBrowserMenu = previous);
    final api = apiWith(recordingClient(<http.Request>[], _network));
    await pumpHost(
      tester,
      AttestationPanel(
        kind: 'network',
        retypeTarget: 'nas.local',
        onChanged: (_) {},
      ),
      overrides: [apiClientProvider.overrideWithValue(api)],
    );
    await tester.pumpAndSettle();
    final retype = find.byKey(const Key('attest-retype'));
    await tester.tap(retype);
    await tester.pump();
    expect(calls, [false]);
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pump(const Duration(seconds: 1));
    expect(calls, [false, true]);
    await tester.tap(retype);
    await tester.pump();
    expect(calls, [false, true, false]);
    await tester.pumpWidget(const SizedBox());
    expect(calls, [false, true, false, true]);
  });

  testWidgets('a kind change ignores the load it replaced', (tester) async {
    final slow = Completer<http.Response>();
    final client = MockClient((req) {
      if (req.url.path == '/api/attestations/network') return slow.future;
      return Future.value(_ok(_email(req)));
    });
    final kind = ValueNotifier<String>('network');
    addTearDown(kind.dispose);
    AttestationValue? last;
    await pumpHost(
      tester,
      ValueListenableBuilder<String>(
        valueListenable: kind,
        builder: (context, value, _) =>
            AttestationPanel(kind: value, onChanged: (v) => last = v),
      ),
      overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
    );
    kind.value = 'email';
    await tester.pumpAndSettle();
    slow.complete(_ok(_network(http.Request('GET', Uri()))));
    await tester.pumpAndSettle();
    expect(find.text(_emailStatement), findsOneWidget);
    await tester.tap(find.byKey(const Key('attest-owned')));
    await tester.pump();
    expect(last!.textVersion, 'email-v1');
  });

  testWidgets('a kind change clears the retyped text', (tester) async {
    final client = recordingClient(<http.Request>[], (req) {
      final network = req.url.path == '/api/attestations/network';
      return network ? _network(req) : _email(req);
    });
    final api = apiWith(client);
    final kind = ValueNotifier<String>('network');
    addTearDown(kind.dispose);
    await pumpHost(
      tester,
      ValueListenableBuilder<String>(
        valueListenable: kind,
        builder: (context, value, _) => AttestationPanel(
          kind: value,
          retypeTarget: value == 'network' ? 'nas.local' : null,
          onChanged: (_) {},
        ),
      ),
      overrides: [apiClientProvider.overrideWithValue(api)],
    );
    await tester.pumpAndSettle();
    final retype = find.byKey(const Key('attest-retype'));
    await _type(tester, retype, 'nas');
    expect(_textOf(tester, retype), 'nas');
    kind.value = 'email';
    await tester.pumpAndSettle();
    expect(retype, findsNothing);
    kind.value = 'network';
    await tester.pumpAndSettle();
    expect(_textOf(tester, retype), '');
  });

  testWidgets('a kind change with focus turns the menu back on', (
    tester,
  ) async {
    final calls = <bool>[];
    final previous = setBrowserMenu;
    setBrowserMenu = calls.add;
    addTearDown(() => setBrowserMenu = previous);
    final client = recordingClient(<http.Request>[], (req) {
      final network = req.url.path == '/api/attestations/network';
      return network ? _network(req) : _email(req);
    });
    final kind = ValueNotifier<String>('network');
    addTearDown(kind.dispose);
    await pumpHost(
      tester,
      ValueListenableBuilder<String>(
        valueListenable: kind,
        builder: (context, value, _) => AttestationPanel(
          kind: value,
          retypeTarget: value == 'network' ? 'nas.local' : null,
          onChanged: (_) {},
        ),
      ),
      overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('attest-retype')));
    await tester.pump();
    expect(calls, [false]);
    kind.value = 'email';
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('attest-retype')), findsNothing);
    expect(calls.last, isTrue);
  });

  testWidgets('a kind change reports the box unticked', (tester) async {
    final client = recordingClient(<http.Request>[], (req) {
      final network = req.url.path == '/api/attestations/network';
      return network ? _network(req) : _email(req);
    });
    final kind = ValueNotifier<String>('network');
    addTearDown(kind.dispose);
    final values = <AttestationValue>[];
    await pumpHost(
      tester,
      ValueListenableBuilder<String>(
        valueListenable: kind,
        builder: (context, value, _) =>
            AttestationPanel(kind: value, onChanged: values.add),
      ),
      overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('attest-owned')));
    await tester.pump();
    expect(values.last.owned, isTrue);
    kind.value = 'email';
    await tester.pump();
    expect(values.last.owned, isFalse);
    await tester.pumpAndSettle();
    expect(values.last.owned, isFalse);
  });
}
