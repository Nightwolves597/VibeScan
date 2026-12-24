import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/email/email_copy.dart';
import 'package:vibescan_frontend/features/email/email_form.dart';

import '../../support/harness.dart';

const Map<String, Object?> statusOff = {
  'live_allowed': false,
  'resolvers': [],
  'resolver_error': null,
  'limits': {
    'max_domains': 5,
    'max_queries': 120,
    'wall_s': 60.0,
    'max_paste_chars': 65536,
  },
};

const Map<String, Object?> statusOn = {
  'live_allowed': true,
  'resolvers': ['192.168.1.1'],
  'resolver_error': null,
  'limits': {
    'max_domains': 5,
    'max_queries': 120,
    'wall_s': 60.0,
    'max_paste_chars': 65536,
  },
};

const Map<String, Object?> attest = {
  'kind': 'email',
  'text_version': 'email-v1',
  'explanation': null,
  'statement': 'I own these domains or I am authorised to check them.',
  'public_text': null,
};

const Map<String, Object?> shopPreview = {
  'domains': [
    {
      'domain': 'shop.dev',
      'records': [
        {
          'type': 'spf',
          'name': 'shop.dev',
          'state': 'found',
          'source': 'dig',
          'selector': null,
          'raw_preview': 'v=spf1 -all',
        },
        {
          'type': 'dkim',
          'name': 's1._domainkey.shop.dev',
          'state': 'truncated',
          'source': 'powershell',
          'selector': 's1',
          'raw_preview': 'v=DKIM1',
        },
      ],
      'not_provided': ['dmarc', 'mx', 'mta_sts', 'tls_rpt', 'bimi'],
      'selectors_from_headers': ['google'],
    },
  ],
  'unattributed': 0,
  'unrecognised_lines': 3,
  'warnings': [],
};

const String _pasted = 'shop.dev. IN TXT "v=spf1 -all"';

const String _unattributedMessage =
    'None of the pasted records name the domains you entered.';
const String _unattributedHint =
    'Paste records for shop.dev, or add the domain they name.';

/// The `/api/scans` answer of a check that the server refused.
const Map<String, Object?> _unattributed = {
  'error': {
    'code': 'paste_unattributed',
    'message': _unattributedMessage,
    'hint': _unattributedHint,
  },
};

/// The router of the last [pumpForm].
late GoRouter formRouter;

/// Pumps the form at `/` (with `/scans/:id` and `/settings` stubbed) and
/// returns the request log. `/api/scans` answers [scans] with [scansStatus].
Future<List<http.Request>> pumpForm(
  WidgetTester tester, {
  required Map<String, Object?> status,
  Map<String, Object?> preview = shopPreview,
  Map<String, String> query = const {},
  int scansStatus = 202,
  Map<String, Object?> scans = const {'scan_id': 's9'},
}) async {
  final log = <http.Request>[];
  final client = MockClient((req) async {
    log.add(req);
    final (code, body) = switch (req.url.path) {
      '/api/email/status' => (200, status),
      '/api/email/preview' => (200, preview),
      '/api/attestations/email' => (200, attest),
      '/api/scans' => (scansStatus, scans),
      _ => (404, const <String, Object?>{}),
    };
    return http.Response.bytes(
      utf8.encode(jsonEncode(body)),
      code,
      headers: const {'content-type': 'application/json; charset=utf-8'},
    );
  });
  formRouter = await pumpRouted(
    tester,
    initial: '/',
    height: 2400,
    overrides: [apiClientProvider.overrideWithValue(apiWith(client))],
    routes: [
      GoRoute(path: '/', builder: (_, _) => _formPage(query)),
      stubRoute('/scans/:id', 'waiting screen'),
      stubRoute('/settings', 'settings page'),
    ],
  );
  await tester.pumpAndSettle();
  return log;
}

Widget _formPage(Map<String, String> query) {
  final form = EmailForm(query: query);
  return Scaffold(body: SingleChildScrollView(child: form));
}

Finder _key(String key) => find.byKey(Key(key));

VoidCallback? _startPressed(WidgetTester tester) {
  return tester.widget<FilledButton>(_key('email-start')).onPressed;
}

/// Pastes [_pasted] and waits for the debounced preview.
Future<void> _pasteAndPreview(WidgetTester tester) async {
  await tester.enterText(_key('email-paste'), _pasted);
  await tester.pump(kPreviewDebounce);
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('live lookups off: segment disabled, copy and Settings link', (
    tester,
  ) async {
    await pumpForm(tester, status: statusOff, query: {'domains': 'shop.dev'});
    expect(find.text(kLiveOff), findsOneWidget);
    expect(_key('email-settings-link'), findsOneWidget);
    expect(_key('email-domain-chip-shop.dev'), findsOneWidget);
    final seg = tester.widget<SegmentedButton<String>>(_key('email-mode'));
    expect(seg.segments.firstWhere((s) => s.value == 'live').enabled, isFalse);
    expect(seg.selected, {'pasted'});
    await tester.tap(_key('email-settings-link'));
    await tester.pumpAndSettle();
    expect(locationOf(formRouter), '/settings');
  });

  testWidgets('live lookups on: resolver line and includes line', (
    tester,
  ) async {
    await pumpForm(
      tester,
      status: statusOn,
      query: {'domains': 'shop.dev', 'mode': 'live'},
    );
    expect(find.text(liveOnLine('192.168.1.1')), findsOneWidget);
    expect(find.text(kLiveIncludes), findsOneWidget);
    expect(find.text(kLiveOff), findsNothing);
    expect(_key('email-paste'), findsNothing);
    final seg = tester.widget<SegmentedButton<String>>(_key('email-mode'));
    expect(seg.selected, {'live'});
  });

  testWidgets(
    'preview rows, cut-off chip, absent toggle feeds declared_absent and '
    'Start waits for the tick',
    (tester) async {
      final log = await pumpForm(
        tester,
        status: statusOff,
        query: {'domains': 'shop.dev', 'from': 'code1'},
      );
      await _pasteAndPreview(tester);
      final previews = log.where((r) => r.url.path == '/api/email/preview');
      expect(previews, hasLength(1));
      expect(jsonDecode(previews.single.body), {
        'domains': ['shop.dev'],
        'pasted': _pasted,
      });
      expect(
        find.descendant(
          of: _key('email-preview-shop.dev-spf'),
          matching: find.text('Found (from dig)'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: _key('email-preview-shop.dev-dkim'),
          matching: find.text('Cut off (from PowerShell)'),
        ),
        findsOneWidget,
      );
      expect(_key('email-absent-shop.dev-dmarc'), findsOneWidget);
      expect(_key('email-absent-shop.dev-dkim'), findsNothing);
      expect(find.text('3 lines not recognised'), findsOneWidget);
      expect(
        find.text(
          'Selector google found in the message headers — paste '
          'google._domainkey.shop.dev to check it',
        ),
        findsOneWidget,
      );
      expect(_startPressed(tester), isNull);
      await tester.tap(_key('email-absent-shop.dev-dmarc'));
      await tester.tap(_key('attest-owned'));
      await tester.pump();
      expect(_startPressed(tester), isNotNull);
      await tester.tap(_key('email-start'));
      await tester.pumpAndSettle();
      final created = log.lastWhere((r) => r.url.path == '/api/scans');
      final body = jsonDecode(created.body) as Map<String, Object?>;
      expect(body['kind'], 'email');
      expect(body['target'], {
        'domains': ['shop.dev'],
        'mode': 'pasted',
        'pasted': _pasted,
        'declared_absent': {
          'shop.dev': ['dmarc'],
        },
        'selectors': <Object?>[],
        'source_scan_id': 'code1',
      });
      // `AttestationValue.toJson` leaves out a null `retyped` (the server
      // reads a missing one as null).
      expect(body['attestation'], {
        'owned': true,
        'text_version': 'email-v1',
        'confirmed_public': false,
      });
    },
  );

  testWidgets('invalid domains block Start', (tester) async {
    await pumpForm(
      tester,
      status: statusOn,
      query: {'domains': 'shop.local,192.0.2.1', 'mode': 'live'},
    );
    expect(_key('email-domain-chip-shop.local'), findsOneWidget);
    expect(_key('email-domain-chip-192.0.2.1'), findsOneWidget);
    final error = tester.widget<Text>(_key('email-domain-error'));
    expect(error.data, contains('192.0.2.1 is an IP address, not a domain'));
    expect(
      error.data,
      contains('shop.local is a private name, so it cannot be looked up'),
    );
    await tester.tap(_key('attest-owned'));
    await tester.pump();
    expect(_startPressed(tester), isNull);
  });

  testWidgets('server errors show under Start', (tester) async {
    final log = await pumpForm(
      tester,
      status: statusOff,
      query: {'domains': 'shop.dev'},
      scansStatus: 422,
      scans: _unattributed,
    );
    await _pasteAndPreview(tester);
    await tester.tap(_key('attest-owned'));
    await tester.pump();
    await tester.tap(_key('email-start'));
    await tester.pumpAndSettle();
    expect(log.where((r) => r.url.path == '/api/scans'), hasLength(1));
    const expected = ApiException(
      422,
      'paste_unattributed',
      _unattributedMessage,
      _unattributedHint,
    );
    final error = tester.widget<Text>(_key('email-error'));
    expect(error.data, expected.display);
    expect(locationOf(formRouter), '/');
    expect(_startPressed(tester), isNotNull);
  });

  testWidgets('success opens the waiting screen', (tester) async {
    final log = await pumpForm(
      tester,
      status: statusOn,
      query: {'domains': 'shop.dev', 'mode': 'live'},
    );
    await tester.tap(_key('attest-owned'));
    await tester.pump();
    await tester.tap(_key('email-start'));
    await tester.pumpAndSettle();
    expect(locationOf(formRouter), '/scans/s9');
    expect(find.text('waiting screen'), findsOneWidget);
    final created = log.lastWhere((r) => r.url.path == '/api/scans');
    final body = jsonDecode(created.body) as Map<String, Object?>;
    expect(body['target'], {
      'domains': ['shop.dev'],
      'mode': 'live',
      'selectors': <Object?>[],
      'source_scan_id': null,
    });
  });

  testWidgets('the help panel lists the commands for the first domain', (
    tester,
  ) async {
    final copied = <String>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        copied.add((call.arguments as Map)['text'] as String);
      }
      return null;
    });
    addTearDown(() {
      messenger.setMockMethodCallHandler(SystemChannels.platform, null);
    });
    await pumpForm(tester, status: statusOff, query: {'domains': 'shop.dev'});
    expect(find.text('nslookup -type=txt _dmarc.shop.dev'), findsNothing);
    await tester.tap(_key('email-help'));
    await tester.pumpAndSettle();
    expect(find.text('nslookup -type=txt _dmarc.shop.dev'), findsOneWidget);
    expect(find.text('dig TXT shop.dev +noall +answer'), findsOneWidget);
    await tester.tap(_key('email-copy-1'));
    await tester.pump();
    expect(copied, ['nslookup -type=txt _dmarc.shop.dev']);
  });

  testWidgets('the counter counts characters', (tester) async {
    await pumpForm(tester, status: statusOff, query: {'domains': 'shop.dev'});
    final counter = _key('email-paste-counter');
    expect(tester.widget<Text>(counter).data, '0 / 65536');
    await tester.enterText(_key('email-paste'), 'abcdefghijkl');
    await tester.pump();
    expect(tester.widget<Text>(counter).data, '12 / 65536');
  });

  testWidgets('typing a comma or a space turns the text into a chip', (
    tester,
  ) async {
    await pumpForm(tester, status: statusOff);
    await tester.enterText(_key('email-domains'), 'a.dev, b.dev ');
    await tester.pump();
    expect(_key('email-domain-chip-a.dev'), findsOneWidget);
    expect(_key('email-domain-chip-b.dev'), findsOneWidget);
    await tester.enterText(_key('email-domains'), 'c.dev');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pump();
    expect(_key('email-domain-chip-c.dev'), findsOneWidget);
    expect(_key('email-domain-error'), findsNothing);
  });

  testWidgets('help commands never carry shell characters from the query', (
    tester,
  ) async {
    await pumpForm(tester, status: statusOff, query: {'domains': 'x.dev&calc'});
    await tester.tap(_key('email-help'));
    await tester.pumpAndSettle();
    final commands = helpCommands('example.com');
    for (final command in commands) {
      expect(find.text(command), findsOneWidget);
    }
    final texts = tester.widgetList<Text>(
      find.descendant(of: _key('email-help'), matching: find.byType(Text)),
    );
    for (final text in texts) {
      expect(text.data ?? '', isNot(contains('&')));
    }
  });

  testWidgets('help commands use the first plain host name', (tester) async {
    final query = {'domains': 'bücher.de&calc,a.dev & calc'};
    await pumpForm(tester, status: statusOff, query: query);
    expect(_key('email-domain-chip-a.dev'), findsOneWidget);
    expect(_key('email-domain-chip-&'), findsOneWidget);
    await tester.tap(_key('email-help'));
    await tester.pumpAndSettle();
    expect(find.text('nslookup -type=txt a.dev'), findsOneWidget);
    final texts = tester.widgetList<Text>(
      find.descendant(of: _key('email-help'), matching: find.byType(Text)),
    );
    for (final text in texts) {
      expect(text.data ?? '', isNot(contains('&')));
      expect(text.data ?? '', isNot(contains('bücher')));
    }
  });

  testWidgets('selectors stop at 10 with a note', (tester) async {
    await pumpForm(tester, status: statusOff, query: {'domains': 'shop.dev'});
    await tester.tap(_key('email-selectors-tile'));
    await tester.pumpAndSettle();
    final typed = [for (var i = 1; i <= 11; i++) 's$i'].join(' ');
    await tester.enterText(_key('email-selectors'), '$typed ');
    await tester.pump();
    for (var i = 1; i <= 10; i++) {
      expect(_key('email-selector-chip-s$i'), findsOneWidget);
    }
    expect(_key('email-selector-chip-s11'), findsNothing);
    expect(find.byType(InputChip), findsNWidgets(11));
    final note = tester.widget<Text>(_key('email-selector-limit'));
    expect(note.data, 'Up to 10 selectors per check');
    await tester.tap(find.byTooltip('Remove s1'));
    await tester.pump();
    expect(_key('email-selector-limit'), findsNothing);
  });
}
