import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/features/email/email_api.dart';
import 'package:vibescan_frontend/features/email/email_models.dart';
import 'package:vibescan_frontend/features/scan_kinds/attestation_panel.dart';

import '../../support/harness.dart';

const Map<String, Object?> _status = {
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

const Map<String, Object?> _diagnostics = {
  'extra': {
    'dns': {
      'queries': [
        {
          'qname': 'shop.dev',
          'qtype': 'TXT',
          'transport': 'udp',
          'resolver': '127.0.0.1',
          'rcode': 'NOERROR',
          'answers': 1,
          'ms': 3,
          'outcome': 'ok',
        },
      ],
    },
  },
};

const Map<String, Object?> _preview = {
  'domains': [
    {
      'domain': 'shop.dev',
      'records': [],
      'not_provided': ['dkim'],
      'selectors_from_headers': [],
    },
  ],
  'unattributed': 0,
  'unrecognised_lines': 0,
  'warnings': [],
};

/// The newest check of each asked-for domain; `none.dev` was never checked.
Map<String, Object?> _checks(http.Request req) {
  final domain = req.url.queryParameters['domain']!;
  if (domain == 'none.dev') return {'items': <Object?>[]};
  final item = {'domain': domain.toLowerCase(), 'scan_id': 's1', 'grade': 'B'};
  return {
    'items': [item],
  };
}

Object? _respond(http.Request req) {
  return switch (req.url.path) {
    '/api/email/checks' => _checks(req),
    '/api/email/preview' => _preview,
    '/api/scans' => {'scan_id': 's9'},
    '/api/scans/s1/diagnostics' => _diagnostics,
    '/api/scans/s2/diagnostics' => {'extra': <String, Object?>{}},
    _ => _status,
  };
}

void main() {
  test('API calls use the right paths and bodies', () async {
    final log = <http.Request>[];
    final api = apiWith(recordingClient(log, _respond));
    expect((await api.emailStatus()).limits.maxQueries, 120);
    expect(log.single.url.path, '/api/email/status');
    final checks = await api.emailChecks(['a.dev', 'none.dev', 'B.dev']);
    final asked = log.skip(1).map((r) => r.url.queryParametersAll['domain']);
    expect(asked, [
      ['a.dev'],
      ['none.dev'],
      ['B.dev'],
    ]);
    expect(checks.map((c) => c.domain), ['a.dev', 'b.dev']);
    expect(checks.first.grade, 'B');
    log.clear();
    const draft = EmailTargetDraft(
      domains: ['shop.dev'],
      mode: 'live',
      pasted: 'x',
      declaredAbsent: {
        'shop.dev': ['dmarc'],
      },
      selectors: [],
    );
    const att = AttestationValue(owned: true, textVersion: 'email-v1');
    expect(await api.startEmailCheck(draft, att), 's9');
    final sent = jsonDecode(log.single.body) as Map<String, Object?>;
    expect(sent['kind'], 'email');
    expect(sent['target'], {
      'domains': ['shop.dev'],
      'mode': 'live',
      'selectors': <Object?>[],
      'source_scan_id': null,
    });
    expect(sent['attestation'], {
      'owned': true,
      'text_version': 'email-v1',
      'confirmed_public': false,
    });
    expect((await api.dnsQueries('s1')).single.outcome, 'ok');
    expect(log.last.url.path, '/api/scans/s1/diagnostics');
    expect(await api.dnsQueries('s2'), isEmpty);
    expect(log.every((r) => r.headers['X-VibeScan'] == '1'), isTrue);
  });

  test('the preview posts the domains and the pasted text', () async {
    final log = <http.Request>[];
    final api = apiWith(recordingClient(log, _respond));
    final preview = await api.emailPreview(['shop.dev'], 'v=spf1 -all');
    expect(preview.domains.single.notProvided, ['dkim']);
    expect(log.single.method, 'POST');
    expect(jsonDecode(log.single.body), {
      'domains': ['shop.dev'],
      'pasted': 'v=spf1 -all',
    });
    expect(await api.emailChecks(<String>[]), isEmpty);
    expect(log, hasLength(1));
  });

  test('a body that is not a JSON object is a bad response', () async {
    final api = apiWith(recordingClient(<http.Request>[], (_) => 'junk'));
    await expectLater(api.emailStatus(), throwsA(_badResponse));
    await expectLater(api.dnsQueries('s1'), throwsA(_badResponse));
    await expectLater(api.emailChecks(['a.dev']), throwsA(_badResponse));
    await expectLater(api.dnsQueries('..'), throwsA(isA<ApiException>()));
  });
}

bool _isBadResponse(Object? e) {
  return e is ApiException && e.status == 200 && e.code == 'bad_response';
}

final Matcher _badResponse = predicate(_isBadResponse);
