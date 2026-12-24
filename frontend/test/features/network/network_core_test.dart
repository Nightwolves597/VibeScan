import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/features/network/network_api.dart';
import 'package:vibescan_frontend/features/network/network_copy.dart';
import 'package:vibescan_frontend/features/network/network_models.dart';

import '../../support/harness.dart';
import 'network_fixtures.dart';

const _coverage = {
  'probe_off': 'turned off for this check',
  'no_http_service': 'no web service answered',
  'no_login_page': 'no login page found',
  'target_unreachable': 'the device did not answer',
  'cap_reached': 'connection limit reached',
  'time_limit': 'time limit reached',
  'tls_probe_limited': 'old TLS versions could not be tested on this computer',
  'server_errors': 'stopped because the server returned errors',
  'not_applicable': 'VibeScan never load-tests a device',
};

void main() {
  test('the result document parses ports, TLS, findings and rate limit', () {
    final result = NetworkResult.fromJson(kResultJson);
    final ports = result.targets.single.ports;
    expect(ports.map((p) => p.port), [22, 6379, 443, 8080]);
    expect(ports[0].product, 'OpenSSH');
    expect(ports[2].tls!.grade, 'B?');
    expect(ports[2].tls!.limited, isTrue);
    expect(ports[2].tls!.cert!.selfSigned, isTrue);
    expect(ports[1].findingIds, [7]);
    final paths = ports[3].http!.paths;
    expect(paths.map((p) => p.path), ['/.env', '/admin']);
    expect(paths.map((p) => p.cls), ['exposed', 'absent']);
    expect(result.rateLimit!.outcome, 'not_observed');
    expect(result.rateLimit!.requests, 20);
    expect(result.scope, 'private');
    expect(result.attestedAt, '2026-11-04T12:00:00Z');
    expect(result.egress['connections'], 84);
    expect(result.truncated, isFalse);
  });

  test('grades are limited only as a letter plus a question mark', () {
    expect(const TlsInfo(grade: 'A').limited, isFalse);
    expect(const TlsInfo(grade: '?').limited, isFalse);
    expect(const TlsInfo(grade: 'C?').limited, isTrue);
  });

  test('a banner with a bidi override is shown escaped', () {
    final row = PortRow.fromJson(const {'port': 22, 'banner': 'x\u202Ey'});
    expect(row.banner, 'x\u202Ey');
    expect(row.displayBanner, r'x\u202Ey');
  });

  test('missing fields fall back to defaults', () {
    final policy = NetworkPolicy.fromJson(const <String, Object?>{});
    expect(policy.enabled, isTrue);
    expect(policy.hardOff, isFalse);
    expect(policy.allowlist, isEmpty);
    expect(policy.ports, isEmpty);
    expect(policy.neverSendPorts, isEmpty);
    expect(policy.caps, isEmpty);
    expect(policy.legacyTls, isNull);
    final full = NetworkPolicy.fromJson(kPolicyJson);
    expect(full.wordingVersion, 'net-v1');
    expect(full.allowlist, ['vps.example.net']);
    expect(full.caps['public']!.connections, 250);
    expect(full.caps['private']!.wallS, 180);
    expect(full.legacyTls, isTrue);
    final self = NetworkSelf.fromJson(kSelfJson);
    expect(self.addresses.single.ip, '192.168.1.14');
    expect(self.listeners, 9);
    expect(NetworkResult.fromJson(null).targets, isEmpty);
  });

  test('network calls hit their routes with the VibeScan header', () async {
    final log = <http.Request>[];
    final api = apiWith(
      recordingClient(
        log,
        (req) => switch (req.url.path) {
          '/api/network/policy' => kPolicyJson,
          '/api/network/self' => kSelfJson,
          '/api/scans/net1/network' => kResultJson,
          _ => {
            'allowlist': ['vps.example.net'],
          },
        },
      ),
    );
    final left = await api.removeAllowedServer('vps.example.net');
    expect(left, ['vps.example.net']);
    expect(log.last.method, 'DELETE');
    expect(log.last.url.path, '/api/network/allowlist/vps.example.net');
    expect(log.last.headers['X-VibeScan'], '1');
    await api.addAllowedServer('vps.example.net');
    expect(log.last.method, 'POST');
    expect(log.last.url.path, '/api/network/allowlist');
    expect(log.last.body, '{"host":"vps.example.net","confirm":true}');
    expect((await api.networkPolicy()).allowlist, ['vps.example.net']);
    expect((await api.networkSelf()).listeners, 9);
    expect((await api.networkResult('net1')).targets, hasLength(1));
    expect(log.every((r) => r.headers['X-VibeScan'] == '1'), isTrue);
  });

  test('coverage reasons have network copy', () {
    for (final MapEntry(:key, :value) in _coverage.entries) {
      expect(networkCoverageCopy(key), value, reason: key);
    }
    expect(networkCoverageCopy('no_detector'), isNull);
  });

  test('scopes read in plain words', () {
    expect(scopeLabel('loopback'), 'This computer');
    expect(scopeLabel('private'), 'Local network');
    expect(scopeLabel('public'), 'Internet');
  });

  test('host syntax hints follow the server rule order', () {
    const url = 'Type only the device name or IP, without http:// or a path';
    const port = 'Leave the port out; add extra ports below';
    const one = 'VibeScan checks one device at a time';
    const spelling = 'Check the spelling';
    expect(hostSyntaxHint('http://x'), url);
    expect(hostSyntaxHint('nas.local/admin'), url);
    expect(hostSyntaxHint('user@nas'), url);
    expect(hostSyntaxHint('nas.local:8080'), port);
    expect(hostSyntaxHint('[::1]:8080'), port);
    expect(hostSyntaxHint('10.0.0.0/24'), one);
    expect(hostSyntaxHint('10.0.0.1-9'), one);
    expect(hostSyntaxHint('a.lan,b.lan'), one);
    expect(hostSyntaxHint('nas local'), one);
    expect(hostSyntaxHint(''), spelling);
    expect(hostSyntaxHint('a' * 254), spelling);
    expect(hostSyntaxHint('nas\u202E.local'), spelling);
    expect(hostSyntaxHint('fe80::1%en0'), spelling);
    expect(hostSyntaxHint('-nas.local'), spelling);
    expect(hostSyntaxHint('${'a' * 64}.lan'), spelling);
    expect(hostSyntaxHint('nas.local'), isNull);
    expect(hostSyntaxHint('NAS.Local.'), isNull);
    expect(hostSyntaxHint('192.168.1.20'), isNull);
    expect(hostSyntaxHint('[::1]'), isNull);
    expect(hostSyntaxHint('bücher.example'), isNull);
  });

  test('every network rule has a short title', () {
    expect(kNetworkRuleTitles.length, 40);
    expect(
      kNetworkRuleTitles['datastore_no_auth'],
      'Database answers without a password',
    );
    expect(kNetworkRuleTitles.values.every((t) => t.isNotEmpty), isTrue);
  });

  test('step labels and fixed copy', () {
    expect(kNetworkStepLabels['net_tls'], 'Encryption');
    expect(kNetworkStepLabels.length, 10);
    expect(kNeverSendNote, 'connect only');
    expect(kTlsLimitedTooltip, networkCoverageCopy('tls_probe_limited'));
  });

  test('the fake network scan carries its target', () {
    final scan = fakeNetworkScan(mode: 'this_machine', rateLimit: true);
    expect(scan.kind, 'network');
    expect(scan.target!['mode'], 'this_machine');
    expect(scan.target!['rate_limit'], isTrue);
    expect(fakeNetworkScan().target!['label'], 'nas.local');
  });
}
