/// Shared fixtures of the network module's tests (M5): the three API bodies
/// and a network scan built on the foundation's `fakeScan`.
library;

import 'package:vibescan_frontend/core/models.dart';

import '../../support/fakes.dart';

/// `GET /api/network/policy`, as the backend answers it by default.
const Map<String, Object?> kPolicyJson = {
  'enabled': true,
  'hard_off': false,
  'wording': {
    'version': 'net-v1',
    'explanation': 'A network check connects to a device and reads answers.',
    'statement': 'I own this device, or I have written permission to test it.',
    'public_text': '{host} ({ip}) is on the internet.',
  },
  'allowlist': ['vps.example.net'],
  'caps': {
    'loopback': {
      'concurrency': 8,
      'connections': 400,
      'http': 150,
      'tls': 32,
      'wall_s': 180.0,
    },
    'private': {
      'concurrency': 8,
      'connections': 400,
      'http': 150,
      'tls': 32,
      'wall_s': 180.0,
    },
    'public': {
      'concurrency': 4,
      'connections': 250,
      'http': 100,
      'tls': 24,
      'wall_s': 180.0,
    },
  },
  'ports': [
    {'port': 22, 'service': 'ssh', 'family': 'remote'},
    {'port': 80, 'service': 'http', 'family': 'web'},
    {'port': 443, 'service': 'https', 'family': 'web'},
    {'port': 6379, 'service': 'redis', 'family': 'database'},
    {'port': 5678, 'service': 'debugpy', 'family': 'debug_ai'},
  ],
  'never_send_ports': [102, 502, 515, 631, 5678, 9100, 20000, 47808],
  'local_tls': {'legacy_versions': true, 'weak_ciphers': true},
};

/// `GET /api/network/self`.
const Map<String, Object?> kSelfJson = {
  'label': 'This computer',
  'addresses': [
    {'ip': '192.168.1.14', 'interface': 'en0'},
  ],
  'listeners': 9,
  'listeners_source': 'psutil',
};

/// `GET /api/scans/{id}/network` of a finished check of `nas.local`.
const Map<String, Object?> kResultJson = {
  'version': 1,
  'target': {
    'mode': 'host',
    'label': 'nas.local',
    'host': 'nas.local',
    'ip': '192.168.1.20',
    'scope': 'private',
  },
  'probes': {'banners': true, 'http': true, 'tls': true, 'rate_limit': true},
  'custom_ports': <int>[],
  'caps': {
    'concurrency': 8,
    'connections': 400,
    'http': 150,
    'tls': 32,
    'wall_s': 180.0,
  },
  'local_tls': {'legacy_versions': false, 'weak_ciphers': true},
  'listeners_source': null,
  'targets': [
    {
      'ip': '192.168.1.20',
      'label': 'nas.local',
      'reachable': true,
      'counts': {'open': 4, 'closed': 52, 'filtered': 1},
      'ports': [
        {
          'port': 22,
          'state': 'open',
          'service': 'ssh',
          'product': 'OpenSSH',
          'version': '9.6',
          'banner': 'SSH-2.0-OpenSSH_9.6',
          'bind': null,
          'process': null,
          'scheme': null,
          'finding_ids': <int>[],
        },
        {
          'port': 6379,
          'state': 'open',
          'service': 'redis',
          'product': 'Redis',
          'version': null,
          'banner': '+PONG',
          'bind': null,
          'process': null,
          'scheme': null,
          'finding_ids': [7],
        },
        {
          'port': 443,
          'state': 'open',
          'service': 'https',
          'product': 'nginx',
          'version': '1.24.0',
          'banner': null,
          'bind': null,
          'process': null,
          'scheme': 'https',
          'http': {
            'status': 200,
            'server': 'nginx/1.24.0',
            'title': 'NAS',
            'paths': <Object?>[],
          },
          'tls': {
            'grade': 'B?',
            'versions': {
              'tls1_3': 'not_offered',
              'tls1_2': 'offered',
              'tls1_1': 'unavailable',
              'tls1_0': 'unavailable',
            },
            'negotiated': {
              'version': 'TLSv1.2',
              'cipher': 'ECDHE-RSA-AES128-GCM-SHA256',
            },
            'weak': {'broken': 'not_offered', 'static_rsa': 'not_offered'},
            'cert': {
              'subject': 'CN=nas.local',
              'issuer': 'CN=nas.local',
              'sans': ['nas.local'],
              'not_before': '2026-01-01T00:00:00Z',
              'not_after': '2027-01-01T00:00:00Z',
              'days_left': 57,
              'key': 'RSA 2048',
              'sig_hash': 'sha256',
              'self_signed': true,
              'trusted': false,
              'name_ok': true,
            },
          },
          'finding_ids': [8, 9],
        },
        {
          'port': 8080,
          'state': 'open',
          'service': 'http',
          'product': null,
          'version': null,
          'banner': null,
          'bind': null,
          'process': null,
          'scheme': 'http',
          'http': {
            'status': 200,
            'server': null,
            'title': 'Dashboard',
            'paths': [
              {
                'path': '/.env',
                'method': 'GET',
                'status': 200,
                'class': 'exposed',
                'signature': 'dotenv',
              },
              {
                'path': '/admin',
                'method': 'GET',
                'status': 404,
                'class': 'absent',
                'signature': null,
              },
            ],
          },
          'finding_ids': [10],
        },
      ],
    },
  ],
  'rate_limit': {
    'path': '/login',
    'outcome': 'not_observed',
    'requests': 20,
    'first_429_at': null,
    'headers': <String>[],
  },
  'egress': {
    'connections': 84,
    'handshakes': 8,
    'http_requests': 31,
    'dns_lookups': 1,
    'bytes_out': 5120,
    'bytes_in': 20480,
    'denied': 0,
  },
  'timings': {'net_ports': 2.5},
  'attestation': {
    'text_version': 'net-v1',
    'created_at': '2026-11-04T12:00:00Z',
    'scope': 'private',
    'confirmed_public': false,
  },
};

/// A network scan: `mode` is the target mode (`host` checks `nas.local` on
/// the local network, `this_machine` checks this computer); `rateLimit` is the
/// `target.rate_limit` flag the step list reads. [summary] and [error] are
/// passed through to `fakeScan`.
ScanSummary fakeNetworkScan({
  String status = 'done',
  String phase = 'done',
  String mode = 'host',
  bool rateLimit = false,
  RiskSummary? summary,
  String? error,
}) {
  final host = mode == 'host';
  return fakeScan(
    id: 'net1',
    mode: 'network',
    status: status,
    phase: phase,
    progress: status == 'done' ? 100 : 40,
    error: error,
    summary: summary,
    projectId: null,
    projectName: null,
    codeAvailable: false,
    kind: 'network',
    target: <String, Object?>{
      'mode': mode,
      'label': host ? 'nas.local' : 'This computer',
      'host': host ? 'nas.local' : null,
      'target_key': host ? 'nas.local' : 'this_machine',
      'scope': host ? 'private' : 'loopback',
      'rate_limit': rateLimit,
    },
  );
}
