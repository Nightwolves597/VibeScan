/// Models of the network module (M5): `GET /api/network/policy`,
/// `GET /api/network/self` and `GET /api/scans/{id}/network`. Parsing is
/// lenient: missing or mistyped fields fall back to safe defaults so one odd
/// row never blanks the whole table. Fields keep the server's text; widgets
/// show discovered strings through the `display*` getters (or
/// `escapeControlChars`), never raw.
library;

import 'package:flutter/foundation.dart' show immutable;

import '../../core/models.dart' show escapeControlChars;

int _int(Object? v, [int fallback = 0]) {
  if (v is num) return v.toInt();
  if (v is String) return int.tryParse(v) ?? fallback;
  return fallback;
}

int? _intOrNull(Object? v) => v is num ? v.toInt() : null;

double _double(Object? v, [double fallback = 0]) {
  return v is num ? v.toDouble() : fallback;
}

bool _bool(Object? v, [bool fallback = false]) => v is bool ? v : fallback;

bool? _boolOrNull(Object? v) => v is bool ? v : null;

String _str(Object? v, [String fallback = '']) {
  if (v is String) return v;
  return v == null ? fallback : v.toString();
}

String? _strOrNull(Object? v) => v is String ? v : null;

Map<String, Object?> _map(Object? v) {
  if (v is! Map) return <String, Object?>{};
  return Map<String, Object?>.from(v);
}

List<String> _strList(Object? v) {
  if (v is! List) return const <String>[];
  return v.whereType<String>().toList(growable: false);
}

List<int> _intList(Object? v) {
  if (v is! List) return const <int>[];
  return v.whereType<num>().map((e) => e.toInt()).toList(growable: false);
}

List<T> _list<T>(Object? v, T Function(Map<String, Object?>) parse) {
  if (v is! List) return <T>[];
  return v
      .whereType<Map<Object?, Object?>>()
      .map((e) => parse(_map(e)))
      .toList(growable: false);
}

Map<String, String> _strMap(Object? v) {
  final out = <String, String>{};
  for (final MapEntry(:key, :value) in _map(v).entries) {
    if (value is String) out[key] = value;
  }
  return out;
}

Map<String, int> _intMap(Object? v) {
  final out = <String, int>{};
  for (final MapEntry(:key, :value) in _map(v).entries) {
    if (value is num) out[key] = value.toInt();
  }
  return out;
}

/// [parse] of [v] when it is a JSON object, else null.
T? _maybe<T>(Object? v, T Function(Object?) parse) {
  return v is Map ? parse(v) : null;
}

String? _escaped(String? text) {
  return text == null ? null : escapeControlChars(text);
}

/// One scope's caps (`caps.<scope>` of the policy).
@immutable
class NetworkCaps {
  const NetworkCaps({
    this.concurrency = 0,
    this.connections = 0,
    this.http = 0,
    this.tls = 0,
    this.wallS = 0,
  });

  /// Connections open at the same time.
  final int concurrency;

  /// Connect attempts per scan.
  final int connections;

  /// HTTP requests per scan.
  final int http;

  /// TLS handshakes per scan.
  final int tls;

  /// Wall-clock limit of one scan, in seconds.
  final double wallS;

  factory NetworkCaps.fromJson(Object? json) {
    final m = _map(json);
    return NetworkCaps(
      concurrency: _int(m['concurrency']),
      connections: _int(m['connections']),
      http: _int(m['http']),
      tls: _int(m['tls']),
      wallS: _double(m['wall_s']),
    );
  }
}

/// One port of the curated plan (`ports[]` of the policy).
@immutable
class PlanPort {
  const PlanPort({required this.port, this.service = '', this.family = ''});

  final int port;
  final String service;
  final String family;

  factory PlanPort.fromJson(Object? json) {
    final m = _map(json);
    return PlanPort(
      port: _int(m['port']),
      service: _str(m['service']),
      family: _str(m['family']),
    );
  }
}

/// `GET /api/network/policy`: the switch, the allow-list, caps and the port
/// plan. An empty body reads as "on, nothing listed".
@immutable
class NetworkPolicy {
  const NetworkPolicy({
    this.enabled = true,
    this.hardOff = false,
    this.wordingVersion = '',
    this.allowlist = const <String>[],
    this.caps = const <String, NetworkCaps>{},
    this.ports = const <PlanPort>[],
    this.neverSendPorts = const <int>[],
    this.legacyTls,
    this.weakCiphers,
  });

  /// The stored `network_enabled` setting.
  final bool enabled;

  /// `VIBESCAN_NETWORK_OFF` is set: the switch cannot turn checks on.
  final bool hardOff;

  /// `wording.version` of the ownership text (e.g. `net-v1`).
  final String wordingVersion;

  /// Public servers the owner listed (sorted by the server).
  final List<String> allowlist;

  /// Caps per scope: `loopback`, `private`, `public`.
  final Map<String, NetworkCaps> caps;

  /// The curated port plan, in plan order.
  final List<PlanPort> ports;

  /// Ports that are only connected to, never sent anything.
  final List<int> neverSendPorts;

  /// Whether TLS 1.0/1.1 can be tested on this computer; null when unknown.
  final bool? legacyTls;

  /// Whether weak ciphers can be tested on this computer; null when unknown.
  final bool? weakCiphers;

  factory NetworkPolicy.fromJson(Object? json) {
    final m = _map(json);
    final caps = <String, NetworkCaps>{};
    for (final MapEntry(:key, :value) in _map(m['caps']).entries) {
      caps[key] = NetworkCaps.fromJson(value);
    }
    final localTls = _map(m['local_tls']);
    return NetworkPolicy(
      enabled: _bool(m['enabled'], true),
      hardOff: _bool(m['hard_off']),
      wordingVersion: _str(_map(m['wording'])['version']),
      allowlist: _strList(m['allowlist']),
      caps: caps,
      ports: _list(m['ports'], PlanPort.fromJson),
      neverSendPorts: _intList(m['never_send_ports']),
      legacyTls: _boolOrNull(localTls['legacy_versions']),
      weakCiphers: _boolOrNull(localTls['weak_ciphers']),
    );
  }
}

({String ip, String interface}) _address(Map<String, Object?> a) {
  return (ip: _str(a['ip']), interface: _str(a['interface']));
}

/// `GET /api/network/self`: what "This computer" means right now.
@immutable
class NetworkSelf {
  const NetworkSelf({
    this.label = 'This computer',
    this.addresses = const <({String ip, String interface})>[],
    this.listeners = 0,
    this.listenersSource,
  });

  final String label;

  /// LAN addresses with their interface names.
  final List<({String ip, String interface})> addresses;

  /// How many programs listen for connections.
  final int listeners;

  /// `psutil`, `netstat`, or null when neither could be read.
  final String? listenersSource;

  factory NetworkSelf.fromJson(Object? json) {
    final m = _map(json);
    return NetworkSelf(
      label: _str(m['label'], 'This computer'),
      addresses: _list(m['addresses'], _address),
      listeners: _int(m['listeners']),
      listenersSource: _strOrNull(m['listeners_source']),
    );
  }
}

/// One well-known page the HTTP phase loaded.
@immutable
class HttpPathRow {
  const HttpPathRow({
    required this.path,
    this.method = 'GET',
    this.cls = '',
    this.status,
    this.signature,
  });

  final String path;
  final String method;

  /// `exposed`, `absent`, `protected`, `redirect` or `error` (`class`).
  final String cls;
  final int? status;
  final String? signature;

  String get displayPath => escapeControlChars(path);

  factory HttpPathRow.fromJson(Object? json) {
    final m = _map(json);
    return HttpPathRow(
      path: _str(m['path']),
      method: _str(m['method'], 'GET'),
      cls: _str(m['class'] ?? m['cls']),
      status: _intOrNull(m['status']),
      signature: _strOrNull(m['signature']),
    );
  }
}

/// What a port's web service answered.
@immutable
class HttpInfo {
  const HttpInfo({
    this.status,
    this.server,
    this.title,
    this.paths = const <HttpPathRow>[],
  });

  final int? status;
  final String? server;
  final String? title;
  final List<HttpPathRow> paths;

  String? get displayServer => _escaped(server);
  String? get displayTitle => _escaped(title);

  factory HttpInfo.fromJson(Object? json) {
    final m = _map(json);
    return HttpInfo(
      status: _intOrNull(m['status']),
      server: _strOrNull(m['server']),
      title: _strOrNull(m['title']),
      paths: _list(m['paths'], HttpPathRow.fromJson),
    );
  }
}

/// Facts of the certificate a TLS port presented.
@immutable
class CertInfo {
  const CertInfo({
    this.subject,
    this.issuer,
    this.notAfter,
    this.sans = const <String>[],
    this.daysLeft,
    this.key,
    this.sigHash,
    this.selfSigned = false,
    this.trusted,
    this.nameOk,
  });

  final String? subject;
  final String? issuer;
  final String? notAfter;
  final List<String> sans;
  final int? daysLeft;

  /// e.g. `RSA 2048` or `EC P-256`.
  final String? key;
  final String? sigHash;
  final bool selfSigned;
  final bool? trusted;
  final bool? nameOk;

  String? get displaySubject => _escaped(subject);
  String? get displayIssuer => _escaped(issuer);
  List<String> get displaySans => sans.map(escapeControlChars).toList();

  factory CertInfo.fromJson(Object? json) {
    final m = _map(json);
    return CertInfo(
      subject: _strOrNull(m['subject']),
      issuer: _strOrNull(m['issuer']),
      notAfter: _strOrNull(m['not_after']),
      sans: _strList(m['sans']),
      daysLeft: _intOrNull(m['days_left']),
      key: _strOrNull(m['key']),
      sigHash: _strOrNull(m['sig_hash']),
      selfSigned: _bool(m['self_signed']),
      trusted: _boolOrNull(m['trusted']),
      nameOk: _boolOrNull(m['name_ok']),
    );
  }
}

/// A TLS port's assessment.
@immutable
class TlsInfo {
  const TlsInfo({
    this.grade = '?',
    this.versions = const <String, String>{},
    this.negotiatedVersion,
    this.cipher,
    this.cert,
  });

  /// `A`..`F`, `?` when not assessed, or a letter plus `?` when old versions
  /// could not be tested on this computer.
  final String grade;

  /// `tls1_3` .. `tls1_0` → `offered`, `not_offered`, `unavailable` or
  /// `not_tested`.
  final Map<String, String> versions;
  final String? negotiatedVersion;
  final String? cipher;
  final CertInfo? cert;

  /// The grade is a letter plus `?`: old TLS versions were not testable.
  bool get limited => grade.endsWith('?') && grade.length == 2;

  factory TlsInfo.fromJson(Object? json) {
    final m = _map(json);
    final negotiated = _map(m['negotiated']);
    return TlsInfo(
      grade: _str(m['grade'], '?'),
      versions: _strMap(m['versions']),
      negotiatedVersion: _strOrNull(negotiated['version']),
      cipher: _strOrNull(negotiated['cipher']),
      cert: _maybe(m['cert'], CertInfo.fromJson),
    );
  }
}

/// One checked port of a target.
@immutable
class PortRow {
  const PortRow({
    required this.port,
    this.state = 'open',
    this.service = 'unknown',
    this.product,
    this.version,
    this.banner,
    this.bind,
    this.process,
    this.scheme,
    this.http,
    this.tls,
    this.findingIds = const <int>[],
  });

  final int port;

  /// `open`, `closed`, `filtered` or `skipped`.
  final String state;
  final String service;
  final String? product;
  final String? version;
  final String? banner;

  /// This computer only: `all`/`exposed` or `loopback`.
  final String? bind;
  final String? process;

  /// `http`, `https` or null.
  final String? scheme;
  final HttpInfo? http;
  final TlsInfo? tls;

  /// This scan's findings on this port (computed by the server).
  final List<int> findingIds;

  String get displayService => escapeControlChars(service);
  String? get displayProduct => _escaped(product);
  String? get displayVersion => _escaped(version);
  String? get displayBanner => _escaped(banner);
  String? get displayProcess => _escaped(process);

  factory PortRow.fromJson(Object? json) {
    final m = _map(json);
    return PortRow(
      port: _int(m['port']),
      state: _str(m['state'], 'open'),
      service: _str(m['service'], 'unknown'),
      product: _strOrNull(m['product']),
      version: _strOrNull(m['version']),
      banner: _strOrNull(m['banner']),
      bind: _strOrNull(m['bind']),
      process: _strOrNull(m['process']),
      scheme: _strOrNull(m['scheme']),
      http: _maybe(m['http'], HttpInfo.fromJson),
      tls: _maybe(m['tls'], TlsInfo.fromJson),
      findingIds: _intList(m['finding_ids']),
    );
  }
}

/// One checked device (an address of the target).
@immutable
class TargetRow {
  const TargetRow({
    required this.ip,
    this.label = '',
    this.reachable = true,
    this.open = 0,
    this.closed = 0,
    this.filtered = 0,
    this.ports = const <PortRow>[],
  });

  final String ip;
  final String label;
  final bool reachable;
  final int open;
  final int closed;
  final int filtered;

  /// Open ports (and custom closed/filtered ones); the rest are counted only.
  final List<PortRow> ports;

  String get displayIp => escapeControlChars(ip);
  String get displayLabel => escapeControlChars(label);

  factory TargetRow.fromJson(Object? json) {
    final m = _map(json);
    final counts = _map(m['counts']);
    return TargetRow(
      ip: _str(m['ip']),
      label: _str(m['label']),
      reachable: _bool(m['reachable'], true),
      open: _int(counts['open']),
      closed: _int(counts['closed']),
      filtered: _int(counts['filtered']),
      ports: _list(m['ports'], PortRow.fromJson),
    );
  }
}

/// The rate-limit probe's outcome (`rate_limit`).
@immutable
class RateLimitInfo {
  const RateLimitInfo({
    required this.path,
    required this.outcome,
    this.requests = 0,
    this.first429At,
  });

  final String path;

  /// `limited`, `headers_only`, `not_observed` or `stopped`.
  final String outcome;
  final int requests;

  /// The probe request that first answered 429, when one did.
  final int? first429At;

  String get displayPath => escapeControlChars(path);

  factory RateLimitInfo.fromJson(Object? json) {
    final m = _map(json);
    return RateLimitInfo(
      path: _str(m['path']),
      outcome: _str(m['outcome']),
      requests: _int(m['requests']),
      first429At: _intOrNull(m['first_429_at']),
    );
  }
}

/// True when one target of [targets] says it was cut (`truncated: true`).
bool _anyTruncated(Object? targets) {
  if (targets is! List) return false;
  for (final t in targets) {
    if (t is Map && t['truncated'] == true) return true;
  }
  return false;
}

/// `GET /api/scans/{id}/network`: the Targets & ports document.
@immutable
class NetworkResult {
  const NetworkResult({
    this.targets = const <TargetRow>[],
    this.rateLimit,
    this.egress = const <String, int>{},
    this.attestedAt,
    this.scope = '',
    this.confirmedPublic = false,
    this.truncated = false,
  });

  final List<TargetRow> targets;
  final RateLimitInfo? rateLimit;

  /// Connection totals: `connections`, `handshakes`, `http_requests`, ...
  final Map<String, int> egress;

  /// When the owner confirmed ownership (`attestation.created_at`).
  final String? attestedAt;

  /// `loopback`, `private` or `public` (empty when unknown).
  final String scope;
  final bool confirmedPublic;

  /// Some ports were left out to keep the stored document small.
  final bool truncated;

  factory NetworkResult.fromJson(Object? json) {
    final m = _map(json);
    final attestation = _map(m['attestation']);
    return NetworkResult(
      targets: _list(m['targets'], TargetRow.fromJson),
      rateLimit: _maybe(m['rate_limit'], RateLimitInfo.fromJson),
      egress: _intMap(m['egress']),
      attestedAt: _strOrNull(attestation['created_at']),
      scope: _str(attestation['scope'] ?? _map(m['target'])['scope']),
      confirmedPublic: _bool(attestation['confirmed_public']),
      truncated: _bool(m['truncated']) || _anyTruncated(m['targets']),
    );
  }
}
