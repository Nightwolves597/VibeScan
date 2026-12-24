/// Models of the route inventory (M3), mirroring the contract's
/// `RoutesSummaryOut` and `RoutesPageOut`. Parsing is lenient: missing or
/// mistyped fields fall back to safe defaults and unknown keys are ignored.
library;

import 'package:flutter/foundation.dart' show immutable;

import 'models.dart';

int _int(Object? v) {
  if (v is num) return v.toInt();
  if (v is String) return int.tryParse(v) ?? 0;
  return 0;
}

int? _intOrNull(Object? v) => v is num ? v.toInt() : null;

bool _bool(Object? v) => v == true;

String _str(Object? v) {
  if (v is String) return v;
  return v == null ? '' : v.toString();
}

String? _strOrNull(Object? v) => v is String ? v : null;

List<String> _strList(Object? v) {
  if (v is! List) return const <String>[];
  return v.map((e) => e.toString()).toList(growable: false);
}

Map<String, Object?> _map(Object? v) {
  if (v is! Map) return <String, Object?>{};
  return Map<String, Object?>.from(v);
}

Map<String, int> _intMap(Object? v) {
  if (v is! Map) return <String, int>{};
  return v.map((k, val) => MapEntry(k.toString(), _int(val)));
}

List<T> _list<T>(Object? v, T Function(Map<String, Object?>) parse) {
  if (v is! List) return <T>[];
  return v
      .whereType<Map<Object?, Object?>>()
      .map((e) => parse(_map(e)))
      .toList(growable: false);
}

/// Display label per framework key (spec section 5.1).
const Map<String, String> kFrameworkLabels = <String, String>{
  'flask': 'Flask',
  'fastapi': 'FastAPI',
  'django': 'Django',
  'express': 'Express',
  'nextjs': 'Next.js',
  'sveltekit': 'SvelteKit',
  'nuxt': 'Nuxt',
};

/// `summary.routes`: the counts of a scan's route inventory.
@immutable
class RoutesSummary {
  const RoutesSummary({
    required this.status,
    this.reason,
    this.total = 0,
    this.apps = 0,
    this.byFramework = const <String, int>{},
    this.auth = const <String, int>{},
    this.unprotectedMutating = 0,
    this.sensitiveUnlimited = 0,
    this.unsupported = const <String>[],
    this.truncated = false,
  });

  /// `ran`, `partial`, `skipped`, `pending` or `not_run`.
  final String status;
  final String? reason;
  final int total;
  final int apps;
  final Map<String, int> byFramework;

  /// Routes per sign-in state (`explicit`, `global`, `none`, ...).
  final Map<String, int> auth;
  final int unprotectedMutating;
  final int sensitiveUnlimited;

  /// Labels of the frameworks found but not analysed (e.g. `PHP`).
  final List<String> unsupported;
  final bool truncated;

  factory RoutesSummary.fromJson(Map<String, Object?> json) {
    return RoutesSummary(
      status: _str(json['status']),
      reason: _strOrNull(json['reason']),
      total: _int(json['total']),
      apps: _int(json['apps']),
      byFramework: _intMap(json['by_framework']),
      auth: _intMap(json['auth']),
      unprotectedMutating: _int(json['unprotected_mutating']),
      sensitiveUnlimited: _int(json['sensitive_unlimited']),
      unsupported: _strList(json['unsupported']),
      truncated: _bool(json['truncated']),
    );
  }
}

/// The scan's `summary.routes`; null when the summary has none (scans from
/// before M3 and non-code scans) or it is not a JSON object.
RoutesSummary? routesSummaryOf(ScanSummary scan) {
  final routes = scan.summary?.raw['routes'];
  return routes is Map ? RoutesSummary.fromJson(_map(routes)) : null;
}

/// "49 routes in 5 apps · 46 with no sign-in check · 6 sensitive routes with
/// no rate limit"; the last two parts are left out when they are 0.
String routesSummaryLine(RoutesSummary s) {
  final routes = s.total == 1 ? 'route' : 'routes';
  final apps = s.apps == 1 ? 'app' : 'apps';
  final parts = <String>['${s.total} $routes in ${s.apps} $apps'];
  final open = s.auth['none'] ?? 0;
  if (open > 0) parts.add('$open with no sign-in check');
  final unlimited = s.sensitiveUnlimited;
  if (unlimited > 0) {
    final noun = unlimited == 1 ? 'route' : 'routes';
    parts.add('$unlimited sensitive $noun with no rate limit');
  }
  return parts.join(' · ');
}

/// One piece of evidence behind a route's state (a decorator, a middleware,
/// a config line).
@immutable
class RouteEvidence {
  const RouteEvidence({
    required this.marker,
    required this.scope,
    required this.strength,
    this.file,
    this.line,
  });

  final String marker;

  /// `route`, `router`, `app`, `middleware`, `body`, `config` or `edge`.
  final String scope;

  /// `explicit` or `heuristic`.
  final String strength;
  final String? file;
  final int? line;

  factory RouteEvidence.fromJson(Map<String, Object?> json) {
    return RouteEvidence(
      marker: _str(json['marker']),
      scope: _str(json['scope']),
      strength: _str(json['strength']),
      file: _strOrNull(json['file']),
      line: _intOrNull(json['line']),
    );
  }
}

/// A route's sign-in, rate-limit or CSRF state and its evidence.
@immutable
class RouteState {
  const RouteState({required this.state, required this.evidence});

  /// The state; `unknown` when the backend sent none.
  final String state;
  final List<RouteEvidence> evidence;

  factory RouteState.fromJson(Map<String, Object?> json) {
    return RouteState(
      state: _strOrNull(json['state']) ?? 'unknown',
      evidence: _list(json['evidence'], RouteEvidence.fromJson),
    );
  }
}

/// A finding linked to a route (through `evidence.route_ids`).
@immutable
class RouteFinding {
  const RouteFinding({
    required this.id,
    required this.ruleId,
    required this.title,
    required this.severity,
    required this.status,
  });

  final int id;
  final String ruleId;
  final String title;
  final String severity;
  final String status;

  factory RouteFinding.fromJson(Map<String, Object?> json) {
    return RouteFinding(
      id: _int(json['id']),
      ruleId: _str(json['rule_id']),
      title: _str(json['title']),
      severity: _str(json['severity']),
      status: _str(json['status']),
    );
  }
}

/// One route of the inventory (`RouteOut`).
@immutable
class RouteItem {
  const RouteItem({
    required this.id,
    required this.appId,
    required this.framework,
    required this.kind,
    required this.methods,
    required this.path,
    required this.pathStatus,
    this.handler,
    required this.file,
    required this.line,
    this.handlerLine,
    required this.auth,
    required this.rateLimit,
    required this.csrf,
    this.body = const <String>[],
    this.bodyLimit,
    this.mutating = false,
    this.classes = const <String>[],
    this.loginHandler = false,
    this.testCode = false,
    required this.confidence,
    this.findings = const <RouteFinding>[],
  });

  final String id;
  final String appId;
  final String framework;
  final String kind;
  final List<String> methods;
  final String path;
  final String pathStatus;
  final String? handler;
  final String file;
  final int line;
  final int? handlerLine;
  final RouteState auth;
  final RouteState rateLimit;
  final RouteState csrf;
  final List<String> body;
  final String? bodyLimit;
  final bool mutating;

  /// Route classes such as `login`, `admin`, `webhook`.
  final List<String> classes;
  final bool loginHandler;
  final bool testCode;
  final String confidence;

  /// At most 10, worst severity first.
  final List<RouteFinding> findings;

  factory RouteItem.fromJson(Map<String, Object?> json) {
    return RouteItem(
      id: _str(json['id']),
      appId: _str(json['app_id']),
      framework: _str(json['framework']),
      kind: _str(json['kind']),
      methods: _strList(json['methods']),
      path: _str(json['path']),
      pathStatus: _str(json['path_status']),
      handler: _strOrNull(json['handler']),
      file: _str(json['file']),
      line: _int(json['line']),
      handlerLine: _intOrNull(json['handler_line']),
      auth: RouteState.fromJson(_map(json['auth'])),
      rateLimit: RouteState.fromJson(_map(json['rate_limit'])),
      csrf: RouteState.fromJson(_map(json['csrf'])),
      body: _strList(json['body']),
      bodyLimit: _strOrNull(json['body_limit']),
      mutating: _bool(json['mutating']),
      classes: _strList(json['classes']),
      loginHandler: _bool(json['login_handler']),
      testCode: _bool(json['test_code']),
      confidence: _str(json['confidence']),
      findings: _list(json['findings'], RouteFinding.fromJson),
    );
  }
}

/// One web app found in the upload (`RouteAppOut`).
@immutable
class RouteApp {
  const RouteApp({
    required this.id,
    required this.framework,
    required this.root,
    required this.entryFile,
    required this.entryLine,
    required this.routes,
    this.guards = const <RouteEvidence>[],
    this.limiters = const <RouteEvidence>[],
    required this.csrfGlobal,
    this.mfaMarkers = const <String>[],
    this.idp = const <String>[],
  });

  final String id;
  final String framework;
  final String root;
  final String entryFile;
  final int entryLine;
  final int routes;

  /// App-wide sign-in checks (e.g. a `before_request` guard).
  final List<RouteEvidence> guards;

  /// App-wide rate limiters.
  final List<RouteEvidence> limiters;
  final String csrfGlobal;
  final List<String> mfaMarkers;
  final List<String> idp;

  factory RouteApp.fromJson(Map<String, Object?> json) {
    return RouteApp(
      id: _str(json['id']),
      framework: _str(json['framework']),
      root: _str(json['root']),
      entryFile: _str(json['entry_file']),
      entryLine: _int(json['entry_line']),
      routes: _int(json['routes']),
      guards: _list(json['guards'], RouteEvidence.fromJson),
      limiters: _list(json['limiters'], RouteEvidence.fromJson),
      csrfGlobal: _str(json['csrf_global']),
      mfaMarkers: _strList(json['mfa_markers']),
      idp: _strList(json['idp']),
    );
  }
}

/// A framework found in the upload that the analyzer does not read yet.
@immutable
class UnsupportedFramework {
  const UnsupportedFramework({
    required this.key,
    required this.label,
    required this.files,
    this.sampleFile,
  });

  final String key;
  final String label;
  final int files;
  final String? sampleFile;

  factory UnsupportedFramework.fromJson(Map<String, Object?> json) {
    return UnsupportedFramework(
      key: _str(json['key']),
      label: _str(json['label']),
      files: _int(json['files']),
      sampleFile: _strOrNull(json['sample_file']),
    );
  }
}

/// Whether a proxy config in the upload adds sign-in or rate limits.
@immutable
class RoutesEdge {
  const RoutesEdge({
    this.auth = false,
    this.limit = false,
    this.files = const <String>[],
  });

  final bool auth;
  final bool limit;
  final List<String> files;

  factory RoutesEdge.fromJson(Map<String, Object?> json) {
    return RoutesEdge(
      auth: _bool(json['auth']),
      limit: _bool(json['limit']),
      files: _strList(json['files']),
    );
  }
}

/// One page of `GET /api/scans/{id}/routes` (`RoutesPageOut`).
@immutable
class RoutesPage {
  const RoutesPage({
    required this.status,
    this.reason,
    required this.summary,
    this.apps = const <RouteApp>[],
    this.unsupported = const <UnsupportedFramework>[],
    this.edge = const RoutesEdge(),
    this.truncated = false,
    this.total = 0,
    this.items = const <RouteItem>[],
  });

  /// `ran`, `partial`, `skipped`, `pending` or `not_run`.
  final String status;
  final String? reason;

  /// The page's `summary`; its status falls back to the page's.
  final RoutesSummary summary;
  final List<RouteApp> apps;
  final List<UnsupportedFramework> unsupported;
  final RoutesEdge edge;
  final bool truncated;

  /// Routes after the filters (not only this page).
  final int total;
  final List<RouteItem> items;

  factory RoutesPage.fromJson(Map<String, Object?> json) {
    final status = _str(json['status']);
    final summary = _map(json['summary']);
    return RoutesPage(
      status: status,
      reason: _strOrNull(json['reason']),
      summary: RoutesSummary.fromJson({'status': status, ...summary}),
      apps: _list(json['apps'], RouteApp.fromJson),
      unsupported: _list(json['unsupported'], UnsupportedFramework.fromJson),
      edge: RoutesEdge.fromJson(_map(json['edge'])),
      truncated: _bool(json['truncated']),
      total: _int(json['total']),
      items: _list(json['items'], RouteItem.fromJson),
    );
  }
}
