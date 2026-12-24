import 'package:vibescan_frontend/core/models.dart';

import 'fakes.dart';

/// Classes whose routes need a rate limit (`RATE_CLASSES`).
const Set<String> _rateClasses = {'login', 'reset', 'otp', 'signup', 'payment'};

/// Evidence markers by state field, used when a state is a protected one.
const Map<String, String> _markers = <String, String>{
  'auth': '@login_required',
  'rate_limit': '@limiter.limit',
  'csrf': 'CSRFProtect',
};

const Set<String> _bareStates = {'none', 'unknown', 'not_needed'};

Map<String, Object?> _state(String field, String state) {
  if (_bareStates.contains(state)) {
    return <String, Object?>{'state': state, 'evidence': const <Object>[]};
  }
  final evidence = <String, Object?>{
    'marker': _markers[field],
    'scope': state == 'global' ? 'app' : 'route',
    'strength': state == 'heuristic' ? 'heuristic' : 'explicit',
    'file': 'app.py',
    'line': 9,
  };
  return <String, Object?>{
    'state': state,
    'evidence': [evidence],
  };
}

/// Raw `RouteOut` JSON for MockClient-backed tests; the default is an
/// unprotected, unlimited `POST /login` of a Flask app at app.py:10.
Map<String, Object?> routeJson({
  String id = 'rt_000000000001',
  String path = '/login',
  List<String> methods = const ['POST'],
  String auth = 'none',
  String rateLimit = 'none',
  String csrf = 'unknown',
  List<String> classes = const ['login'],
  bool mutating = true,
  List<Map<String, Object?>> findings = const [],
}) {
  return <String, Object?>{
    'id': id,
    'app_id': 'ap_00000001',
    'framework': 'flask',
    'kind': 'route',
    'methods': methods,
    'path': path,
    'path_status': 'resolved',
    'handler': 'login',
    'file': 'app.py',
    'line': 10,
    'handler_line': 11,
    'auth': _state('auth', auth),
    'rate_limit': _state('rate_limit', rateLimit),
    'csrf': _state('csrf', csrf),
    'body': const <String>['form'],
    'body_limit': null,
    'mutating': mutating,
    'classes': classes,
    'login_handler': classes.contains('login'),
    'test_code': false,
    'confidence': 'high',
    'findings': findings,
  };
}

String? _stateOf(Map<String, Object?> item, String field) {
  final state = item[field];
  return state is Map ? state['state'] as String? : null;
}

bool _sensitiveUnlimited(Map<String, Object?> item) {
  final classes = item['classes'];
  final sensitive = classes is List && classes.any(_rateClasses.contains);
  return sensitive && _stateOf(item, 'rate_limit') == 'none';
}

const Map<String, Object?> _php = <String, Object?>{
  'key': 'php',
  'label': 'PHP',
  'files': 3,
  'sample_file': 'legacy/index.php',
};

Map<String, Object?> _app(int routes) {
  return <String, Object?>{
    'id': 'ap_00000001',
    'framework': 'flask',
    'root': '.',
    'entry_file': 'app.py',
    'entry_line': 3,
    'routes': routes,
    'guards': const <Object>[],
    'limiters': const <Object>[],
    'csrf_global': 'unknown',
    'mfa_markers': const <String>[],
    'idp': const <String>[],
  };
}

/// Raw `RoutesPageOut` JSON around [items]: one Flask app at the upload
/// root; a `partial` page also lists PHP as not analysed. [edgeAuth] adds a
/// proxy config that checks sign-in.
Map<String, Object?> routesPageJson({
  List<Map<String, Object?>> items = const [],
  String status = 'ran',
  bool edgeAuth = false,
}) {
  final partial = status == 'partial';
  final open = items.where((i) => _stateOf(i, 'auth') == 'none').length;
  final unlimited = items.where(_sensitiveUnlimited).length;
  return <String, Object?>{
    'status': status,
    'reason': partial ? 'framework_unsupported' : null,
    'summary': <String, Object?>{
      'status': status,
      'reason': partial ? 'framework_unsupported' : null,
      'total': items.length,
      'apps': 1,
      'by_framework': {'flask': items.length},
      'auth': {'none': open},
      'unprotected_mutating': open,
      'sensitive_unlimited': unlimited,
      'unsupported': partial ? const ['PHP'] : const <String>[],
      'truncated': false,
    },
    'apps': [_app(items.length)],
    'unsupported': [if (partial) _php],
    'edge': <String, Object?>{
      'auth': edgeAuth,
      'limit': false,
      'files': edgeAuth ? const ['deploy/nginx.conf'] : const <String>[],
    },
    'truncated': false,
    'total': items.length,
    'items': items,
  };
}

/// A finished code scan (built on [fakeScan]) whose `summary.raw['routes']`
/// is [routes]; the key is absent when [routes] is null.
ScanSummary scanWithRoutes({Map<String, Object?>? routes}) {
  final summary = RiskSummary.fromJson(<String, Object?>{
    'risk': 12.5,
    'grade': 'B',
    'by_severity': {'high': 1, 'medium': 2},
    'by_category': {'injection': 3},
    'total': 3,
    'routes': ?routes,
  });
  return fakeScan(
    status: 'done',
    phase: 'done',
    progress: 100,
    summary: summary,
  );
}
