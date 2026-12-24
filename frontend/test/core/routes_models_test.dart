import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/routes_models.dart';

import '../support/routes_fakes.dart';

void main() {
  test('summary comes from summary.raw and reads leniently', () {
    const routes = <String, Object?>{
      'status': 'partial',
      'reason': 'framework_unsupported',
      'total': 49,
      'apps': 5,
      'by_framework': {'flask': 13},
      'auth': {'none': 46, 'heuristic': 3},
      'unprotected_mutating': 20,
      'sensitive_unlimited': 6,
      'unsupported': ['Sinatra', 'PHP'],
      'truncated': false,
    };
    final s = routesSummaryOf(scanWithRoutes(routes: routes))!;
    expect(s.status, 'partial');
    expect(s.reason, 'framework_unsupported');
    expect(s.total, 49);
    expect(s.apps, 5);
    expect(s.byFramework, {'flask': 13});
    expect(s.auth['none'], 46);
    expect(s.unprotectedMutating, 20);
    expect(s.unsupported, ['Sinatra', 'PHP']);
    expect(
      routesSummaryLine(s),
      '49 routes in 5 apps · 46 with no sign-in check · '
      '6 sensitive routes with no rate limit',
    );
    expect(routesSummaryOf(scanWithRoutes()), isNull);
    expect(routesSummaryOf(scanWithRoutes(routes: const {})), isNotNull);
    final one = RoutesSummary.fromJson(const {
      'status': 'ran',
      'total': 1,
      'apps': 1,
      'auth': {'none': 0},
    });
    expect(routesSummaryLine(one), '1 route in 1 app');
    final singles = RoutesSummary.fromJson(const {
      'status': 'ran',
      'total': 1,
      'apps': 1,
      'auth': {'none': 1},
      'sensitive_unlimited': 1,
    });
    expect(
      routesSummaryLine(singles),
      '1 route in 1 app · 1 with no sign-in check · '
      '1 sensitive route with no rate limit',
    );
    final odd = RoutesSummary.fromJson(const {'total': 'x', 'auth': 'none'});
    expect([odd.status, odd.total, odd.auth.isEmpty], ['', 0, true]);
  });

  test('a routes page parses items, states and findings', () {
    const finding = <String, Object?>{
      'id': 7,
      'rule_id': 'vibescan.rate_limit.login_unlimited',
      'title': 'POST /login has no rate limit (Flask login)',
      'severity': 'high',
      'status': 'open',
    };
    final json = routesPageJson(
      items: [
        routeJson(findings: [finding]),
      ],
    );
    final page = RoutesPage.fromJson(json);
    expect(page.status, 'ran');
    expect(page.total, 1);
    expect(page.summary.total, 1);
    expect(page.apps.single.framework, 'flask');
    final r = page.items.single;
    expect(r.path, '/login');
    expect(r.methods, ['POST']);
    expect(r.auth.state, 'none');
    expect(r.rateLimit.state, 'none');
    expect(r.csrf.state, 'unknown');
    expect(r.classes, ['login']);
    expect(r.mutating, isTrue);
    expect(r.findings.single.id, 7);
    expect(r.findings.single.ruleId, 'vibescan.rate_limit.login_unlimited');
    final empty = RoutesPage.fromJson(const {'status': 'not_run'});
    expect(empty.items, isEmpty);
    expect(empty.summary.status, 'not_run');
    expect(empty.edge.auth, isFalse);
  });

  test('a protected route carries its evidence', () {
    final json = routesPageJson(
      status: 'partial',
      edgeAuth: true,
      items: [routeJson(auth: 'explicit', rateLimit: 'route')],
    );
    final page = RoutesPage.fromJson(json);
    expect(page.reason, 'framework_unsupported');
    expect(page.unsupported.single.label, 'PHP');
    expect(page.summary.unsupported, ['PHP']);
    expect(page.edge.auth, isTrue);
    final evidence = page.items.single.auth.evidence.single;
    expect(evidence.marker, '@login_required');
    expect(evidence.strength, 'explicit');
    expect(evidence.line, 9);
    expect(page.items.single.rateLimit.state, 'route');
  });

  test('framework labels cover the seven analysed frameworks', () {
    expect(kFrameworkLabels, hasLength(7));
    expect(kFrameworkLabels['nextjs'], 'Next.js');
    expect(kFrameworkLabels['sveltekit'], 'SvelteKit');
  });
}
