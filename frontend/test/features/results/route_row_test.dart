import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/routes_models.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';
import 'package:vibescan_frontend/features/results/route_row.dart';

import '../../support/harness.dart';
import '../../support/routes_fakes.dart';

RouteItem r(Map<String, Object?> j) {
  return RoutesPage.fromJson(routesPageJson(items: [j])).items.single;
}

Map<String, Object?> _finding(int id, String severity) {
  return <String, Object?>{
    'id': id,
    'rule_id': 'vibescan.api_auth.unprotected_mutation',
    'title': 'Route without a sign-in check',
    'severity': severity,
    'status': 'open',
  };
}

Future<void> pumpRow(
  WidgetTester tester,
  Map<String, Object?> json, {
  ThemeMode themeMode = ThemeMode.light,
}) async {
  final row = RouteRow(
    route: r(json),
    expanded: false,
    onTap: () {},
    onOpenFinding: (_) {},
  );
  final child = SingleChildScrollView(child: row);
  await tester.pumpWidget(host(child, themeMode: themeMode));
  await tester.pumpAndSettle();
}

const RouteBadge publicBadge = (label: 'Public', tone: BadgeTone.neutral);
const RouteBadge openHigh = (label: 'No sign-in check', tone: BadgeTone.high);
const RouteBadge openMid = (label: 'No sign-in check', tone: BadgeTone.medium);
const RouteBadge noLimit = (label: 'No limit', tone: BadgeTone.high);
const RouteBadge csrfOff = (label: 'CSRF off', tone: BadgeTone.medium);
const RouteBadge signedIn = (label: 'Sign-in required', tone: BadgeTone.ok);
const RouteBadge limited = (label: 'Limited', tone: BadgeTone.ok);

void main() {
  test('badge rules', () {
    final login = r(routeJson(classes: ['login']));
    final cart = r(routeJson(path: '/cart', classes: []));
    final meJson = routeJson(
      path: '/me',
      classes: ['data'],
      mutating: false,
      methods: ['GET'],
    );
    final me = r(meJson);
    expect(signInBadge(login), publicBadge);
    expect(signInBadge(cart), openHigh);
    expect(signInBadge(me), openMid);
    expect(signInBadge(r(routeJson(auth: 'global'))).label, 'App-wide sign-in');
    expect(rateLimitBadge(r(routeJson())), noLimit);
    expect(rateLimitBadge(cart), isNull);
    expect(csrfBadge(r(routeJson(csrf: 'off'))), csrfOff);
    final otp = classBadges(r(routeJson(classes: ['otp'])));
    expect(otp.map((b) => b.label), ['One-time code']);
  });

  test('more badge states', () {
    expect(signInBadge(r(routeJson(auth: 'explicit'))), signedIn);
    expect(signInBadge(r(routeJson(auth: 'heuristic'))).label, 'Looks checked');
    expect(signInBadge(r(routeJson(auth: 'edge'))).label, 'At the proxy');
    expect(signInBadge(r(routeJson(auth: 'unknown'))).label, "Can't tell");
    final adminJson = routeJson(
      path: '/admin',
      classes: ['admin'],
      mutating: false,
      methods: ['GET'],
    );
    final admin = r(adminJson);
    expect(signInBadge(admin).tone, BadgeTone.high);
    expect(rateLimitBadge(r(routeJson(rateLimit: 'route'))), limited);
    final global = rateLimitBadge(r(routeJson(rateLimit: 'global')));
    expect(global?.label, 'App-wide limit only');
    final protected = csrfBadge(r(routeJson(csrf: 'protected')));
    expect(protected?.label, 'CSRF protected');
    expect(csrfBadge(r(routeJson(csrf: 'not_needed'))), isNull);
    expect(csrfBadge(r(routeJson(csrf: 'unknown'))), isNull);
    final read = routeJson(csrf: 'off', mutating: false, methods: ['GET']);
    expect(csrfBadge(r(read)), isNull);
    final hook = classBadges(r(routeJson(classes: ['webhook', 'admin'])));
    expect(hook.map((b) => b.label), ['Admin', 'Webhook']);
    expect(findingsBadge(r(routeJson())), isNull);
    final medium = _finding(1, 'medium');
    final critical = _finding(2, 'critical');
    final two = routeJson(findings: [medium, critical]);
    expect(findingsBadge(r(two)), (label: '2 findings', tone: BadgeTone.high));
    final one = routeJson(findings: [_finding(3, 'low')]);
    expect(findingsBadge(r(one)), (label: '1 finding', tone: BadgeTone.low));
  });

  testWidgets('badge colours follow the theme in light and dark', (
    tester,
  ) async {
    for (final mode in [ThemeMode.light, ThemeMode.dark]) {
      await pumpRow(
        tester,
        routeJson(path: '/cart', classes: []),
        themeMode: mode,
      );
      final text = tester.widget<Text>(find.text('No sign-in check'));
      final ctx = tester.element(find.text('No sign-in check'));
      final palette = mode == ThemeMode.light ? VsColors.light : VsColors.dark;
      // The AA text colour of the severity, as on the finding rows' pills.
      expect(text.style?.color, VsColors.of(ctx).severityText('high'));
      expect(text.style?.color, palette.severityText('high'));
    }
  });
}
