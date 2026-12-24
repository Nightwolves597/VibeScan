import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import 'core/appearance.dart';
import 'core/models.dart' show escapeControlChars;
import 'core/navigation.dart' show AppBackButton;
import 'core/responsive.dart';
import 'core/theme.dart';
import 'core/theme/glass.dart';
import 'features/attack/attack_page.dart';
import 'features/dashboard/dashboard_page.dart';
import 'features/honeypot/honeypot_detail_page.dart';
import 'features/honeypot/honeypot_page.dart';
import 'features/machine/my_pc_page.dart';
import 'features/patterns/pattern_page.dart';
import 'features/projects/project_detail_page.dart';
import 'features/projects/projects_page.dart';
import 'features/results/routes_route.dart';
import 'features/scan_kinds/results_dispatch.dart';
import 'features/scan_new/new_scan_page.dart';
import 'features/scan_progress/scan_page.dart';
import 'features/settings/settings_page.dart';
import 'features/shell/app_shell.dart';

/// The `/scan/new` query without `kind` and `project`: a kind form's input.
Map<String, String> _kindQuery(Map<String, String> query) {
  final rest = Map<String, String>.of(query);
  rest.remove('kind');
  rest.remove('project');
  return rest;
}

/// Contract routes: `/`, `/scan/new`, `/scans/:id`, `/scans/:id/findings`,
/// `/scans/:id/findings/:fid`, `/projects`, `/projects/:id`,
/// `/patterns/:family`, `/settings` - all inside the navigation shell.
/// The welcome ("My PC") screen shows once per app start, on the first visit to `/`.
bool _welcomeChecked = false;

GoRouter buildRouter({
  String initialLocation = '/',
  bool startupWelcome = false,
}) {
  return GoRouter(
    initialLocation: initialLocation,
    redirect: (context, state) {
      if (!startupWelcome || _welcomeChecked) return null;
      _welcomeChecked = true;
      if (state.uri.path == '/' && showSpecsAtStartup()) {
        return '/my-pc?startup=1';
      }
      return null;
    },
    errorBuilder: (context, state) =>
        NotFoundPage(location: state.uri.toString()),
    routes: [
      ShellRoute(
        builder: (context, state, child) =>
            AppShell(location: state.uri.path, child: child),
        routes: [
          GoRoute(path: '/', builder: (_, _) => const DashboardPage()),
          GoRoute(
            path: '/scan/new',
            builder: (_, state) => NewScanPage(
              initialProjectId: state.uri.queryParameters['project'],
              initialKind: state.uri.queryParameters['kind'] ?? 'code',
              kindQuery: _kindQuery(state.uri.queryParameters),
            ),
          ),
          // Siblings, not parent and child: opening the findings must not
          // stack the progress page underneath them.
          GoRoute(
            path: '/scans/:id',
            builder: (_, state) =>
                ScanPage(scanId: state.pathParameters['id']!),
          ),
          GoRoute(
            path: '/scans/:id/findings',
            builder: (_, state) =>
                ScanResultsRoute(scanId: state.pathParameters['id']!),
          ),
          GoRoute(
            path: '/scans/:id/findings/:fid',
            builder: (_, state) {
              final id = int.tryParse(state.pathParameters['fid'] ?? '');
              if (id == null) {
                return NotFoundPage(location: state.uri.toString());
              }
              return ScanResultsRoute(
                scanId: state.pathParameters['id']!,
                linkedFindingId: id,
              );
            },
          ),
          GoRoute(
            path: '/scans/:id/routes',
            builder: (_, state) => RoutesResultsRoute(
              scanId: state.pathParameters['id']!,
              routeId: state.uri.queryParameters['route'],
            ),
          ),
          GoRoute(
            path: '/patterns/:family',
            builder: (_, state) => PatternPage(
              family: state.pathParameters['family']!,
              findingId: int.tryParse(
                state.uri.queryParameters['finding'] ?? '',
              ),
            ),
          ),
          GoRoute(path: '/projects', builder: (_, _) => const ProjectsPage()),
          GoRoute(
            path: '/projects/:id',
            builder: (_, state) =>
                ProjectDetailPage(projectId: state.pathParameters['id']!),
          ),
          GoRoute(path: '/settings', builder: (_, _) => const SettingsPage()),
          GoRoute(
            path: '/my-pc',
            builder: (_, state) =>
                MyPcPage(startup: state.uri.queryParameters['startup'] == '1'),
          ),
          GoRoute(path: '/attack', builder: (_, _) => const AttackPage()),
          GoRoute(
            path: '/attack/:id',
            builder: (_, state) =>
                AttackRunPage(runId: state.pathParameters['id']!),
          ),
          GoRoute(path: '/honeypot', builder: (_, _) => const HoneypotPage()),
          GoRoute(
            path: '/honeypot/:id',
            builder: (_, state) =>
                HoneypotDetailPage(id: state.pathParameters['id']!),
          ),
        ],
      ),
    ],
  );
}

class NotFoundPage extends StatelessWidget {
  const NotFoundPage({super.key, required this.location});

  final String location;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: const Text('Not found'),
      ),
      body: Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.search_off, size: 64),
            const SizedBox(height: 12),
            Text(
              'There is nothing at ${escapeControlChars(location)}',
              style: theme.textTheme.titleMedium,
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 16),
            FilledButton.icon(
              onPressed: () => context.go('/'),
              icon: const Icon(Icons.home_outlined),
              label: const Text('Back to dashboard'),
            ),
          ],
        ),
      ),
    );
  }
}

class VibeScanApp extends ConsumerStatefulWidget {
  const VibeScanApp({super.key, this.router});

  /// Tests inject a router with a chosen initial location.
  final GoRouter? router;

  @override
  ConsumerState<VibeScanApp> createState() => _VibeScanAppState();
}

class _VibeScanAppState extends ConsumerState<VibeScanApp> {
  late final GoRouter _router =
      widget.router ?? buildRouter(startupWelcome: kIsWeb);
  bool _solidMenus = false;
  late ThemeData _light = buildTheme(Brightness.light, _solidMenus);
  late ThemeData _dark = buildTheme(Brightness.dark, _solidMenus);

  @override
  void dispose() {
    if (widget.router == null) _router.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final appearance = ref.watch(appearanceProvider);
    final reduce = ref.watch(reduceTransparencyProvider);
    // Menus float: solid whenever floating glass is off for any reason.
    final solid = !glassEnabled(
      appearance.glass,
      GlassPlacement.floating,
      reduceTransparency: reduce,
    );
    if (solid != _solidMenus) {
      _solidMenus = solid;
      _light = buildTheme(Brightness.light, solid);
      _dark = buildTheme(Brightness.dark, solid);
    }
    return MaterialApp.router(
      title: 'VibeScan',
      debugShowCheckedModeBanner: false,
      theme: _light,
      darkTheme: _dark,
      themeMode: appearance.themeMode,
      themeAnimationDuration: Duration.zero,
      routerConfig: _router,
      builder: wrapResponsive,
    );
  }
}
