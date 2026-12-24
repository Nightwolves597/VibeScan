import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';
import 'package:vibescan_frontend/core/widgets.dart';
import 'package:vibescan_frontend/features/dashboard/dashboard_page.dart';
import 'package:vibescan_frontend/features/scan_new/archive_drop_zone.dart';

import '../support/fakes.dart';
import '../support/harness.dart';

const int _mb200 = 200 * 1024 * 1024;

Future<Uint8List> _noBytes() async => Uint8List(0);

PickedArchive _archive(String name, int size) {
  return PickedArchive(name: name, size: size, read: _noBytes);
}

Widget _patternStub(BuildContext context, GoRouterState state) {
  final family = state.pathParameters['family'];
  return Scaffold(body: Text('PATTERN $family'));
}

Widget _logStub(BuildContext context, GoRouterState state) {
  return Scaffold(body: Text('LOG ${state.pathParameters['id']}'));
}

Widget _resultsStub(BuildContext context, GoRouterState state) {
  return Scaffold(body: Text('RESULTS ${state.pathParameters['id']}'));
}

/// Home inside the real route names, at 09:00 on 2026-10-29. [statsError] and
/// [scansError] make those requests fail.
Future<GoRouter> pumpHome(
  WidgetTester tester, {
  AppSettings? settings,
  StatsOverview? stats,
  Object? statsError,
  List<Project>? projects,
  List<ScanSummary> scans = const [],
  Object? scansError,
  Health? health,
  ThemeMode themeMode = ThemeMode.light,
}) async {
  final shownSettings = settings ?? fakeSettings();
  final shownStats = stats ?? fakeStats();
  final shownProjects = projects ?? [fakeProject()];
  final shownHealth = health ?? fakeHealth();
  final router = await pumpRouted(
    tester,
    initial: '/',
    themeMode: themeMode,
    routes: [
      GoRoute(path: '/', builder: (_, _) => const DashboardPage()),
      stubRoute('/scan/new', 'NEW'),
      stubRoute('/projects', 'PROJECTS'),
      GoRoute(path: '/patterns/:family', builder: _patternStub),
      GoRoute(path: '/scans/:id', builder: _logStub),
      GoRoute(path: '/scans/:id/findings', builder: _resultsStub),
    ],
    overrides: [
      clockProvider.overrideWithValue(() => DateTime.utc(2026, 10, 29, 9)),
      settingsProvider.overrideWith((ref) async => shownSettings),
      statsOverviewProvider.overrideWith((ref) async {
        if (statsError != null) throw statsError;
        return shownStats;
      }),
      projectsProvider.overrideWith((ref) async => shownProjects),
      scansProvider.overrideWith((ref) async {
        if (scansError != null) throw scansError;
        return scans;
      }),
      healthProvider.overrideWith((ref) async => shownHealth),
    ],
  );
  await tester.pump();
  return router;
}

ScanSummary _doneIncomplete() {
  return fakeScan(
    id: 'd1',
    status: 'done',
    phase: 'done',
    progress: 100,
    summary: fakeSummary(
      grade: null,
      incomplete: true,
      total: 0,
      coverageReasons: const {'injection': 'no_python_files'},
    ),
    coverage: const {'injection': 'skipped'},
  );
}

Project _improving(String id) {
  return fakeProject(
    id: id,
    name: id,
    grades: const ['F', 'D'],
    firstGrade: 'F',
    latestGrade: 'D',
  );
}

void main() {
  testWidgets('greeting escapes a bidi display name (Review Focus 3)', (
    tester,
  ) async {
    final settings = fakeSettings(displayName: 'Ali\u202Egnp.exe');
    await pumpHome(tester, settings: settings);
    expect(find.text('Good morning, Ali\\u202Egnp.exe'), findsOneWidget);
  });

  testWidgets('greeting follows the clock without a name', (tester) async {
    await pumpHome(tester);
    expect(find.text('Good morning'), findsOneWidget);
  });

  testWidgets('At a glance is hidden until a scan has finished', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    await pumpHome(tester, stats: fakeStats(hasScans: false));
    expect(find.byKey(const Key('at-a-glance')), findsNothing);
    expect(find.bySemanticsLabel(kDropZoneSentence), findsOneWidget);
    handle.dispose();
  });

  testWidgets('with no scans: greeting, zone and a hint only', (tester) async {
    await pumpHome(tester, stats: fakeStats(hasScans: false));
    expect(find.text('Good morning'), findsOneWidget);
    expect(find.byType(ArchiveDropZone), findsOneWidget);
    expect(find.text('Your scans will appear here.'), findsOneWidget);
    expect(find.text('RECENT SCANS'), findsNothing);
  });

  testWidgets('open findings and fixed-since-last-week', (tester) async {
    const open = {'critical': 1, 'high': 2, 'medium': 0, 'low': 3, 'info': 0};
    await pumpHome(tester, stats: fakeStats(open: open, fixed: 4));
    expect(find.text('AT A GLANCE'), findsOneWidget);
    expect(find.text('1 critical · 2 high · 3 low'), findsOneWidget);
    expect(find.text('4 fixed since last week'), findsOneWidget);
  });

  testWidgets('nothing open says so; the card opens Projects', (tester) async {
    final stats = fakeStats(open: const {'high': 0});
    final r = await pumpHome(tester, stats: stats);
    expect(find.text('Nothing open'), findsOneWidget);
    await tester.tap(find.text('Nothing open'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(locationOf(r), '/projects');
  });

  testWidgets('grade trend: one scan per project, best and worst', (
    tester,
  ) async {
    final stats = fakeStats(projectCount: 3, best: 'B', worst: 'D');
    final a = fakeProject(id: 'a', grades: const ['B']);
    final b = fakeProject(id: 'b', grades: const ['D']);
    final c = fakeProject(id: 'c', grades: const []);
    await pumpHome(tester, stats: stats, projects: [a, b, c]);
    expect(find.text('3 projects · best B · worst D'), findsOneWidget);
  });

  testWidgets('grade trend: no best or worst grade shows dashes', (
    tester,
  ) async {
    final stats = fakeStats(best: null, worst: null);
    final single = fakeProject(grades: const ['B']);
    await pumpHome(tester, stats: stats, projects: [single]);
    expect(find.text('1 project · best — · worst —'), findsOneWidget);
  });

  testWidgets('grade trend: featured project and others improving', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    final featured = fakeProject(name: 'flask-vibe');
    final worse = fakeProject(
      id: 'c',
      name: 'three',
      grades: const ['B', 'C'],
      firstGrade: 'B',
      latestGrade: 'C',
    );
    final r = await pumpHome(
      tester,
      projects: [featured, _improving('b'), worse],
    );
    expect(find.text('flask-vibe'), findsWidgets);
    expect(find.bySemanticsLabel('Grades: D, C, B'), findsOneWidget);
    expect(find.text('+1 other improving'), findsOneWidget);
    await tester.tap(find.text('+1 other improving'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(locationOf(r), '/projects');
    handle.dispose();
  });

  testWidgets('grade trend: several others improving read in plural', (
    tester,
  ) async {
    final featured = fakeProject();
    final projects = [featured, _improving('x'), _improving('y')];
    await pumpHome(tester, projects: projects);
    expect(find.text('+2 others improving'), findsOneWidget);
  });

  testWidgets('top families open the pattern explainer', (tester) async {
    const rule = TopRule(
      ruleId: 'B608',
      scanner: 'bandit',
      count: 3,
      title: 'x',
    );
    final r = await pumpHome(tester, stats: fakeStats(top: const [rule]));
    await tester.tap(find.text('SQL built from strings'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('PATTERN sql_injection'), findsOneWidget);
    expect(r.canPop(), isTrue);
  });

  testWidgets('an unknown rule opens its own explainer, escaped', (
    tester,
  ) async {
    const rule = TopRule(
      ruleId: 'Z1',
      scanner: 'other',
      count: 2,
      title: 'Odd\u202E',
    );
    await pumpHome(tester, stats: fakeStats(top: const [rule]));
    expect(find.text('Odd\\u202E'), findsOneWidget);
    await tester.tap(find.text('Odd\\u202E'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('PATTERN rule:Z1'), findsOneWidget);
  });

  testWidgets('no open rules says so', (tester) async {
    await pumpHome(tester, stats: fakeStats());
    expect(find.text('Nothing open right now'), findsOneWidget);
  });

  testWidgets('drop: 200 MB opens New scan, one byte more is refused', (
    tester,
  ) async {
    final r = await pumpHome(tester);
    final zone = tester.widget<ArchiveDropZone>(find.byType(ArchiveDropZone));
    zone.onPicked(_archive('big.zip', _mb200 + 1));
    await tester.pump();
    expect(locationOf(r), '/');
    final advice = find.descendant(
      of: find.byKey(const Key('home-drop-error')),
      matching: find.textContaining(kOversizeAdvice),
    );
    expect(advice, findsOneWidget);
    zone.onPicked(_archive('ok.zip', _mb200));
    await tester.pump(const Duration(milliseconds: 300));
    expect(locationOf(r), '/scan/new');
  });

  testWidgets('a drop error from the zone shows under it', (tester) async {
    await pumpHome(tester);
    final zone = tester.widget<ArchiveDropZone>(find.byType(ArchiveDropZone));
    zone.onError(kSingleArchiveMessage);
    await tester.pump();
    expect(find.text(kSingleArchiveMessage), findsOneWidget);
  });

  testWidgets('recent scans speak the vocabulary and open the right page', (
    tester,
  ) async {
    final scans = [_doneIncomplete(), fakeScan(id: 'r1', progress: 42)];
    final r = await pumpHome(tester, scans: scans);
    expect(find.text('RECENT SCANS'), findsOneWidget);
    expect(find.text('Nothing scanned'), findsOneWidget);
    expect(find.text('no Python files found'), findsOneWidget);
    expect(find.text('Scanning · 42 %'), findsOneWidget);
    expect(find.text('12 days ago'), findsNWidgets(2));
    await tester.tap(find.text('Nothing scanned'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('RESULTS d1'), findsOneWidget);
    expect(r.canPop(), isTrue);
    r.pop();
    await tester.pump(const Duration(milliseconds: 300));
    expect(locationOf(r), '/');
    await tester.tap(find.text('Scanning · 42 %'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('LOG r1'), findsOneWidget);
    expect(r.canPop(), isTrue);
    r.pop();
    await tester.pump(const Duration(milliseconds: 300));
    expect(locationOf(r), '/');
  });

  testWidgets('at most ten recent scans are listed', (tester) async {
    final scans = [
      for (var i = 0; i < 12; i++) fakeScan(id: 's$i', status: 'failed'),
    ];
    await pumpHome(tester, scans: scans);
    expect(find.text('app.zip'), findsNWidgets(10));
  });

  testWidgets('stats endpoint failing hides At a glance quietly', (
    tester,
  ) async {
    await pumpHome(tester, statsError: Exception('boom'));
    expect(find.byKey(const Key('at-a-glance')), findsNothing);
    expect(find.textContaining('boom'), findsNothing);
    expect(find.text('Good morning'), findsOneWidget);
  });

  testWidgets('a health banner appears when something is missing', (
    tester,
  ) async {
    final health = fakeHealth(ollamaReachable: false, banditAvailable: false);
    await pumpHome(tester, health: health);
    expect(find.byKey(const Key('health-banner')), findsOneWidget);
    expect(find.text(kOllamaDownMessage), findsOneWidget);
    expect(find.textContaining('Bandit is not available'), findsOneWidget);
  });

  for (final mode in [ThemeMode.light, ThemeMode.dark]) {
    testWidgets('the health banner uses the amber roles in ${mode.name} mode', (
      tester,
    ) async {
      final c = mode == ThemeMode.dark ? VsColors.dark : VsColors.light;
      await pumpHome(
        tester,
        health: fakeHealth(ollamaReachable: false),
        themeMode: mode,
      );
      final card = tester.widget<Card>(find.byKey(const Key('health-banner')));
      expect(card.color, c.amberBackground);
      final text = tester.widget<Text>(find.text(kOllamaDownMessage));
      expect(text.style!.color, c.amberText);
      final icon = tester.widget<Icon>(
        find.byIcon(Icons.warning_amber_rounded),
      );
      expect(icon.color, c.amber);
    });
  }

  test('scanFinishedBetween spots a scan that stopped being active', () {
    final running = [fakeScan(id: 'a', status: 'running')];
    final done = [fakeScan(id: 'a', status: 'done')];
    final other = [fakeScan(id: 'b', status: 'done')];
    expect(scanFinishedBetween(running, done), isTrue);
    expect(scanFinishedBetween(running, running), isFalse);
    expect(scanFinishedBetween(done, done), isFalse);
    expect(scanFinishedBetween(running, other), isFalse);
    expect(scanFinishedBetween(null, done), isFalse);
    expect(scanFinishedBetween(running, null), isFalse);
  });

  testWidgets('a finishing scan refreshes Home stats and projects', (
    tester,
  ) async {
    var stats = 0;
    var projects = 0;
    var scans = [fakeScan(id: 'r1', status: 'running')];
    await pumpRouted(
      tester,
      initial: '/',
      routes: [
        GoRoute(path: '/', builder: (_, _) => const DashboardPage()),
        stubRoute('/scan/new', 'NEW'),
        stubRoute('/scans/:id', 'LOG'),
      ],
      overrides: [
        clockProvider.overrideWithValue(() => DateTime.utc(2026, 10, 29, 9)),
        settingsProvider.overrideWith((ref) async => fakeSettings()),
        statsOverviewProvider.overrideWith((ref) async {
          stats++;
          return fakeStats();
        }),
        projectsProvider.overrideWith((ref) async {
          projects++;
          return [fakeProject()];
        }),
        scansProvider.overrideWith((ref) async => scans),
        healthProvider.overrideWith((ref) async => fakeHealth()),
      ],
    );
    await tester.pump();
    await tester.pump();
    expect((stats, projects), (1, 1));
    scans = [fakeScan(id: 'r1', status: 'done', phase: 'done', progress: 100)];
    final container = ProviderScope.containerOf(
      tester.element(find.byType(DashboardPage)),
    );
    container.invalidate(scansProvider);
    await tester.pump();
    await tester.pump();
    await tester.pump();
    expect((stats, projects), (2, 2));
  });

  testWidgets('a healthy backend shows no banner', (tester) async {
    await pumpHome(tester);
    expect(find.byKey(const Key('health-banner')), findsNothing);
  });

  testWidgets('an error card shows when scans cannot be loaded', (
    tester,
  ) async {
    await pumpHome(tester, scansError: Exception('connection refused'));
    expect(find.text('Could not load scans'), findsOneWidget);
    expect(find.textContaining('connection refused'), findsOneWidget);
  });

  testWidgets('ErrorCard shows message and hint, and retries', (tester) async {
    var retries = 0;
    const error = ApiException(
      400,
      'bad_request',
      'Bad upload.',
      'Choose a zip.',
    );
    await pumpHost(tester, ErrorCard(error: error, onRetry: () => retries++));
    expect(find.text('Something went wrong'), findsOneWidget);
    expect(find.text('Bad upload. Choose a zip.'), findsOneWidget);
    await tester.tap(find.text('Try again'));
    expect(retries, 1);
  });

  test('HealthBanner.messagesFor lists one line per problem', () {
    expect(HealthBanner.messagesFor(fakeHealth()), isEmpty);
    expect(HealthBanner.messagesFor(fakeHealth(ollamaReachable: false)), [
      kOllamaDownMessage,
    ]);
    expect(
      HealthBanner.messagesFor(fakeHealth(db: false)).single,
      contains('data/vibescan.db'),
    );
    expect(
      HealthBanner.messagesFor(
        fakeHealth(ollamaReachable: false, banditAvailable: false),
      ).length,
      2,
    );
  });

  test('latestCompleted returns the newest done scan with a summary', () {
    expect(latestCompleted(<ScanSummary>[]), isNull);
    final scans = <ScanSummary>[
      fakeScan(id: 'run1'),
      fakeScan(id: 'failed1', status: 'failed'),
      fakeScan(id: 'done1', status: 'done', summary: fakeSummary()),
      fakeScan(id: 'done2', status: 'done', summary: fakeSummary()),
    ];
    expect(latestCompleted(scans)?.id, 'done1');
  });
}
