import 'package:flutter/material.dart' hide StepState;
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/status.dart';
import 'package:vibescan_frontend/features/scan_progress/scan_page.dart';
import 'package:vibescan_frontend/features/scan_progress/step_log.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

/// The step states joined by spaces, e.g. `done done active pending`.
String flow(ScanSummary s) => stepViews(s).map((v) => v.state.name).join(' ');

ScanSummary incompleteScan(String code) {
  return fakeScan(
    status: 'done',
    phase: 'done',
    progress: 100,
    coverage: const {'injection': 'skipped'},
    summary: fakeSummary(
      grade: null,
      incomplete: true,
      total: 0,
      coverageReasons: {'injection': code},
      scanners: const {
        'semgrep': ScannerRun(status: 'ran'),
        'analyzer': ScannerRun(status: 'ran'),
      },
    ),
  );
}

ScanSummary completeScan() {
  return fakeScan(
    status: 'done',
    phase: 'done',
    progress: 100,
    summary: fakeSummary(
      scanners: const {
        'bandit': ScannerRun(status: 'ran'),
        'semgrep': ScannerRun(status: 'ran'),
        'analyzer': ScannerRun(status: 'ran'),
      },
    ),
  );
}

ScanSummary doneWith(
  Map<String, ScannerRun> scanners, {
  bool incomplete = false,
}) => fakeScan(
  status: 'done',
  phase: 'done',
  progress: 100,
  summary: fakeSummary(incomplete: incomplete, scanners: scanners),
);

StepView step(ScanSummary s, String phase) =>
    stepViews(s).firstWhere((v) => v.phase == phase);

ScanEvent ev(String message, int minute, String level) {
  return ScanEvent(
    ts: DateTime.utc(2026, 10, 16, 12, minute, 2),
    phase: 'bandit',
    level: level,
    message: message,
    progressPct: 30,
  );
}

List<RouteBase> scanRoutes() {
  return [
    GoRoute(
      path: '/scans/:id',
      builder: (_, s) => ScanPage(scanId: s.pathParameters['id']!),
    ),
    stubRoute('/scans/:id/findings', 'RESULTS'),
    stubRoute('/', 'HOME'),
  ];
}

List<Override> scanOverride(ScanSummary scan) {
  return [scanProvider.overrideWith((ref, id) => Stream.value(scan))];
}

void main() {
  test('running: done, active, pending', () {
    final s = fakeScan(status: 'running', phase: 'bandit');
    expect(flow(s), 'done done done active pending pending pending pending');
  });

  test('queued: the first step is active', () {
    final s = fakeScan(status: 'queued', phase: 'queued', progress: 0);
    expect(
      flow(s),
      'active pending pending pending pending pending pending pending',
    );
  });

  test('incomplete done scan is never all green; skip has a reason', () {
    final views = stepViews(incompleteScan('no_python_files'));
    expect(views.every((v) => v.state == StepState.done), isFalse);
    final bandit = views.singleWhere((v) => v.phase == 'bandit');
    expect(bandit.state, StepState.skipped);
    expect(bandit.reason, 'skipped: no Python files found');
    expect(flow(incompleteScan('no_python_files')), contains('skipped'));
    expect(views.where((v) => v.state == StepState.done), hasLength(7));
  });

  test('Bandit unavailable reads as a skip with the setup hint', () {
    final views = stepViews(incompleteScan('scanner_unavailable'));
    final bandit = views.singleWhere((v) => v.phase == 'bandit');
    expect(bandit.reason, 'skipped: Bandit unavailable — run setup again');
  });

  test('a done scan without a summary skips Bandit generically', () {
    final s = fakeScan(status: 'done', phase: 'done', progress: 100);
    final bandit = stepViews(s).singleWhere((v) => v.phase == 'bandit');
    expect(bandit.state, StepState.skipped);
    expect(bandit.reason, 'skipped: nothing could run');
  });

  test('complete done scan: all done', () {
    expect(flow(completeScan()), 'done done done done done done done done');
  });

  test('failed marks the current step with the first error line', () {
    final s = fakeScan(
      status: 'failed',
      phase: 'bandit',
      error: 'Bandit crashed\nTraceback…',
    );
    expect(flow(s), 'done done done failed pending pending pending pending');
    final views = stepViews(s);
    expect(views[3].reason, 'Bandit crashed');
    expect(views[2].reason, isNull);
  });

  test('a failed step reason is escaped', () {
    final s = fakeScan(status: 'failed', phase: 'extract', error: 'x\u202Ey');
    expect(stepViews(s)[1].reason, 'x\\u202Ey');
  });

  test('cancelled marks the current step', () {
    final s = fakeScan(status: 'cancelled', phase: 'extract');
    expect(
      flow(s),
      'done cancelled pending pending pending pending pending pending',
    );
  });

  test('Semgrep is its own step after Bandit', () {
    expect(kScanPagePhases, [
      'queued',
      'extract',
      'inventory',
      'bandit',
      'semgrep',
      'analyzers',
      'summary',
      'done',
    ]);
    expect(
      flow(fakeScan(status: 'running', phase: 'semgrep')),
      'done done done done active pending pending pending',
    );
  });

  for (final code in [
    'semgrep_unavailable',
    'rules_missing',
    'no_output',
    'no_supported_files',
    'no_detector',
  ]) {
    test('a skipped Semgrep step reads the $code copy', () {
      final s = doneWith({
        'bandit': const ScannerRun(status: 'ran'),
        'semgrep': ScannerRun(status: 'skipped', skipCode: code),
      });
      expect(step(s, 'bandit').state, StepState.done);
      expect(step(s, 'semgrep').state, StepState.skipped);
      expect(step(s, 'semgrep').reason, 'skipped: ${coverageReasonCopy(code)}');
    });
  }

  test('a skipped scanner without a code reads nothing could run', () {
    final s = doneWith({
      'bandit': const ScannerRun(status: 'ran'),
      'semgrep': const ScannerRun(status: 'skipped'),
    });
    expect(step(s, 'semgrep').state, StepState.skipped);
    expect(step(s, 'semgrep').reason, 'skipped: nothing could run');
  });

  test('partial scanner steps are done with a note', () {
    final s = doneWith({
      'bandit': const ScannerRun(status: 'partial'),
      'semgrep': const ScannerRun(status: 'ran'),
    });
    expect(
      [step(s, 'bandit').state, step(s, 'bandit').reason],
      [StepState.done, 'partial results'],
    );
    expect(step(s, 'semgrep').state, StepState.done);
    expect(step(s, 'semgrep').reason, isNull);
  });

  test('a pre-M2 scan keeps the Bandit rule and Semgrep is not part of it', () {
    final s = doneWith(const {}, incomplete: true);
    expect(step(s, 'bandit').state, StepState.skipped);
    expect(
      [step(s, 'semgrep').state, step(s, 'semgrep').reason],
      [StepState.skipped, 'skipped: not part of this scan'],
    );
  });

  test('the analyzers step follows the analyzer outcome', () {
    StepView analyzersStep(ScannerRun? run) {
      final scanners = {
        'bandit': const ScannerRun(status: 'ran'),
        'semgrep': const ScannerRun(status: 'ran'),
      };
      if (run != null) scanners['analyzer'] = run;
      return step(doneWith(scanners), 'analyzers');
    }

    final ran = analyzersStep(const ScannerRun(status: 'ran'));
    expect((ran.state, ran.reason), (StepState.done, null));
    final partial = analyzersStep(const ScannerRun(status: 'partial'));
    expect(
      (partial.state, partial.reason),
      (StepState.done, 'partial results'),
    );
    const noOutput = ScannerRun(status: 'skipped', skipCode: 'no_output');
    final skipped = analyzersStep(noOutput);
    expect(
      (skipped.state, skipped.reason),
      (StepState.skipped, 'skipped: the scanner produced no output'),
    );
    final missing = analyzersStep(null);
    expect(
      (missing.state, missing.reason),
      (StepState.skipped, 'skipped: not part of this scan'),
    );
  });

  test('a running scan in the analyzers phase marks that step active', () {
    final scan = fakeScan(status: 'running', phase: 'analyzers', progress: 80);
    final views = stepViews(scan);
    final active = views.firstWhere((v) => v.state == StepState.active);
    expect(active.phase, 'analyzers');
    expect(flow(scan), 'done done done done done active pending pending');
  });

  testWidgets('the event log leaves finding events out', (tester) async {
    final scan = fakeScan(
      status: 'failed',
      phase: 'semgrep',
      events: [
        ev('Running Semgrep (1,188 rules, 2 jobs)', 1, 'info'),
        for (var i = 1; i <= 12; i++) findingEvent(i, title: 'Hit $i'),
      ],
    );
    await pumpHost(tester, StepLogPage(scan: scan), height: 1600);
    expect(find.text('Running Semgrep (1,188 rules, 2 jobs)'), findsOneWidget);
    expect(find.textContaining('Hit '), findsNothing);
  });

  testWidgets('PhaseStepper: amber dash, reason, semantics', (tester) async {
    final handle = tester.ensureSemantics();
    final scan = incompleteScan('no_python_files');
    await pumpHost(tester, PhaseStepper(scan: scan));
    expect(find.text('–'), findsOneWidget);
    expect(find.text('skipped: no Python files found'), findsOneWidget);
    const label = 'Bandit: skipped, skipped: no Python files found';
    expect(find.bySemanticsLabel(label), findsOneWidget);
    expect(find.bySemanticsLabel('Extract: done'), findsOneWidget);
    handle.dispose();
  });

  testWidgets('a failed scan shows the failure card', (tester) async {
    final scan = fakeScan(
      status: 'failed',
      phase: 'bandit',
      error: 'Bandit crashed\nTraceback…',
    );
    await pumpHost(tester, StepLogPage(scan: scan), height: 1600);
    expect(find.text('Scan failed'), findsOneWidget);
    expect(find.byKey(const Key('scan-failure')), findsOneWidget);
    expect(find.text('Bandit crashed'), findsWidgets);
    expect(find.text('Step log'), findsOneWidget);
  });

  testWidgets('events: newest first, messages escaped', (tester) async {
    final scan = fakeScan(
      status: 'failed',
      phase: 'bandit',
      events: [
        ev('older', 1, 'info'),
        ev('newer a\u202Eb', 2, 'warn'),
        ev('newest', 3, 'error'),
      ],
    );
    await pumpHost(tester, StepLogPage(scan: scan), height: 1600);
    expect(find.textContaining('\u202E'), findsNothing);
    final newest = tester.getTopLeft(find.text('newest')).dy;
    final newer = tester.getTopLeft(find.text('newer a\\u202Eb')).dy;
    final older = tester.getTopLeft(find.text('older')).dy;
    expect(newest, lessThan(newer));
    expect(newer, lessThan(older));
    expect(find.byIcon(Icons.info_outline), findsOneWidget);
  });

  testWidgets('deep link to an incomplete scan keeps the log', (tester) async {
    final r = await pumpRouted(
      tester,
      initial: '/scans/abc',
      routes: scanRoutes(),
      overrides: scanOverride(incompleteScan('no_python_files')),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 700));
    expect(locationOf(r), '/scans/abc');
    expect(find.text('–'), findsOneWidget);
    expect(find.text('skipped: no Python files found'), findsOneWidget);
    expect(find.text('Nothing scanned'), findsOneWidget);
    await tester.tap(find.byKey(const Key('log-view-results')));
    await tester.pump();
    expect(locationOf(r), '/scans/abc/findings');
    expect(r.canPop(), isFalse);
  });

  testWidgets('opened from results, View results pops', (tester) async {
    final r = await pumpRouted(
      tester,
      initial: '/scans/abc/findings',
      routes: scanRoutes(),
      overrides: scanOverride(completeScan()),
    );
    r.push('/scans/abc');
    await tester.pump();
    await tester.pump();
    expect(find.text('RESULTS'), findsNothing);
    await tester.tap(find.byKey(const Key('log-view-results')));
    await tester.pump();
    expect(locationOf(r), '/scans/abc/findings');
    expect(find.text('RESULTS'), findsOneWidget);
    expect(r.canPop(), isFalse);
  });
}
