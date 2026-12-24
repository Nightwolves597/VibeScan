import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/format.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/status.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';

import '../support/fakes.dart';

typedef Cov = Map<String, String>;

ScanSummary done(RiskSummary? s, {Cov cov = const {'injection': 'ran'}}) {
  return fakeScan(
    status: 'done',
    phase: 'done',
    progress: 100,
    summary: s,
    coverage: cov,
  );
}

/// A finished scan whose categories did not run.
ScanSummary nothing({
  Cov reasons = const {},
  List<String> errors = const [],
  Cov cov = const {'injection': 'skipped', 'email_auth': 'n/a'},
}) {
  final s = fakeSummary(
    grade: null,
    incomplete: true,
    total: 0,
    scannerErrors: errors,
    coverageReasons: reasons,
  );
  return done(s, cov: cov);
}

void main() {
  test('scanStateOf covers every state', () {
    expect(scanStateOf(fakeScan(status: 'queued')), ScanState.running);
    expect(scanStateOf(fakeScan(status: 'running')), ScanState.running);
    expect(scanStateOf(fakeScan(status: 'failed')), ScanState.failed);
    expect(scanStateOf(fakeScan(status: 'cancelled')), ScanState.cancelled);
    expect(scanStateOf(fakeScan(status: 'exploded')), ScanState.failed);
  });

  test('a done scan is issues or clean by open + confirmed findings', () {
    // Legacy: no by_status means every finding counts as open.
    final legacy = done(fakeSummary(total: 3));
    expect(scanStateOf(legacy), ScanState.issues);
    const open = {'open': 1, 'fixed': 2};
    final someOpen = done(fakeSummary(total: 3, byStatus: open));
    expect(scanStateOf(someOpen), ScanState.issues);
    const confirmed = {'confirmed': 1, 'false_positive': 2};
    final confirmedOnly = done(fakeSummary(total: 3, byStatus: confirmed));
    expect(scanStateOf(confirmedOnly), ScanState.issues);
    const handled = {'open': 0, 'fixed': 2, 'dismissed': 1};
    final allHandled = done(fakeSummary(total: 3, byStatus: handled));
    expect(scanStateOf(allHandled), ScanState.clean);
    final empty = fakeSummary(grade: 'A', risk: 0, total: 0, bySeverity: {});
    expect(scanStateOf(done(empty)), ScanState.clean);
  });

  test('a done scan without a grade or summary is nothing scanned', () {
    expect(scanStateOf(nothing()), ScanState.nothingScanned);
    final ungraded = fakeSummary(grade: null, incomplete: false, total: 0);
    expect(scanStateOf(done(ungraded)), ScanState.nothingScanned);
    expect(scanStateOf(done(null)), ScanState.nothingScanned);
  });

  test('issue labels list non-zero severities, then handled counts', () {
    const two = {'medium': 1, 'low': 1};
    final s2 = done(fakeSummary(total: 2, bySeverity: two));
    expect(scanStateLabel(s2), '2 issues · 1 medium, 1 low');
    final s1 = done(fakeSummary(total: 1, bySeverity: {'high': 1}));
    expect(scanStateLabel(s1), '1 issue · 1 high');
    const mixed = {'open': 1, 'fixed': 2};
    final s3 = done(fakeSummary(total: 3, byStatus: mixed));
    expect(scanStateLabel(s3), '1 issue · 2 handled');
  });

  test('other state labels', () {
    final clean = fakeSummary(grade: 'A', total: 0, bySeverity: {});
    expect(scanStateLabel(done(clean)), 'Clean');
    const handled = {'fixed': 2, 'false_positive': 1};
    final handledAll = done(fakeSummary(total: 3, byStatus: handled));
    expect(scanStateLabel(handledAll), 'Clean · 3 handled');
    expect(scanStateLabel(nothing()), 'Nothing scanned');
    expect(scanStateLabel(fakeScan(status: 'failed')), 'Failed');
    expect(scanStateLabel(fakeScan(status: 'cancelled')), 'Cancelled');
    final running = fakeScan(status: 'running', progress: 42);
    expect(scanStateLabel(running), 'Scanning · 42 %');
  });

  test('reasons for nothing scanned and failed scans', () {
    expect(scanStateReason(nothing()), kNoSourceFilesReason);
    expect(
      scanStateReason(done(null, cov: const {})),
      'No category could run, so nothing was checked.',
    );
    final bad = fakeScan(status: 'failed', error: 'bad zip\u202E');
    expect(scanStateReason(bad), 'bad zip\\u202E');
    final silent = fakeScan(status: 'failed');
    expect(scanStateReason(silent), 'The scan stopped with an error.');
    expect(scanStateReason(done(fakeSummary())), isNull);
    expect(scanStateReason(fakeScan(status: 'cancelled')), isNull);
  });

  test('failureHint tells cancelled, rejected archive and other apart', () {
    final cancelled = fakeScan(status: 'cancelled');
    expect(failureHint(cancelled), contains('You cancelled this scan'));
    final zip = fakeScan(status: 'failed', error: 'archive: too_large');
    expect(failureHint(zip), contains('The archive was rejected'));
    final other = fakeScan(status: 'failed', error: 'boom');
    expect(failureHint(other), contains('setup.cmd'));
  });

  test('grade colours follow the role table', () {
    const c = VsColors.light;
    expect(gradeColor(c, 'A'), c.ok);
    expect(gradeColor(c, 'B'), c.low);
    expect(gradeColor(c, 'C'), c.medium);
    expect(gradeColor(c, 'D'), c.high);
    expect(gradeColor(c, 'F'), c.critical);
    expect(gradeTextColor(c, 'A'), c.fixText);
    expect(gradeTextColor(c, 'B'), c.lowText);
    expect(gradeTextColor(c, 'C'), c.mediumText);
    expect(gradeTextColor(c, 'D'), c.highText);
    expect(gradeTextColor(c, 'F'), c.criticalText);
  });

  test('coverage reason copy is the addendum table', () {
    const copy = {
      'no_detector': 'no detector yet',
      'scanner_unavailable': 'Bandit unavailable — run setup again',
      'no_python_files': 'no Python files found',
      'all_files_skipped': 'every Python file was skipped',
      'no_output': 'the scanner produced no output',
      'not_applicable': 'not applicable to uploads',
      'targeted_excluded': 'not selected',
      'semgrep_unavailable': "Semgrep isn't available on this PC",
      'rules_missing': 'Semgrep rules not downloaded — run setup again',
      'no_supported_files': 'no files Semgrep or Bandit can read',
      'no_framework_detected': 'no web framework recognised',
      'framework_unsupported': "some web frameworks aren't analysed yet",
    };
    expect(kCoverageReasonCopy, copy);
    expect(kCoverageReasonCodes, kCoverageReasonCopy.keys.toList());
    expect(coverageReasonCopy('weird\u202E'), 'weird\\u202E');
  });

  test('M2 reason codes follow M1s seven, with their copy', () {
    expect(kCoverageReasonCodes.sublist(7, 10), [
      'semgrep_unavailable',
      'rules_missing',
      'no_supported_files',
    ]);
    expect(
      coverageReasonCopy('semgrep_unavailable'),
      "Semgrep isn't available on this PC",
    );
    expect(
      coverageReasonCopy('rules_missing'),
      'Semgrep rules not downloaded — run setup again',
    );
    expect(
      coverageReasonCopy('no_supported_files'),
      'no files Semgrep or Bandit can read',
    );
    expect(
      coverageReasonCopy('scanner_unavailable'),
      'Bandit unavailable — run setup again',
    );
  });

  test('the framework reason codes come last, with their copy', () {
    const codes = kCoverageReasonCodes;
    expect(codes.sublist(codes.length - 2), [
      'no_framework_detected',
      'framework_unsupported',
    ]);
    expect(
      coverageReasonCopy('framework_unsupported'),
      "some web frameworks aren't analysed yet",
    );
    expect(
      coverageReasonCopy('no_framework_detected'),
      'no web framework recognised',
    );
  });

  test('incompleteReason: most common reason code among skipped checks', () {
    const cov = {
      'injection': 'skipped',
      'jwt': 'skipped',
      'mfa': 'skipped',
      'email_auth': 'n/a',
    };
    const reasons = {
      'injection': 'no_python_files',
      'jwt': 'no_python_files',
      'mfa': 'no_detector',
      'email_auth': 'not_applicable',
    };
    final scan = nothing(reasons: reasons, cov: cov);
    expect(scan.incompleteReason, 'no Python files found');
  });

  test('incompleteReason: the code wins over a scanner error', () {
    const errors = ['Bandit crashed\u202E'];
    const reasons = {'injection': 'scanner_unavailable'};
    final coded = nothing(reasons: reasons, errors: errors);
    expect(coded.incompleteReason, 'Bandit unavailable — run setup again');
    final errorOnly = nothing(errors: errors);
    expect(errorOnly.incompleteReason, 'Bandit crashed\\u202E');
  });

  test('incompleteReason: ties break by reason code order', () {
    const cov = {'injection': 'skipped', 'jwt': 'skipped'};
    const reasons = {'injection': 'scanner_unavailable', 'jwt': 'no_detector'};
    final tie = nothing(reasons: reasons, cov: cov);
    expect(tie.incompleteReason, 'no detector yet');
    expect(done(fakeSummary(total: 3)).incompleteReason, isNull);
  });

  test('legacy summary without coverage_reasons falls back', () {
    final legacy = nothing();
    expect(legacy.incompleteReason, kNoSourceFilesReason);
    expect(scanStateOf(legacy), ScanState.nothingScanned);
    expect(coverageFooter(legacy), 'Coverage: 1 skipped, 1 n/a');
    expect(ScanSummary.fromJson(scanJson(status: 'done')).projectId, isNull);
    final bare = fakeScan(status: 'done', coverage: const {});
    expect(coverageFooter(bare), isNull);
  });

  test('coverage footer and checks-ran text', () {
    const reasons = {
      'rate_limit': 'no_detector',
      'mfa': 'no_detector',
      'api_auth': 'no_detector',
      'email_auth': 'not_applicable',
    };
    const skipped = {'rate_limit', 'mfa', 'api_auth'};
    String coverageOf(String id) {
      if (skipped.contains(id)) return 'skipped';
      if (id == 'email_auth') return 'n/a';
      return 'ran';
    }

    final cov = {for (final id in kCategoryIds) id: coverageOf(id)};
    final summary = fakeSummary(total: 0, grade: 'A', coverageReasons: reasons);
    final s = done(summary, cov: cov);
    const first = '3 checks skipped (no detector yet)';
    const second = '1 check skipped (not applicable to uploads)';
    expect(coverageFooter(s), '$first · $second');
    expect(checksRanText(s), '8 of 12 checks ran');
    final bare = fakeScan(status: 'done', coverage: const {});
    expect(checksRanText(bare), isNull);
  });

  test('partial reasons render as partly ran after skipped ones', () {
    const cov = {
      'email_auth': 'n/a',
      'rate_limit': 'partial',
      'mfa': 'partial',
      'api_auth': 'partial',
      'session': 'ran',
    };
    const reasons = {
      'email_auth': 'not_applicable',
      'rate_limit': 'framework_unsupported',
      'mfa': 'framework_unsupported',
      'api_auth': 'framework_unsupported',
    };
    final summary = fakeSummary(coverageReasons: reasons);
    final scan = fakeScan(status: 'done', coverage: cov, summary: summary);
    expect(
      coverageFooter(scan),
      '1 check skipped (not applicable to uploads) · '
      "3 checks partly ran (some web frameworks aren't analysed yet)",
    );
    const onlyPartial = {'api_auth': 'no_framework_detected'};
    final partial = fakeSummary(coverageReasons: onlyPartial);
    final next = fakeScan(status: 'done', coverage: cov, summary: partial);
    const only = '1 check partly ran (no web framework recognised)';
    expect(coverageFooter(next), only);
  });
}
