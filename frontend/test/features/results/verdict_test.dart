import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/features/results/segments.dart';
import 'package:vibescan_frontend/features/results/verdict_row.dart';

import '../../support/fakes.dart';

ScanSummary doneScan(RiskSummary summary, {Map<String, String>? coverage}) {
  return fakeScan(
    status: 'done',
    phase: 'done',
    progress: 100,
    summary: summary,
    coverage: coverage ?? const {'injection': 'ran'},
  );
}

SegmentCounts countsOf({required int fixSoon, required int worthALook}) {
  return SegmentCounts(
    all: fixSoon + worthALook,
    fixSoon: fixSoon,
    worthALook: worthALook,
    done: 0,
  );
}

void main() {
  test('fix soon falls back to severity counts', () {
    final scan = doneScan(fakeSummary(total: 1, bySeverity: const {'high': 1}));
    expect(verdictText(scan, null), '1 thing to fix before you share this');
    final many = doneScan(
      fakeSummary(
        total: 4,
        bySeverity: const {'critical': 1, 'high': 1, 'medium': 2},
      ),
    );
    expect(verdictText(many, null), '4 things to fix before you share this');
  });

  test('counts win over the summary severities', () {
    final scan = doneScan(fakeSummary(total: 2, bySeverity: const {'high': 2}));
    final counts = countsOf(fixSoon: 5, worthALook: 0);
    expect(verdictText(scan, counts), '5 things to fix before you share this');
  });

  test('only minor findings: worth a look', () {
    final scan = doneScan(
      fakeSummary(
        total: 2,
        bySeverity: const {'low': 2},
        byStatus: const {'open': 2},
      ),
    );
    final counts = countsOf(fixSoon: 0, worthALook: 2);
    expect(verdictText(scan, counts), '2 things worth a look — nothing urgent');
    final one = countsOf(fixSoon: 0, worthALook: 1);
    expect(verdictText(scan, one), '1 thing worth a look — nothing urgent');
    expect(verdictText(scan, null), '2 things worth a look — nothing urgent');
  });

  test('nothing open reads as handled', () {
    final scan = doneScan(
      fakeSummary(
        total: 2,
        bySeverity: const {'low': 2},
        byStatus: const {'open': 2},
      ),
    );
    final counts = countsOf(fixSoon: 0, worthALook: 0);
    expect(verdictText(scan, counts), 'Everything here has been handled');
  });

  test('clean scans', () {
    final handled = doneScan(
      fakeSummary(total: 3, byStatus: const {'fixed': 3}),
    );
    expect(verdictText(handled, null), 'Everything here has been handled');
    final empty = doneScan(
      fakeSummary(total: 0, grade: 'A', bySeverity: const {}),
    );
    expect(
      verdictText(empty, null),
      'Nothing to fix — this scan came back clean',
    );
  });

  test('nothing scanned names the reason', () {
    final summary = fakeSummary(
      grade: null,
      incomplete: true,
      total: 0,
      bySeverity: const {},
      coverageReasons: const {'injection': 'no_detector'},
    );
    final scan = doneScan(summary, coverage: const {'injection': 'skipped'});
    expect(verdictText(scan, null), 'Nothing was scanned: no detector yet');
  });

  test('failed, cancelled and running', () {
    final failed = fakeScan(status: 'failed');
    expect(verdictText(failed, null), 'Scan failed: unknown error');
    final bidi = fakeScan(status: 'failed', error: 'boom\u202E');
    expect(verdictText(bidi, null), r'Scan failed: boom\u202E');
    final cancelled = fakeScan(status: 'cancelled');
    expect(verdictText(cancelled, null), 'This scan was cancelled');
    final running = fakeScan(status: 'running');
    expect(verdictText(running, null), 'Still scanning…');
  });

  test('files scanned text', () {
    expect(filesScannedText(null), isNull);
    expect(filesScannedText(fakeSummary()), isNull);
    expect(filesScannedText(fakeSummary(filesScanned: 1)), '1 file scanned');
    expect(filesScannedText(fakeSummary(filesScanned: 0)), '0 files scanned');
    expect(filesScannedText(fakeSummary(filesScanned: 23)), '23 files scanned');
  });
}
