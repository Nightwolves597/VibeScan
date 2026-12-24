import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/format.dart';

void main() {
  test('formatBytes uses binary units with sensible precision', () {
    expect(formatBytes(12), '12 B');
    expect(formatBytes(1536), '1.5 KB');
    expect(formatBytes(986 * 1024), '986 KB');
    expect(formatBytes(51 * 1024 * 1024), '51.0 MB');
    expect(formatBytes(3 * 1024 * 1024 * 1024), '3.00 GB');
  });

  test('relativeTime buckets', () {
    final now = DateTime.utc(2026, 10, 16, 12, 0, 0);
    expect(relativeTime(null, now: now), '-');
    expect(
      relativeTime(now.subtract(const Duration(seconds: 10)), now: now),
      'just now',
    );
    expect(
      relativeTime(now.subtract(const Duration(minutes: 3)), now: now),
      '3 min ago',
    );
    expect(
      relativeTime(now.subtract(const Duration(hours: 2)), now: now),
      '2 h ago',
    );
    expect(
      relativeTime(now.subtract(const Duration(hours: 30)), now: now),
      'yesterday',
    );
    expect(
      relativeTime(now.subtract(const Duration(days: 5)), now: now),
      '5 days ago',
    );
    expect(relativeTime(DateTime.utc(2026, 1, 2), now: now), '2026-01-02');
    // clock skew (server slightly ahead) must not produce negative text
    expect(
      relativeTime(now.add(const Duration(seconds: 20)), now: now),
      'just now',
    );
  });

  test('labels and orders', () {
    expect(severityLabel('critical'), 'Critical');
    expect(severityLabel('false_positive'), 'false_positive');
    expect(kSeverityOrder, ['critical', 'high', 'medium', 'low', 'info']);
    expect(severityRank('high'), 1);
    expect(severityRank('unknown'), 5);
    expect(phaseLabel('ai_triage'), 'AI triage');
    expect(statusLabel('false_positive'), 'Not an issue');
    expect(kPhaseOrder.first, 'queued');
    expect(kPhaseOrder.last, 'done');
    expect(kCategoryIds.length, 12);
    expect(categoryLabel('xss_csrf_ssrf'), 'XSS / CSRF / SSRF');
    expect(categoryLabel('nope'), 'nope');
    expect(categoryIcon('jwt'), isA<IconData>());
    expect(categoryIcon('nope'), Icons.bug_report_outlined);
  });

  test('gradeFor follows the spec thresholds', () {
    expect(gradeFor(0), 'A');
    expect(gradeFor(4.9), 'A');
    expect(gradeFor(5), 'B');
    expect(gradeFor(14.9), 'B');
    expect(gradeFor(15), 'C');
    expect(gradeFor(34.9), 'C');
    expect(gradeFor(35), 'D');
    expect(gradeFor(69.9), 'D');
    expect(gradeFor(70), 'F');
    expect(gradeFor(100), 'F');
  });

  test('label fallbacks escape control and bidi characters', () {
    const evil = 'a\u202Eb';
    const shown = r'a\u202Eb';
    expect(severityLabel(evil), shown);
    expect(phaseLabel(evil), shown);
    expect(statusLabel(evil), shown);
    expect(categoryLabel(evil), shown);
    expect(severityLabel('high'), 'High');
    expect(statusLabel('done'), 'Done');
  });

  test('finding statuses include fixed and read plainly', () {
    expect(statusLabel('fixed'), 'Fixed');
    expect(statusLabel('false_positive'), 'Not an issue');
    expect(kFindingStatuses.length, 6);
    expect(kFindingStatuses.sublist(0, 3), ['open', 'confirmed', 'fixed']);
    expect(kFindingStatuses[3], 'false_positive');
    expect(kFindingStatuses[4], 'accepted_risk');
    expect(kFindingStatuses[5], 'dismissed');
  });

  test('greetingFor uses the browser clock and an optional name', () {
    expect(greetingFor(DateTime(2026, 10, 29, 8), ''), 'Good morning');
    expect(greetingFor(DateTime(2026, 10, 29, 5), ''), 'Good morning');
    expect(
      greetingFor(DateTime(2026, 10, 29, 12), 'Ali'),
      'Good afternoon, Ali',
    );
    expect(greetingFor(DateTime(2026, 10, 29, 17, 59), ''), 'Good afternoon');
    expect(greetingFor(DateTime(2026, 10, 29, 21), '  '), 'Good evening');
    expect(greetingFor(DateTime(2026, 10, 29, 3), ''), 'Good evening');
  });

  test('greetingFor trims the name and escapes control characters', () {
    expect(
      greetingFor(DateTime(2026, 10, 29, 9), '  Ali  '),
      'Good morning, Ali',
    );
    expect(
      greetingFor(DateTime(2026, 10, 29, 9), 'Ali\u202Egnp.exe'),
      r'Good morning, Ali\u202Egnp.exe',
    );
  });
}
