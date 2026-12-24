import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/results/segments.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

/// Keeps the autoDispose provider (and the scan stream it watches) alive
/// while the future resolves, as a mounted page would.
Future<SegmentCounts> readCounts(ProviderContainer c) {
  c.listen(segmentCountsProvider('abc'), (_, _) {});
  return c.read(segmentCountsProvider('abc').future);
}

void main() {
  test('segment filters', () {
    final fixSoon = filtersFor(ResultsSegment.fixSoon);
    expect(fixSoon.severity, 'critical,high,medium');
    expect(fixSoon.status, 'open,confirmed');
    expect(filtersFor(ResultsSegment.worthALook).severity, 'low,info');
    expect(
      filtersFor(ResultsSegment.done).status,
      'fixed,false_positive,accepted_risk,dismissed',
    );
    expect(filtersFor(ResultsSegment.done).severity, '');
    expect(
      filtersFor(ResultsSegment.all, q: 'sql', offset: 100),
      const FindingsFilters(q: 'sql', offset: 100),
    );
  });

  test('segment labels and done statuses', () {
    final labels = ResultsSegment.values.map(segmentLabel).toList();
    expect(labels, ['All', 'Fix soon', 'Worth a look', 'Done']);
    for (final s in ['fixed', 'false_positive', 'accepted_risk', 'dismissed']) {
      expect(isDoneStatus(s), isTrue, reason: s);
    }
    for (final s in ['open', 'confirmed', 'weird']) {
      expect(isDoneStatus(s), isFalse, reason: s);
    }
    const counts = SegmentCounts(all: 12, fixSoon: 3, worthALook: 7, done: 2);
    expect(ResultsSegment.values.map(counts.of).toList(), [12, 3, 7, 2]);
  });

  test('segmentCountsProvider: limit-1 queries, summary counts', () async {
    final log = <http.Request>[];
    final totals = {
      'critical,high,medium|open,confirmed': 3,
      'low,info|open,confirmed': 7,
      '|fixed,false_positive,accepted_risk,dismissed': 9,
    };
    ProviderContainer containerFor(RiskSummary summary) {
      return ProviderContainer(
        overrides: [
          scanProvider.overrideWith(
            (ref, id) => Stream.value(
              fakeScan(id: id, status: 'done', summary: summary),
            ),
          ),
          apiClientProvider.overrideWithValue(
            apiWith(
              recordingClient(log, (r) {
                final q = r.url.queryParameters;
                final key = '${q['severity'] ?? ''}|${q['status'] ?? ''}';
                return {'total': totals[key], 'items': []};
              }),
            ),
          ),
        ],
      );
    }

    final c = containerFor(
      fakeSummary(
        total: 12,
        byStatus: const {
          'open': 9,
          'confirmed': 1,
          'fixed': 1,
          'false_positive': 1,
        },
      ),
    );
    addTearDown(c.dispose);
    final counts = await readCounts(c);
    expect(
      [counts.all, counts.fixSoon, counts.worthALook, counts.done],
      [12, 3, 7, 2],
    ); // done from by_status
    expect(log, hasLength(2));
    expect(
      log.every(
        (r) =>
            r.url.queryParameters['limit'] == '1' &&
            r.url.path == '/api/scans/abc/findings',
      ),
      isTrue,
    );
    log.clear();
    // No by_status: Done needs its own query.
    final legacy = containerFor(fakeSummary(total: 12));
    addTearDown(legacy.dispose);
    expect((await readCounts(legacy)).done, 9);
    expect(log, hasLength(3));
  });

  test('groupsFor: All groups by severity AND status', () {
    final items = [
      fakeFinding(id: 1, severity: 'high'),
      fakeFinding(id: 2, severity: 'low'),
      fakeFinding(id: 3, severity: 'medium', status: 'fixed'),
      fakeFinding(id: 4, severity: 'critical', status: 'confirmed'),
      fakeFinding(id: 5, severity: 'info', status: 'dismissed'),
    ];
    final grouped = groupsFor(ResultsSegment.all, items);
    expect(
      grouped.map((g) => '${g.title}: ${g.items.map((f) => f.id).join(',')}'),
      ['Fix soon: 1,4', 'Worth a look: 2', 'Done: 3,5'],
    );
    expect(groupsFor(ResultsSegment.done, [items[2]]).single.title, 'Done');
    expect(groupsFor(ResultsSegment.all, const []), isEmpty);
  });

  test('groupsFor: unknown severity is Worth a look, segments are single', () {
    final odd = fakeFinding(id: 9, severity: 'weird');
    expect(groupsFor(ResultsSegment.all, [odd]).single.title, 'Worth a look');
    expect(groupsFor(ResultsSegment.fixSoon, [odd]).single.title, 'Fix soon');
    expect(
      groupsFor(ResultsSegment.worthALook, [odd]).single.title,
      'Worth a look',
    );
  });
}
