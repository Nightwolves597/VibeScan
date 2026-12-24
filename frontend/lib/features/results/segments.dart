import 'package:flutter/foundation.dart' show immutable;
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/models.dart';
import '../../core/providers.dart';

/// The four views of the results list.
enum ResultsSegment { all, fixSoon, worthALook, done }

String segmentLabel(ResultsSegment s) {
  return switch (s) {
    ResultsSegment.all => 'All',
    ResultsSegment.fixSoon => 'Fix soon',
    ResultsSegment.worthALook => 'Worth a look',
    ResultsSegment.done => 'Done',
  };
}

const String kFixSoonSeverities = 'critical,high,medium';
const String kWorthALookSeverities = 'low,info';
const String kOpenStatuses = 'open,confirmed';
const String kDoneStatuses = 'fixed,false_positive,accepted_risk,dismissed';

final Set<String> _fixSoonSet = kFixSoonSeverities.split(',').toSet();
final Set<String> _openSet = kOpenStatuses.split(',').toSet();
final Set<String> _doneSet = kDoneStatuses.split(',').toSet();

bool isDoneStatus(String status) => _doneSet.contains(status);

/// Server-side filters for [s] (limit 50, sorted by severity).
FindingsFilters filtersFor(
  ResultsSegment s, {
  String q = '',
  String category = '',
  int offset = 0,
}) {
  final (severity, status) = switch (s) {
    ResultsSegment.all => ('', ''),
    ResultsSegment.fixSoon => (kFixSoonSeverities, kOpenStatuses),
    ResultsSegment.worthALook => (kWorthALookSeverities, kOpenStatuses),
    ResultsSegment.done => ('', kDoneStatuses),
  };
  return FindingsFilters(
    severity: severity,
    status: status,
    q: q,
    category: category,
    offset: offset,
  );
}

@immutable
class SegmentCounts {
  const SegmentCounts({
    required this.all,
    required this.fixSoon,
    required this.worthALook,
    required this.done,
  });

  final int all;
  final int fixSoon;
  final int worthALook;
  final int done;

  int of(ResultsSegment s) {
    return switch (s) {
      ResultsSegment.all => all,
      ResultsSegment.fixSoon => fixSoon,
      ResultsSegment.worthALook => worthALook,
      ResultsSegment.done => done,
    };
  }
}

/// Counts for the segment switcher. Fix soon and Worth a look are `limit=1`
/// queries; Done is the summed `by_status` (a query only for legacy summaries
/// without it); All is the summary total.
final segmentCountsProvider = FutureProvider.autoDispose
    .family<SegmentCounts, String>((ref, scanId) async {
      final scan = await ref.watch(scanProvider(scanId).future);
      final api = ref.watch(apiClientProvider);
      final summary = scan.summary;
      final byStatus = summary?.byStatus ?? const <String, int>{};

      Future<int> total(String severity, String status) async {
        final page = await api.findings(
          scanId,
          limit: 1,
          severity: severity,
          status: status,
        );
        return page.total;
      }

      final results = await Future.wait([
        total(kFixSoonSeverities, kOpenStatuses),
        total(kWorthALookSeverities, kOpenStatuses),
        if (byStatus.isEmpty) total('', kDoneStatuses),
      ]);
      final done = byStatus.isEmpty
          ? results[2]
          : _doneSet.fold<int>(0, (sum, s) => sum + (byStatus[s] ?? 0));
      return SegmentCounts(
        all: summary?.total ?? 0,
        fixSoon: results[0],
        worthALook: results[1],
        done: done,
      );
    });

/// A titled run of findings in the results list.
@immutable
class FindingGroup {
  const FindingGroup(this.title, this.items);

  final String title;
  final List<Finding> items;
}

const String _fixSoonTitle = 'Fix soon';
const String _worthALookTitle = 'Worth a look';
const String _doneTitle = 'Done';

/// Groups [items] for display. The All view groups by severity and status:
/// Fix soon (open or confirmed, critical to medium), Worth a look (open or
/// confirmed, anything else) and Done (every other status). The other
/// segments are a single group. Empty groups are dropped.
List<FindingGroup> groupsFor(ResultsSegment s, List<Finding> items) {
  if (items.isEmpty) return const <FindingGroup>[];
  switch (s) {
    case ResultsSegment.fixSoon:
      return [FindingGroup(_fixSoonTitle, items)];
    case ResultsSegment.worthALook:
      return [FindingGroup(_worthALookTitle, items)];
    case ResultsSegment.done:
      return [FindingGroup(_doneTitle, items)];
    case ResultsSegment.all:
      final fixSoon = <Finding>[];
      final worth = <Finding>[];
      final done = <Finding>[];
      for (final f in items) {
        if (!_openSet.contains(f.status)) {
          done.add(f);
        } else if (_fixSoonSet.contains(f.severity)) {
          fixSoon.add(f);
        } else {
          worth.add(f);
        }
      }
      return [
        if (fixSoon.isNotEmpty) FindingGroup(_fixSoonTitle, fixSoon),
        if (worth.isNotEmpty) FindingGroup(_worthALookTitle, worth),
        if (done.isNotEmpty) FindingGroup(_doneTitle, done),
      ];
  }
}
