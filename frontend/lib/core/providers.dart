import 'dart:async';

import 'package:flutter/foundation.dart' show immutable;
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'api_client.dart';
import 'models.dart';

final apiClientProvider = Provider<ApiClient>((ref) {
  final client = ApiClient();
  ref.onDispose(client.close);
  return client;
});

const Duration _healthEvery = Duration(seconds: 10);
const Duration _scanPollEvery = Duration(milliseconds: 1500);
const Duration _scansEvery = Duration(seconds: 5);

/// Intervals live in providers so widget and unit tests can shrink them.
final healthRefreshIntervalProvider = Provider<Duration>((_) => _healthEvery);
final scanPollIntervalProvider = Provider<Duration>((_) => _scanPollEvery);
final scansRefreshIntervalProvider = Provider<Duration>((_) => _scansEvery);

/// `GET /api/health`, refreshed every 10 s while something listens.
final healthProvider = FutureProvider<Health>((ref) async {
  final api = ref.watch(apiClientProvider);
  // Armed before the request so a failing backend is re-probed too.
  final interval = ref.watch(healthRefreshIntervalProvider);
  final timer = Timer(interval, ref.invalidateSelf);
  ref.onDispose(timer.cancel);
  return api.health();
});

final categoriesProvider = FutureProvider<List<CategoryInfo>>((ref) {
  return ref.watch(apiClientProvider).categories();
});

/// `GET /api/scans`, newest first; re-fetched every 5 s while one is active.
final scansProvider = FutureProvider.autoDispose(_loadScans);

Future<List<ScanSummary>> _loadScans(Ref ref) async {
  final api = ref.watch(apiClientProvider);
  final interval = ref.watch(scansRefreshIntervalProvider);
  final scans = await api.scans();
  if (ref.mounted && scans.any((s) => s.isActive)) {
    final timer = Timer(interval, ref.invalidateSelf);
    ref.onDispose(timer.cancel);
  }
  return scans;
}

/// `GET /api/scans/{id}` polled every 1.5 s while queued/running, and while
/// the local AI follow-up of a finished scan is queued or working (spec §2).
/// A transport hiccup (`network_error`) keeps polling; other API errors end
/// the stream so the page can show them.
final scanProvider = StreamProvider.autoDispose.family(_pollScan);

Stream<ScanSummary> _pollScan(Ref ref, String id) async* {
  final api = ref.watch(apiClientProvider);
  final interval = ref.watch(scanPollIntervalProvider);
  var alive = true;
  ref.onDispose(() => alive = false);

  var scan = await api.scan(id);
  yield scan;
  while (alive && (scan.isActive || (scan.ai?.isActive ?? false))) {
    await Future<void>.delayed(interval);
    if (!alive) return;
    try {
      scan = await api.scan(id);
    } on ApiException catch (e) {
      if (e.code == 'network_error') continue;
      rethrow;
    }
    yield scan;
  }
}

/// Server-side filters for `GET /api/scans/{id}/findings`; '' means any.
@immutable
class FindingsFilters {
  const FindingsFilters({
    this.severity = '',
    this.category = '',
    this.status = '',
    this.q = '',
    this.sort = 'severity',
    this.offset = 0,
    this.limit = 50,
  });

  final String severity;
  final String category;
  final String status;
  final String q;
  final String sort;
  final int offset;
  final int limit;

  bool get hasAny => [severity, category, status, q].any((s) => s.isNotEmpty);

  FindingsFilters copyWith({
    String? severity,
    String? category,
    String? status,
    String? q,
    String? sort,
    int? offset,
    int? limit,
  }) {
    return FindingsFilters(
      severity: severity ?? this.severity,
      category: category ?? this.category,
      status: status ?? this.status,
      q: q ?? this.q,
      sort: sort ?? this.sort,
      offset: offset ?? this.offset,
      limit: limit ?? this.limit,
    );
  }

  @override
  bool operator ==(Object other) =>
      other is FindingsFilters &&
      other.severity == severity &&
      other.category == category &&
      other.status == status &&
      other.q == q &&
      other.sort == sort &&
      other.offset == offset &&
      other.limit == limit;

  @override
  int get hashCode =>
      Object.hash(severity, category, status, q, sort, offset, limit);
}

typedef FindingsKey = ({String scanId, FindingsFilters filters});

/// One page of findings; the list page watches one instance per loaded page.
final findingsProvider = FutureProvider.autoDispose.family(_loadFindings);

Future<FindingsPage> _loadFindings(Ref ref, FindingsKey key) {
  final api = ref.watch(apiClientProvider);
  final f = key.filters;
  // ApiClient.findings leaves empty filter strings out of the query.
  return api.findings(
    key.scanId,
    offset: f.offset,
    limit: f.limit,
    severity: f.severity,
    category: f.category,
    status: f.status,
    q: f.q,
    sort: f.sort,
  );
}

final findingProvider = FutureProvider.autoDispose.family(_loadFinding);

Future<Finding> _loadFinding(Ref ref, int id) {
  return ref.watch(apiClientProvider).finding(id);
}

final settingsProvider = FutureProvider.autoDispose(_loadSettings);

Future<AppSettings> _loadSettings(Ref ref) {
  return ref.watch(apiClientProvider).settings();
}

/// `GET /api/projects`, most recently scanned first (server order).
final projectsProvider = FutureProvider.autoDispose<List<Project>>((ref) {
  return ref.watch(apiClientProvider).projects();
});

/// `GET /api/stats/overview` for Home's At a glance.
final statsOverviewProvider = FutureProvider.autoDispose<StatsOverview>((ref) {
  return ref.watch(apiClientProvider).statsOverview();
});

/// `GET /api/projects/{id}`: one project with its scans.
final projectProvider = FutureProvider.autoDispose.family(_loadProject);

Future<ProjectDetail> _loadProject(Ref ref, String id) {
  return ref.watch(apiClientProvider).project(id);
}
