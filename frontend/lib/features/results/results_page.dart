import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/ai_models.dart';
import '../../core/api_client.dart';
import '../../core/appearance.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/routes_models.dart';
import '../../core/status.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import '../scan_kinds/registry.dart';
import 'count_tiles.dart';
import 'finding_row.dart';
import 'language_footer.dart';
import 'linked_finding.dart';
import 'routes_view.dart';
import 'segments.dart';
import 'verdict_row.dart';

/// How long the search box waits after the last keystroke before querying.
const Duration kResultsSearchDebounce = Duration(milliseconds: 300);

const int _kPageSize = 50;

/// How often rows are re-fetched while AI results land.
const Duration _kAiRefreshEvery = Duration(seconds: 5);

/// What the results page lists: the findings or the route inventory.
enum ResultsView { findings, routes }

/// `/scans/:id/findings`, `/scans/:id/findings/:fid` and `/scans/:id/routes`:
/// the verdict, then the counts and the grouped findings of one scan, or its
/// routes. Rows expand in place.
class ResultsPage extends ConsumerStatefulWidget {
  const ResultsPage({
    super.key,
    required this.scanId,
    this.linkedFindingId,
    this.view = ResultsView.findings,
    this.routeId,
  });

  final String scanId;
  final int? linkedFindingId;
  final ResultsView view;

  /// The route to expand in the Routes view (`?route=`).
  final String? routeId;

  @override
  ConsumerState<ResultsPage> createState() => _ResultsPageState();
}

class _ResultsPageState extends ConsumerState<ResultsPage> {
  ResultsSegment _segment = ResultsSegment.all;
  String _query = '';
  String _category = '';
  int _pages = 1;
  bool _linkedSeeded = false;

  /// When the rows were last refreshed for AI progress (clockProvider time).
  DateTime? _lastAiRefresh;

  /// Expanded finding id per group title: one open row per group.
  final Map<String, int> _expanded = <String, int>{};
  final Set<int> _busy = <int>{};
  final TextEditingController _search = TextEditingController();
  final GlobalKey _linkedKey = GlobalKey();
  Timer? _debounce;

  @override
  void didUpdateWidget(covariant ResultsPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    final sameScan = oldWidget.scanId == widget.scanId;
    final sameLink = oldWidget.linkedFindingId == widget.linkedFindingId;
    if (sameScan && sameLink) return;
    _debounce?.cancel();
    _search.clear();
    _segment = ResultsSegment.all;
    _query = '';
    _category = '';
    _pages = 1;
    _linkedSeeded = false;
    _lastAiRefresh = null;
    _expanded.clear();
  }

  @override
  void dispose() {
    _debounce?.cancel();
    _search.dispose();
    super.dispose();
  }

  int _aiDone(ScanAi? ai) => (ai?.triage.done ?? 0) + (ai?.review.done ?? 0);

  /// Re-fetches the rows and counts as AI results land: at most once per
  /// [_kAiRefreshEvery], and always once when the AI stops.
  void _onScan(
    AsyncValue<ScanSummary>? previous,
    AsyncValue<ScanSummary> next,
  ) {
    final scan = next.value;
    if (scan == null) return;
    final now = ref.read(clockProvider)();
    final before = previous?.value;
    if (before == null) {
      _lastAiRefresh = now;
      return;
    }
    final wasActive = before.ai?.isActive ?? false;
    final stopped = wasActive && !(scan.ai?.isActive ?? false);
    final changed = _aiDone(before.ai) != _aiDone(scan.ai);
    final last = _lastAiRefresh;
    final due = last == null || now.difference(last) >= _kAiRefreshEvery;
    if (!stopped && !(changed && due)) return;
    _lastAiRefresh = now;
    ref.invalidate(findingsProvider);
    ref.invalidate(segmentCountsProvider(widget.scanId));
  }

  FindingsKey _keyFor(int page) {
    final filters = filtersFor(
      _segment,
      q: _query,
      category: _category,
      offset: page * _kPageSize,
    );
    return (scanId: widget.scanId, filters: filters);
  }

  /// Any change of the query restarts at the first page.
  void _restart({ResultsSegment? segment, String? query, String? category}) {
    setState(() {
      _segment = segment ?? _segment;
      _query = query ?? _query;
      _category = category ?? _category;
      _pages = 1;
      _expanded.clear();
    });
  }

  void _onSearchChanged(String text) {
    _debounce?.cancel();
    _debounce = Timer(kResultsSearchDebounce, () {
      if (!mounted) return;
      final q = text.trim();
      if (q != _query) _restart(query: q);
    });
  }

  void _toggle(String group, int id) {
    setState(() {
      if (_expanded[group] == id) {
        _expanded.remove(group);
      } else {
        _expanded[group] = id;
      }
    });
  }

  Future<void> _triage(Finding f, String status) async {
    setState(() => _busy.add(f.id));
    try {
      await ref.read(apiClientProvider).updateFinding(f.id, status: status);
      if (!mounted) return;
      ref.invalidate(findingsProvider);
      ref.invalidate(scanProvider(widget.scanId));
      ref.invalidate(segmentCountsProvider(widget.scanId));
      ref.invalidate(findingProvider(f.id));
      // Open counts and grades on Home and Projects change with the status.
      ref.invalidate(projectsProvider);
      ref.invalidate(statsOverviewProvider);
    } on ApiException catch (e) {
      _say(escapeControlChars(e.display));
    } catch (_) {
      _say('Could not save. Please try again.');
    } finally {
      if (mounted) setState(() => _busy.remove(f.id));
    }
  }

  void _say(String message) {
    if (!mounted) return;
    final messenger = ScaffoldMessenger.of(context);
    messenger.showSnackBar(SnackBar(content: Text(message)));
  }

  @override
  Widget build(BuildContext context) {
    ref.listen(scanProvider(widget.scanId), _onScan);
    final scanAsync = ref.watch(scanProvider(widget.scanId));
    final scan = scanAsync.value;
    final Widget body;
    if (scan != null) {
      body = _body(context, scan);
    } else if (scanAsync.hasError) {
      body = ListView(
        padding: pagePadding(context),
        children: [
          ErrorCard(
            title: 'Could not load this scan',
            error: scanAsync.error!,
            onRetry: () => ref.invalidate(scanProvider(widget.scanId)),
          ),
        ],
      );
    } else {
      body = const Center(child: CircularProgressIndicator());
    }
    return Scaffold(
      body: SafeArea(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _header(context, scan),
            Expanded(child: body),
          ],
        ),
      ),
    );
  }

  bool _lists(ScanSummary scan) {
    final state = scanStateOf(scan);
    return state == ScanState.issues || state == ScanState.clean;
  }

  bool get _findingsView => widget.view == ResultsView.findings;

  /// The scan's route summary when the Findings/Routes switch is shown.
  RoutesSummary? _switchable(ScanSummary? scan) {
    final routes = scan == null ? null : routesSummaryOf(scan);
    if (routes == null || routes.status == 'not_run') return null;
    return routes;
  }

  Widget _header(BuildContext context, ScanSummary? scan) {
    final c = VsColors.of(context);
    final gutter = pagePadding(context).left - 8;
    final id = Uri.encodeComponent(widget.scanId);
    final routes = _switchable(scan);
    final searchable = scan != null && _lists(scan) && _findingsView;
    return Padding(
      padding: EdgeInsets.fromLTRB(gutter, 8, gutter, 0),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              const AppBackButton(fallback: '/'),
              const SizedBox(width: 4),
              Expanded(
                child: Text(
                  scan?.title ?? 'Results',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: VsText.heading.copyWith(color: c.label),
                ),
              ),
              IconButton(
                icon: const Icon(Icons.timeline),
                tooltip: 'Step log',
                onPressed: () => context.push('/scans/$id'),
              ),
            ],
          ),
          if (routes != null)
            Padding(
              padding: const EdgeInsets.only(left: 8, right: 8, bottom: 8),
              child: Align(
                alignment: Alignment.centerLeft,
                child: _viewSwitch(routes),
              ),
            ),
          if (searchable)
            Padding(
              padding: const EdgeInsets.only(left: 8, right: 8, bottom: 4),
              child: Row(
                children: [
                  Expanded(child: _searchField()),
                  const SizedBox(width: 8),
                  _categoryMenu(scan.summary),
                ],
              ),
            ),
        ],
      ),
    );
  }

  Widget _searchField() {
    return TextField(
      key: const Key('results-search'),
      controller: _search,
      onChanged: _onSearchChanged,
      textInputAction: TextInputAction.search,
      decoration: const InputDecoration(
        hintText: 'Search findings',
        prefixIcon: Icon(Icons.search),
        constraints: BoxConstraints(minHeight: VsShapes.minTarget),
      ),
    );
  }

  Widget _categoryMenu(RiskSummary? summary) {
    final c = VsColors.of(context);
    final present = (summary?.byCategory ?? const <String, int>{}).keys;
    final ids = <String>[
      for (final id in kCategoryIds)
        if (present.contains(id)) id,
      ...(present.where((id) => !kCategoryIds.contains(id)).toList()..sort()),
    ];
    final current = _category.isEmpty
        ? 'All categories'
        : categoryLabel(_category);
    return PopupMenuButton<String>(
      key: const Key('results-category'),
      tooltip: 'Category',
      initialValue: _category,
      onSelected: (id) => _restart(category: id),
      itemBuilder: (_) => [
        const PopupMenuItem<String>(value: '', child: Text('All categories')),
        for (final id in ids)
          PopupMenuItem<String>(value: id, child: Text(categoryLabel(id))),
      ],
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: VsShapes.minTarget),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 8),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.filter_list, color: c.tintText),
              const SizedBox(width: 4),
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 160),
                child: Text(
                  current,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: VsText.body.copyWith(color: c.tintText),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  String _segmentText(ResultsSegment s, SegmentCounts? counts) {
    if (counts == null) return segmentLabel(s);
    return '${segmentLabel(s)} · ${counts.of(s)}';
  }

  /// Findings / Routes (N): each segment opens its own URL.
  Widget _viewSwitch(RoutesSummary routes) {
    final id = Uri.encodeComponent(widget.scanId);
    return SegmentedButton<ResultsView>(
      key: const Key('results-view'),
      showSelectedIcon: false,
      style: _segmentStyle(),
      segments: [
        const ButtonSegment<ResultsView>(
          value: ResultsView.findings,
          label: Text('Findings'),
        ),
        ButtonSegment<ResultsView>(
          value: ResultsView.routes,
          label: Text('Routes (${routes.total})'),
        ),
      ],
      selected: <ResultsView>{widget.view},
      onSelectionChanged: (picked) {
        final view = picked.first;
        final path = view == ResultsView.routes ? 'routes' : 'findings';
        context.go('/scans/$id/$path');
      },
    );
  }

  ButtonStyle _segmentStyle() {
    final c = VsColors.of(context);
    return ButtonStyle(
      backgroundColor: WidgetStateProperty.resolveWith((states) {
        return states.contains(WidgetState.selected) ? c.tintFill : c.surface;
      }),
      foregroundColor: WidgetStateProperty.resolveWith((states) {
        return states.contains(WidgetState.selected) ? c.onTint : c.label;
      }),
      side: WidgetStatePropertyAll(BorderSide(color: c.separator)),
      minimumSize: const WidgetStatePropertyAll(Size(0, VsShapes.minTarget)),
      tapTargetSize: MaterialTapTargetSize.padded,
    );
  }

  Widget _switcher(SegmentCounts? counts) {
    return SegmentedButton<ResultsSegment>(
      showSelectedIcon: false,
      style: _segmentStyle(),
      segments: [
        for (final s in ResultsSegment.values)
          ButtonSegment<ResultsSegment>(
            value: s,
            label: Text(_segmentText(s, counts), textAlign: TextAlign.center),
          ),
      ],
      selected: <ResultsSegment>{_segment},
      onSelectionChanged: (picked) => _restart(segment: picked.first),
    );
  }

  Widget _body(BuildContext context, ScanSummary scan) {
    final c = VsColors.of(context);
    final state = scanStateOf(scan);
    final lists = _lists(scan);
    final counts = lists
        ? ref.watch(segmentCountsProvider(widget.scanId)).value
        : null;
    final footer = coverageFooter(scan);
    final languages = languageFooter(scan.summary);
    final showFooter = lists || state == ScanState.nothingScanned;
    if (!_findingsView) {
      return SingleChildScrollView(
        padding: pagePadding(context),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            VerdictRow(scan: scan, counts: counts),
            for (final card in kCodeResultsCards) ?card(context, scan),
            const SizedBox(height: 16),
            RoutesView(
              scanId: widget.scanId,
              scan: scan,
              expandRouteId: widget.routeId,
            ),
          ],
        ),
      );
    }
    final children = <Widget>[
      VerdictRow(scan: scan, counts: counts),
      for (final card in kCodeResultsCards) ?card(context, scan),
      if (lists) ...[
        const SizedBox(height: 16),
        CountTiles(bySeverity: scan.summary?.bySeverity ?? const {}),
        const SizedBox(height: 16),
        _switcher(counts),
        const SizedBox(height: 16),
        ..._listing(context),
      ],
      if (state == ScanState.nothingScanned) ...[
        const SizedBox(height: 16),
        Text(
          'Nothing was checked, so there is nothing to list.',
          style: VsText.body.copyWith(color: c.secondaryLabel),
        ),
      ],
      if (showFooter && footer != null) ...[
        const SizedBox(height: 16),
        Text(
          footer,
          key: const Key('results-footer'),
          style: VsText.secondary.copyWith(color: c.secondaryLabel),
        ),
        if (languages != null) ...[
          const SizedBox(height: 4),
          Text(
            languages,
            key: const Key('results-language-footer'),
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
        ],
      ],
    ];
    return SingleChildScrollView(
      padding: pagePadding(context),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: children,
      ),
    );
  }

  /// The pinned linked finding, the grouped rows and Load more.
  List<Widget> _listing(BuildContext context) {
    final c = VsColors.of(context);
    final pages = <AsyncValue<FindingsPage>>[
      for (var i = 0; i < _pages; i++) ref.watch(findingsProvider(_keyFor(i))),
    ];
    final first = pages.first;
    if (!first.hasValue) {
      if (first.hasError) {
        return [
          ErrorCard(
            title: 'Could not load the findings',
            error: first.error!,
            onRetry: () => ref.invalidate(findingsProvider),
          ),
        ];
      }
      return const [Center(child: CircularProgressIndicator())];
    }
    final loaded = <Finding>[
      for (final p in pages)
        if (p.hasValue) ...p.requireValue.items,
    ];
    final total = first.requireValue.total;
    final linked = widget.linkedFindingId;
    final firstItems = first.requireValue.items;
    final inFirstPage = linked != null && firstItems.any((f) => f.id == linked);
    final pinnedId = linked != null && !inFirstPage ? linked : null;
    final visible = [
      for (final f in loaded)
        if (pinnedId == null || f.id != pinnedId) f,
    ];
    final groups = groupsFor(_segment, visible);
    final seedId = inFirstPage && !_linkedSeeded ? linked : null;
    if (seedId != null) _seedLinked(groups, seedId);
    final last = pages.last;
    final lastItems = last.value?.items ?? const <Finding>[];
    final moreToLoad = lastItems.isNotEmpty && loaded.length < total;
    final sections = <Widget>[];
    for (final g in groups) {
      sections.add(_group(context, g));
      sections.add(const SizedBox(height: 16));
    }
    return [
      if (pinnedId != null) ...[
        LinkedFindingPanel(
          scanId: widget.scanId,
          findingId: pinnedId,
          onTriage: _triage,
        ),
        const SizedBox(height: 16),
      ],
      if (visible.isEmpty && pinnedId == null)
        Text(
          'No findings.',
          style: VsText.body.copyWith(color: c.secondaryLabel),
        ),
      ...sections,
      if (moreToLoad) _loadMore(),
      if (last.isLoading && !last.hasValue)
        const Center(child: CircularProgressIndicator()),
      if (last.hasError && !last.hasValue)
        ErrorCard(
          title: 'Could not load more findings',
          error: last.error!,
          onRetry: () => ref.invalidate(findingsProvider),
        ),
    ];
  }

  Widget _loadMore() {
    return Center(
      child: OutlinedButton(
        key: const Key('results-load-more'),
        onPressed: () => setState(() => _pages++),
        child: const Text('Load more'),
      ),
    );
  }

  void _seedLinked(List<FindingGroup> groups, int linked) {
    _linkedSeeded = true;
    for (final g in groups) {
      if (g.items.any((f) => f.id == linked)) _expanded[g.title] = linked;
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final target = _linkedKey.currentContext;
      if (!mounted || target == null) return;
      unawaited(Scrollable.ensureVisible(target));
    });
  }

  Widget _group(BuildContext context, FindingGroup g) {
    final c = VsColors.of(context);
    return VsPanel(
      padding: const EdgeInsets.fromLTRB(8, 12, 8, 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(8, 0, 8, 8),
            child: Text(
              g.title.toUpperCase(),
              style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
            ),
          ),
          for (final f in g.items) ...[
            if (!identical(f, g.items.first))
              Divider(height: 1, color: c.separator),
            KeyedSubtree(key: _rowKey(f), child: _row(g, f)),
          ],
        ],
      ),
    );
  }

  Key _rowKey(Finding f) {
    if (f.id == widget.linkedFindingId) return _linkedKey;
    return ValueKey<int>(f.id);
  }

  Widget _row(FindingGroup g, Finding f) {
    return FindingRow(
      finding: f,
      expanded: _expanded[g.title] == f.id,
      busy: _busy.contains(f.id),
      onToggle: () => _toggle(g.title, f.id),
      onTriage: (status) => _triage(f, status),
    );
  }
}
