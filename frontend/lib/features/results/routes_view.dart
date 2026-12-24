import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/routes_api.dart';
import '../../core/routes_models.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import 'results_page.dart' show kResultsSearchDebounce;
import 'route_row.dart';

/// Routes per request; "Show more" adds the next page.
const int kRoutesPageSize = 200;

/// One page of a scan's route inventory, keyed by scan id and query; the
/// Routes view watches one instance per loaded page.
final routesProvider = FutureProvider.autoDispose.family(_loadRoutes);

Future<RoutesPage> _loadRoutes(Ref ref, (String, RoutesQuery) key) {
  final (scanId, query) = key;
  return ref.watch(apiClientProvider).scanRoutes(scanId, query: query);
}

/// The filter chips: `flag` value and label.
const List<(String, String)> _flagChips = <(String, String)>[
  ('unauthenticated', 'No sign-in'),
  ('no_rate_limit', 'No rate limit'),
  ('sensitive', 'Sensitive'),
  ('has_findings', 'Has findings'),
];

String _frameworkLabel(String key) {
  return kFrameworkLabels[key] ?? escapeControlChars(key);
}

/// One app's routes in the loaded pages, sorted by path.
class _AppGroup {
  _AppGroup(this.title, this.guards);

  final String title;

  /// "App-wide sign-in: ..." or null when the app has no guards.
  final String? guards;
  final List<RouteItem> routes = <RouteItem>[];
}

String? _guardsLine(RouteApp app) {
  final markers = <String>{
    for (final g in app.guards) escapeControlChars(g.marker),
  };
  if (markers.isEmpty) return null;
  return 'App-wide sign-in: ${markers.join(', ')}';
}

_AppGroup _groupOf(RouteApp app) {
  final root = escapeControlChars(app.root);
  final title = '${_frameworkLabel(app.framework)} · $root';
  return _AppGroup(title, _guardsLine(app));
}

/// [routes] grouped by app in the order of [apps]; routes of an app the page
/// does not list are grouped by their framework, after the known apps.
List<_AppGroup> _groupRoutes(List<RouteApp> apps, List<RouteItem> routes) {
  final groups = <String, _AppGroup>{
    for (final app in apps) app.id: _groupOf(app),
  };
  for (final r in routes) {
    final fallback = _frameworkLabel(r.framework);
    final group = groups.putIfAbsent(r.appId, () => _AppGroup(fallback, null));
    group.routes.add(r);
  }
  final out = [
    for (final g in groups.values)
      if (g.routes.isNotEmpty) g,
  ];
  for (final g in out) {
    g.routes.sort((a, b) => a.path.compareTo(b.path));
  }
  return out;
}

/// The Routes view of a code scan's results: the inventory summary, the
/// search, framework and flag filters, and the routes grouped by app.
class RoutesView extends ConsumerStatefulWidget {
  const RoutesView({
    super.key,
    required this.scanId,
    required this.scan,
    this.expandRouteId,
  });

  final String scanId;
  final ScanSummary scan;

  /// A deep-linked route (`?route=`): expanded when it is in a loaded page.
  final String? expandRouteId;

  @override
  ConsumerState<RoutesView> createState() => _RoutesViewState();
}

class _RoutesViewState extends ConsumerState<RoutesView> {
  String? _framework;
  String? _flag;
  String _query = '';
  int _pages = 1;
  String? _expanded;
  bool _scrolled = false;
  final TextEditingController _search = TextEditingController();
  final GlobalKey _linkedKey = GlobalKey();
  Timer? _debounce;

  @override
  void initState() {
    super.initState();
    _expanded = widget.expandRouteId;
  }

  @override
  void didUpdateWidget(covariant RoutesView oldWidget) {
    super.didUpdateWidget(oldWidget);
    final sameScan = oldWidget.scanId == widget.scanId;
    final sameLink = oldWidget.expandRouteId == widget.expandRouteId;
    if (sameScan && sameLink) return;
    if (!sameScan) {
      _debounce?.cancel();
      _search.clear();
      _framework = null;
      _flag = null;
      _query = '';
      _pages = 1;
    }
    _expanded = widget.expandRouteId;
    _scrolled = false;
  }

  @override
  void dispose() {
    _debounce?.cancel();
    _search.dispose();
    super.dispose();
  }

  RoutesQuery _queryFor(int page) {
    return (
      offset: page * kRoutesPageSize,
      limit: kRoutesPageSize,
      framework: _framework,
      app: null,
      flag: _flag,
      q: _query,
    );
  }

  void _setFramework(String key) {
    setState(() {
      _framework = key.isEmpty ? null : key;
      _pages = 1;
    });
  }

  /// One flag at a time; tapping the selected chip clears it.
  void _toggleFlag(String flag) {
    setState(() {
      _flag = _flag == flag ? null : flag;
      _pages = 1;
    });
  }

  void _onSearchChanged(String text) {
    _debounce?.cancel();
    _debounce = Timer(kResultsSearchDebounce, () {
      if (!mounted) return;
      final q = text.trim();
      if (q == _query) return;
      setState(() {
        _query = q;
        _pages = 1;
      });
    });
  }

  void _toggle(String id) {
    setState(() => _expanded = _expanded == id ? null : id);
  }

  void _openFinding(int id) {
    final scan = Uri.encodeComponent(widget.scanId);
    context.push('/scans/$scan/findings/$id');
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    // The unfiltered first page carries the inventory: summary, apps, edge.
    final base = ref.watch(routesProvider((widget.scanId, kFirstRoutesPage)));
    final page = base.value;
    if (page == null) {
      if (base.hasError) {
        return ErrorCard(
          title: 'Could not load the routes',
          error: base.error!,
          onRetry: () => ref.invalidate(routesProvider),
        );
      }
      return const Center(child: CircularProgressIndicator());
    }
    final note = _statusNote(page.status);
    if (note != null) {
      return Text(note, style: VsText.body.copyWith(color: c.secondaryLabel));
    }
    final summary = routesSummaryOf(widget.scan) ?? page.summary;
    final header = _summary(context, page, summary);
    if (page.total == 0 && page.items.isEmpty) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          ...header,
          const SizedBox(height: 16),
          Text(
            'No routes found — this upload has no web framework VibeScan '
            'recognises',
            key: const Key('routes-empty'),
            style: VsText.body.copyWith(color: c.secondaryLabel),
          ),
        ],
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ...header,
        const SizedBox(height: 16),
        _controls(context, summary),
        const SizedBox(height: 8),
        _chips(),
        const SizedBox(height: 16),
        ..._listing(context, page.apps),
      ],
    );
  }

  String? _statusNote(String status) {
    return switch (status) {
      'pending' => 'Route checks are still running.',
      'skipped' => 'Route checks were skipped for this scan.',
      'not_run' => 'Route checks did not run for this scan.',
      _ => null,
    };
  }

  List<Widget> _summary(
    BuildContext context,
    RoutesPage page,
    RoutesSummary summary,
  ) {
    final c = VsColors.of(context);
    final secondary = VsText.secondary.copyWith(color: c.secondaryLabel);
    final unsupported = summary.unsupported.map(escapeControlChars).toList();
    final atProxy = page.edge.auth || page.edge.limit;
    return [
      Text(
        routesSummaryLine(summary),
        key: const Key('routes-summary'),
        style: VsText.body.copyWith(color: c.label),
      ),
      if (unsupported.isNotEmpty) ...[
        const SizedBox(height: 4),
        Text('Not analysed: ${unsupported.join(', ')}', style: secondary),
      ],
      if (atProxy) ...[
        const SizedBox(height: 4),
        Text('Some results may be enforced at the proxy', style: secondary),
      ],
    ];
  }

  Widget _controls(BuildContext context, RoutesSummary summary) {
    return Row(
      children: [
        Expanded(
          child: TextField(
            key: const Key('routes-search'),
            controller: _search,
            onChanged: _onSearchChanged,
            textInputAction: TextInputAction.search,
            decoration: const InputDecoration(
              hintText: 'Search routes',
              prefixIcon: Icon(Icons.search),
              constraints: BoxConstraints(minHeight: VsShapes.minTarget),
            ),
          ),
        ),
        const SizedBox(width: 8),
        _frameworkMenu(context, summary),
      ],
    );
  }

  Widget _frameworkMenu(BuildContext context, RoutesSummary summary) {
    final c = VsColors.of(context);
    final present = summary.byFramework.keys;
    final keys = <String>[
      for (final k in kFrameworkLabels.keys)
        if (present.contains(k)) k,
      for (final k in present)
        if (!kFrameworkLabels.containsKey(k)) k,
    ];
    final current = _framework;
    final label = current == null ? 'All frameworks' : _frameworkLabel(current);
    final style = VsText.body.copyWith(color: c.tintText);
    return PopupMenuButton<String>(
      key: const Key('routes-framework'),
      tooltip: 'Framework',
      initialValue: current ?? '',
      onSelected: _setFramework,
      itemBuilder: (_) => [
        const PopupMenuItem<String>(value: '', child: Text('All frameworks')),
        for (final k in keys)
          PopupMenuItem<String>(value: k, child: Text(_frameworkLabel(k))),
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
                constraints: const BoxConstraints(maxWidth: 120),
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: style,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _chips() {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        for (final (flag, label) in _flagChips)
          FilterChip(
            key: Key('routes-flag-$flag'),
            label: Text(label),
            selected: _flag == flag,
            onSelected: (_) => _toggleFlag(flag),
          ),
      ],
    );
  }

  /// The grouped rows of the loaded pages and "Show more".
  List<Widget> _listing(BuildContext context, List<RouteApp> apps) {
    final c = VsColors.of(context);
    final pages = <AsyncValue<RoutesPage>>[
      for (var i = 0; i < _pages; i++)
        ref.watch(routesProvider((widget.scanId, _queryFor(i)))),
    ];
    final first = pages.first;
    if (!first.hasValue) {
      if (first.hasError) {
        return [
          ErrorCard(
            title: 'Could not load the routes',
            error: first.error!,
            onRetry: () => ref.invalidate(routesProvider),
          ),
        ];
      }
      return const [Center(child: CircularProgressIndicator())];
    }
    final loaded = <RouteItem>[
      for (final p in pages)
        if (p.hasValue) ...p.requireValue.items,
    ];
    final total = first.requireValue.total;
    final last = pages.last;
    final lastItems = last.value?.items ?? const <RouteItem>[];
    final moreToLoad = lastItems.isNotEmpty && loaded.length < total;
    final sections = <Widget>[];
    for (final g in _groupRoutes(apps, loaded)) {
      sections.add(_group(context, g));
      sections.add(const SizedBox(height: 16));
    }
    final linked = _expanded;
    if (!_scrolled && linked != null && linked == widget.expandRouteId) {
      if (loaded.any((r) => r.id == linked)) _scrollToLinked();
    }
    return [
      if (loaded.isEmpty)
        Text(
          'No routes match these filters.',
          style: VsText.body.copyWith(color: c.secondaryLabel),
        ),
      ...sections,
      if (moreToLoad)
        Center(
          child: OutlinedButton(
            key: const Key('routes-more'),
            onPressed: () => setState(() => _pages++),
            child: const Text('Show more'),
          ),
        ),
      if (last.isLoading && !last.hasValue)
        const Center(child: CircularProgressIndicator()),
      if (last.hasError && !last.hasValue)
        ErrorCard(
          title: 'Could not load more routes',
          error: last.error!,
          onRetry: () => ref.invalidate(routesProvider),
        ),
    ];
  }

  void _scrollToLinked() {
    _scrolled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final target = _linkedKey.currentContext;
      if (!mounted || target == null) return;
      unawaited(Scrollable.ensureVisible(target));
    });
  }

  Widget _group(BuildContext context, _AppGroup g) {
    final c = VsColors.of(context);
    final guards = g.guards;
    final title = VsText.body.copyWith(
      color: c.label,
      fontWeight: FontWeight.w600,
    );
    return VsPanel(
      padding: const EdgeInsets.fromLTRB(8, 12, 8, 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(8, 0, 8, 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(g.title, style: title),
                if (guards != null)
                  Text(
                    guards,
                    style: VsText.secondary.copyWith(color: c.secondaryLabel),
                  ),
              ],
            ),
          ),
          for (final r in g.routes) ...[
            if (!identical(r, g.routes.first))
              Divider(height: 1, color: c.separator),
            _row(r),
          ],
        ],
      ),
    );
  }

  Widget _row(RouteItem r) {
    final linked = r.id == widget.expandRouteId;
    return RouteRow(
      key: linked ? _linkedKey : ValueKey<String>(r.id),
      route: r,
      expanded: _expanded == r.id,
      onTap: () => _toggle(r.id),
      onOpenFinding: _openFinding,
    );
  }
}
