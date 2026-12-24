import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/widgets.dart';
import '../scan_kinds/results_dispatch.dart';
import 'results_page.dart';

/// `/scans/:id/routes[?route=]`: loads the scan, then shows the Routes view of
/// a code scan, or [resultsFor] any other kind (R87: non-code scans have no
/// route inventory).
class RoutesResultsRoute extends ConsumerWidget {
  const RoutesResultsRoute({super.key, required this.scanId, this.routeId});

  final String scanId;

  /// The route to expand, from `?route=`.
  final String? routeId;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final scan = ref.watch(scanProvider(scanId));
    final value = scan.value;
    if (value != null) {
      if (!value.isCode) return resultsFor(value);
      return ResultsPage(
        scanId: scanId,
        view: ResultsView.routes,
        routeId: routeId,
      );
    }
    if (!scan.hasError) {
      return Scaffold(
        appBar: _appBar(),
        body: const Center(child: CircularProgressIndicator()),
      );
    }
    return Scaffold(
      appBar: _appBar(),
      body: ListView(
        padding: pagePadding(context),
        children: [
          ErrorCard(
            title: 'Could not load this scan',
            error: scan.error!,
            onRetry: () => ref.invalidate(scanProvider(scanId)),
          ),
        ],
      ),
    );
  }

  AppBar _appBar() {
    return AppBar(
      leading: const AppBackButton(fallback: '/'),
      title: const Text('Results'),
    );
  }
}
