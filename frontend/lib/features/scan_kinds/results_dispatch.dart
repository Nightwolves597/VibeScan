import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/widgets.dart';
import '../results/results_page.dart';
import 'noncode_results_shell.dart';

/// The results page of [scan]: [ResultsPage] for a code scan, else the
/// shared [NonCodeResultsShell].
Widget resultsFor(ScanSummary scan, {int? linkedFindingId}) {
  if (scan.isCode) {
    return ResultsPage(scanId: scan.id, linkedFindingId: linkedFindingId);
  }
  return NonCodeResultsShell(
    scanId: scan.id,
    scan: scan,
    linkedFindingId: linkedFindingId,
  );
}

/// `/scans/:id/findings[/:fid]`: loads the scan, then [resultsFor] it.
class ScanResultsRoute extends ConsumerWidget {
  const ScanResultsRoute({
    super.key,
    required this.scanId,
    this.linkedFindingId,
  });

  final String scanId;
  final int? linkedFindingId;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final scan = ref.watch(scanProvider(scanId));
    final value = scan.value;
    if (value != null) {
      return resultsFor(value, linkedFindingId: linkedFindingId);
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

  /// The loading and error states keep a way back (a link may name a scan
  /// that is slow to load, or gone).
  AppBar _appBar() {
    return AppBar(
      leading: const AppBackButton(fallback: '/'),
      title: const Text('Results'),
    );
  }
}
