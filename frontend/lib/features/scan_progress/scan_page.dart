import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/api_client.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/widgets.dart';
import '../scan_kinds/noncode_scan_view.dart';
import 'step_log.dart';
import 'waiting_screen.dart';

/// Steps shown on the progress page. Bandit, Semgrep and the analyzers each
/// have their own step; `ai_triage` and `ai_review` still map onto the step
/// before them (Analyzers) until their own steps are added here.
const List<String> kScanPagePhases = <String>[
  'queued',
  'extract',
  'inventory',
  'bandit',
  'semgrep',
  'analyzers',
  'summary',
  'done',
];

/// Index into [kScanPagePhases] for a `Scan.phase`: the last step whose
/// pipeline rank (kPhaseOrder) is not after the phase's rank.
int phaseStepIndex(String phase, String status) {
  if (status == 'done') return kScanPagePhases.length - 1;
  final rank = kPhaseOrder.indexOf(phase);
  if (rank < 0) return 0;
  var index = 0;
  for (var i = 0; i < kScanPagePhases.length; i++) {
    if (kPhaseOrder.indexOf(kScanPagePhases[i]) <= rank) index = i;
  }
  return index;
}

class ScanPage extends ConsumerStatefulWidget {
  const ScanPage({super.key, required this.scanId});

  final String scanId;

  @override
  ConsumerState<ScanPage> createState() => _ScanPageState();
}

class _ScanPageState extends ConsumerState<ScanPage> {
  /// True once this page has observed the scan queued or running. Only a scan
  /// seen finishing while the page is open moves on to the results by itself;
  /// a reload or deep link onto a finished scan shows the log instead.
  bool _sawActive = false;

  /// The scan finished live: the waiting screen shows 100 % for
  /// [kCompleteHold] and then results replace it.
  bool _completing = false;

  bool _left = false;
  Timer? _holdTimer;

  String get scanId => widget.scanId;

  @override
  void dispose() {
    _holdTimer?.cancel();
    super.dispose();
  }

  void _openResults() {
    if (_left || !mounted) return;
    _left = true;
    // Replace, so Back leaves for where the user came from, not the screen.
    context.replace('/scans/$scanId/findings');
  }

  void _onScan(ScanSummary scan) {
    if (scan.isActive) {
      _sawActive = true;
      return;
    }
    if (!_sawActive || _completing || _left) return;
    // A scan seen finishing changes its project's grade, history and counts.
    ref.invalidate(projectsProvider);
    ref.invalidate(statsOverviewProvider);
    ref.invalidate(scansProvider);
    if (scan.status == 'done') {
      setState(() => _completing = true);
      _holdTimer = Timer(kCompleteHold, _openResults);
    } else if (scan.status == 'failed' || scan.status == 'cancelled') {
      _openResults();
    }
  }

  Future<void> _cancel() async {
    final messenger = ScaffoldMessenger.of(context);
    try {
      await ref.read(apiClientProvider).cancelScan(scanId);
      if (mounted) ref.invalidate(scansProvider);
      messenger.showSnackBar(
        const SnackBar(
          content: Text('Cancelling - the scanner is being stopped.'),
        ),
      );
    } on ApiException catch (e) {
      final text = escapeControlChars(e.display, keepWhitespace: true);
      messenger.showSnackBar(SnackBar(content: Text(text)));
    } catch (_) {
      messenger.showSnackBar(
        const SnackBar(
          content: Text('Could not cancel the scan. Please try again.'),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<AsyncValue<ScanSummary>>(scanProvider(scanId), (previous, next) {
      final scan = next.value;
      if (scan != null) _onScan(scan);
    });
    final scan = ref.watch(scanProvider(scanId));
    final value = scan.value;
    if (value != null && !value.isCode) return _nonCode(value);
    // A value already cached by another page counts as observed too.
    if (value != null && value.isActive) _sawActive = true;
    if (value != null && _sawActive) {
      return WaitingScreen(
        scan: value,
        onCancel: _cancel,
        complete: _completing,
      );
    }
    return scan.when(
      loading: () =>
          _frame(value, const Center(child: CircularProgressIndicator())),
      error: (error, _) => _frame(
        value,
        ListView(
          padding: pagePadding(context),
          children: [
            ErrorCard(
              title: 'Could not load this scan',
              error: error,
              onRetry: () => ref.invalidate(scanProvider(scanId)),
            ),
          ],
        ),
      ),
      data: (s) => StepLogPage(scan: s),
    );
  }

  /// A network or email scan: its own progress view; once done, its results.
  Widget _nonCode(ScanSummary scan) {
    if (scan.status == 'done') {
      WidgetsBinding.instance.addPostFrameCallback((_) => _openResults());
    }
    return NonCodeScanView(scan: scan, onCancel: _cancel);
  }

  Widget _frame(ScanSummary? value, Widget body) {
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: Text(value?.title ?? 'Scan'),
      ),
      body: body,
    );
  }
}
