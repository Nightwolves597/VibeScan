import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/ai_copy.dart';
import '../../core/appearance.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/status.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import '../cleanup/delete_actions.dart';
import '../scan_kinds/registry.dart';
import '../scan_new/archive_drop_zone.dart';
import '../scan_new/new_scan_page.dart';
import 'at_a_glance.dart';

/// Home (spec section 9.1): a greeting, the drop zone, At a glance once a
/// scan has finished, and the latest scans.
class DashboardPage extends StatelessWidget {
  const DashboardPage({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Align(
          alignment: Alignment.topCenter,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 840),
            child: SingleChildScrollView(
              padding: pagePadding(context),
              child: const _HomeContent(),
            ),
          ),
        ),
      ),
    );
  }
}

class _HomeContent extends ConsumerWidget {
  const _HomeContent();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final c = VsColors.of(context);
    final health = ref.watch(healthProvider);
    final scans = ref.watch(scansProvider);
    // A scan that finishes while Home is open changes At a glance and the
    // projects' grades.
    ref.listen(scansProvider, (previous, next) {
      if (scanFinishedBetween(previous?.value, next.value)) {
        ref.invalidate(statsOverviewProvider);
        ref.invalidate(projectsProvider);
      }
    });
    final stats = ref.watch(statsOverviewProvider).value;
    final projects = ref.watch(projectsProvider).value ?? const <Project>[];
    final name = ref.watch(appearanceProvider.select((a) => a.displayName));
    final now = ref.watch(clockProvider)();
    final greeting = greetingFor(now, name);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(greeting, style: VsText.title.copyWith(color: c.label)),
        const SizedBox(height: 16),
        if (health.hasValue) HealthBanner(health: health.requireValue),
        if (health.hasError)
          Padding(
            padding: const EdgeInsets.only(bottom: 16),
            child: ErrorCard(
              title: 'Backend unreachable',
              error: health.error!,
              onRetry: () => ref.invalidate(healthProvider),
            ),
          ),
        const _HomeDropZone(),
        if (stats != null && stats.hasScans) ...[
          const SizedBox(height: 24),
          AtAGlance(stats: stats, projects: projects),
        ],
        const SizedBox(height: 24),
        _ScansSection(scans: scans, now: now),
      ],
    );
  }
}

/// True when a scan that was queued or running in [before] is no longer
/// active in [after].
bool scanFinishedBetween(List<ScanSummary>? before, List<ScanSummary>? after) {
  if (before == null || after == null) return false;
  final active = {
    for (final s in before)
      if (s.isActive) s.id,
  };
  return after.any((s) => !s.isActive && active.contains(s.id));
}

/// The Home line when Ollama does not answer; the same sentence as
/// `aiReasonCopy('ollama_unreachable')`.
const String kOllamaDownMessage =
    'The local AI (Ollama) is not running. Start VibeScan with run.cmd, then '
    'press Re-run AI.';

/// AI reason codes that earn a Home banner line: the ones setup or starting
/// VibeScan fixes. Passing states (low memory, a run's own outcome) stay off
/// Home.
const Set<String> _kBannerAiReasons = <String>{
  'ollama_unreachable',
  'ollama_outdated',
  'model_missing',
  'model_not_allowed',
  'model_not_chat',
  'server_unreachable',
  'server_needs_key',
  'server_no_model',
};

/// One warning line per unavailable capability (spec section 4/13 wording).
class HealthBanner extends StatelessWidget {
  const HealthBanner({super.key, required this.health});

  final Health health;

  static List<String> messagesFor(Health h) => <String>[
    if (!h.db || !h.schemaOk) 'Database problem - stop VibeScan, delete data/vibescan.db (it is only a cache) and start it again.',
    if (!h.bandit.available) 'Bandit is not available - scans will fail until setup.cmd / setup.sh is run again.',
    ?_aiLine(h),
  ];

  /// The AI line, only for a reason that setup or starting VibeScan fixes.
  static String? _aiLine(Health h) {
    final code = healthAiReason(h.ollama);
    if (code == null || !_kBannerAiReasons.contains(code)) return null;
    return aiReasonCopy(code, version: h.ollama.version);
  }

  @override
  Widget build(BuildContext context) {
    final messages = messagesFor(health);
    if (messages.isEmpty) return const SizedBox.shrink();
    final c = VsColors.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Card(
        key: const Key('health-banner'),
        color: c.amberBackground,
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              for (final m in messages)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 4),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(Icons.warning_amber_rounded, color: c.amber),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          m,
                          style: VsText.body.copyWith(color: c.amberText),
                        ),
                      ),
                    ],
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

/// The drop zone. A good pick opens New scan with the file chosen; a refused
/// one (wrong type, over 200 MB, several files) says why right under it.
class _HomeDropZone extends ConsumerStatefulWidget {
  const _HomeDropZone();

  @override
  ConsumerState<_HomeDropZone> createState() => _HomeDropZoneState();
}

class _HomeDropZoneState extends ConsumerState<_HomeDropZone> {
  String? _error;

  void _picked(PickedArchive file) {
    ref.read(newScanControllerProvider.notifier).pick(file);
    final error = ref.read(newScanControllerProvider).error;
    setState(() => _error = error);
    if (error == null) context.go('/scan/new');
  }

  void _failed(String message) {
    ref.read(newScanControllerProvider.notifier).setError(message);
    setState(() => _error = message);
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final error = _error;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ArchiveDropZone(onPicked: _picked, onError: _failed),
        if (error != null)
          Padding(
            key: const Key('home-drop-error'),
            padding: const EdgeInsets.only(top: 12),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(Icons.error_outline, size: 18, color: c.criticalText),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    escapeControlChars(error, keepWhitespace: true),
                    style: VsText.secondary.copyWith(color: c.criticalText),
                  ),
                ),
              ],
            ),
          ),
      ],
    );
  }
}

class _ScansSection extends ConsumerWidget {
  const _ScansSection({required this.scans, required this.now});

  final AsyncValue<List<ScanSummary>> scans;
  final DateTime now;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final c = VsColors.of(context);
    return scans.when(
      loading: () => const Padding(
        padding: EdgeInsets.all(24),
        child: Center(child: CircularProgressIndicator()),
      ),
      error: (error, _) => ErrorCard(
        title: 'Could not load scans',
        error: error,
        onRetry: () => ref.invalidate(scansProvider),
      ),
      data: (items) {
        if (items.isEmpty) {
          return Text(
            'Your scans will appear here.',
            style: VsText.body.copyWith(color: c.secondaryLabel),
          );
        }
        return _RecentScans(scans: items.take(10).toList(), now: now);
      },
    );
  }
}

class _RecentScans extends StatelessWidget {
  const _RecentScans({required this.scans, required this.now});

  final List<ScanSummary> scans;
  final DateTime now;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return VsPanel(
      padding: const EdgeInsets.fromLTRB(8, 12, 8, 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(8, 0, 8, 8),
            child: Text(
              'RECENT SCANS',
              style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
            ),
          ),
          for (var i = 0; i < scans.length; i++) ...[
            if (i > 0) Divider(height: 1, color: c.separator),
            _ScanRow(scan: scans[i], now: now),
          ],
        ],
      ),
    );
  }
}

class _ScanRow extends StatelessWidget {
  const _ScanRow({required this.scan, required this.now});

  final ScanSummary scan;
  final DateTime now;

  /// The scan's name; a network or email scan shows its kind's icon first.
  Widget _title(VsColors c) {
    final text = Text(
      scan.title,
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
      style: VsText.body.copyWith(color: c.label, fontWeight: FontWeight.w600),
    );
    if (scan.isCode) return text;
    return Row(
      children: [
        Icon(scanKindIcon(scan.kind), size: 16),
        const SizedBox(width: 4),
        Flexible(child: text),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final target = scanRoute(scan.id, scan.status);
    final when = relativeTime(scan.createdAt, now: now);
    return Material(
      type: MaterialType.transparency,
      child: Semantics(
        container: true,
        button: true,
        child: InkWell(
          onTap: () => context.push(target),
          borderRadius: BorderRadius.circular(VsShapes.innerRadius),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 56),
            child: Padding(
              padding: const EdgeInsets.all(8),
              child: Row(
                children: [
                  StatusTile.forScan(scan),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        _title(c),
                        StatusLabel(scan: scan),
                      ],
                    ),
                  ),
                  const SizedBox(width: 12),
                  Text(
                    when,
                    style: VsText.secondary.copyWith(color: c.tertiaryText),
                  ),
                  Icon(Icons.chevron_right, color: c.tertiaryText),
                  ScanRowMenu(scan: scan),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
