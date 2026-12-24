import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/api_client.dart';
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
import 'project_dialogs.dart';
import 'projects_page.dart';
import 'sparkline.dart';

/// One project: its grade trend, Rename / Merge into… / Rescan, a menu with
/// Delete project, and its scans newest first (each with Delete scan, or
/// Select to delete several at once). A project that was deleted or merged
/// away (404) says so and links back to Projects.
class ProjectDetailPage extends ConsumerWidget {
  const ProjectDetailPage({super.key, required this.projectId});

  final String projectId;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final c = VsColors.of(context);
    final detail = ref.watch(projectProvider(projectId));
    final padding = pagePadding(context);
    final Widget body = detail.when(
      skipLoadingOnReload: true,
      loading: () => const Center(child: CircularProgressIndicator()),
      error: (error, _) => ListView(
        padding: padding,
        children: [
          if (error is ApiException && error.status == 404)
            _Gone(error: error)
          else
            ErrorCard(
              error: error,
              onRetry: () => ref.invalidate(projectProvider(projectId)),
            ),
        ],
      ),
      data: (data) => ListView(
        padding: padding,
        children: [
          _Header(project: data.project, scans: data.scans),
          const SizedBox(height: 24),
          _Scans(scans: data.scans),
        ],
      ),
    );
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/projects'),
        title: Text('Project', style: VsText.heading.copyWith(color: c.label)),
      ),
      body: SafeArea(
        child: Align(
          alignment: Alignment.topCenter,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 800),
            child: body,
          ),
        ),
      ),
    );
  }
}

class _Gone extends StatelessWidget {
  const _Gone({required this.error});

  final ApiException error;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ErrorCard(error: error, title: 'This project no longer exists'),
        const SizedBox(height: 12),
        Align(
          alignment: Alignment.centerLeft,
          child: FilledButton(
            key: const Key('project-gone'),
            style: FilledButton.styleFrom(
              minimumSize: const Size(44, VsShapes.minTarget),
            ),
            onPressed: () => context.go('/projects'),
            child: const Text('All projects'),
          ),
        ),
      ],
    );
  }
}

class _Header extends ConsumerWidget {
  const _Header({required this.project, required this.scans});

  final Project project;

  /// Its scans: any queued or running one changes the delete question.
  final List<ScanSummary> scans;

  Future<void> _rename(BuildContext context, WidgetRef ref) async {
    final api = ref.read(apiClientProvider);
    final id = project.id;
    await showRenameDialog(
      context,
      current: project.name,
      save: (name) async {
        await api.renameProject(id, name);
        ref.invalidate(projectProvider(id));
        ref.invalidate(projectsProvider);
      },
    );
  }

  Future<void> _merge(BuildContext context, WidgetRef ref) async {
    final api = ref.read(apiClientProvider);
    final List<Project> all;
    try {
      all = await ref.read(projectsProvider.future);
    } catch (e) {
      if (!context.mounted) return;
      final messenger = ScaffoldMessenger.of(context);
      final text = e is ApiException ? e.display : 'Could not load projects.';
      messenger.showSnackBar(SnackBar(content: Text(escapeControlChars(text))));
      return;
    }
    if (!context.mounted) return;
    final source = project;
    final merged = await showMergeDialog(
      context,
      source: source,
      others: [
        for (final p in all)
          if (p.id != source.id) p,
      ],
      onMerge: (target) async {
        final result = await api.mergeProject(target.id, from: source.id);
        ref.invalidate(projectsProvider);
        ref.invalidate(projectProvider(result.id));
        return result;
      },
    );
    if (merged == null || !context.mounted) return;
    // The source no longer exists, so it must leave history.
    context.replace(projectRoute(merged.id));
  }

  Future<void> _delete(BuildContext context, WidgetRef ref) async {
    final api = ref.read(apiClientProvider);
    final container = ProviderScope.containerOf(context, listen: false);
    final id = project.id;
    final deleted = await confirmDelete(
      context,
      title: 'Delete project?',
      message: deleteProjectQuestion(
        project,
        active: scans.any((s) => s.isActive),
      ),
      confirmLabel: 'Delete project',
      action: () async {
        await api.deleteProject(id);
        invalidateScanLists(container);
      },
    );
    // The project no longer exists: leave its page for the list.
    if (deleted && context.mounted) context.go('/projects');
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final c = VsColors.of(context);
    final p = project;
    final now = ref.watch(clockProvider)();
    const size = Size(44, VsShapes.minTarget);
    return VsPanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              StatusTile(
                state: projectStateOf(p) ?? ScanState.cancelled,
                grade: p.latestGrade,
                size: 48,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      p.title,
                      maxLines: 3,
                      overflow: TextOverflow.ellipsis,
                      style: VsText.title.copyWith(color: c.label),
                    ),
                    ProjectChange(project: p),
                    Text(
                      lastScannedText(p, now),
                      style: VsText.secondary.copyWith(color: c.secondaryLabel),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 12),
              Sparkline(grades: p.grades),
            ],
          ),
          const SizedBox(height: 16),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              OutlinedButton.icon(
                key: const Key('project-rename'),
                style: OutlinedButton.styleFrom(minimumSize: size),
                onPressed: () => _rename(context, ref),
                icon: const Icon(Icons.edit_outlined),
                label: const Text('Rename'),
              ),
              OutlinedButton.icon(
                key: const Key('project-merge'),
                style: OutlinedButton.styleFrom(minimumSize: size),
                onPressed: () => _merge(context, ref),
                icon: const Icon(Icons.call_merge),
                label: const Text('Merge into…'),
              ),
              Tooltip(
                message: kRescanTooltip,
                child: FilledButton.icon(
                  key: const Key('project-detail-rescan'),
                  style: FilledButton.styleFrom(minimumSize: size),
                  onPressed: () => context.push(projectRescanRoute(p.id)),
                  icon: const Icon(Icons.refresh),
                  label: const Text('Rescan'),
                ),
              ),
              PopupMenuButton<String>(
                key: const Key('project-menu'),
                tooltip: 'More',
                icon: Icon(Icons.more_horiz, color: c.secondaryLabel),
                onSelected: (_) => _delete(context, ref),
                itemBuilder: (_) => [
                  PopupMenuItem<String>(
                    key: const Key('project-delete'),
                    value: 'delete',
                    child: Row(
                      children: [
                        Icon(Icons.delete_outline, color: c.criticalText),
                        const SizedBox(width: 12),
                        Text(
                          'Delete project',
                          style: TextStyle(color: c.criticalText),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _Scans extends ConsumerStatefulWidget {
  const _Scans({required this.scans});

  final List<ScanSummary> scans;

  @override
  ConsumerState<_Scans> createState() => _ScansState();
}

class _ScansState extends ConsumerState<_Scans> {
  bool _selecting = false;
  final Set<String> _selected = <String>{};

  void _setSelecting(bool on) {
    setState(() {
      _selecting = on;
      _selected.clear();
    });
  }

  void _toggle(String id) {
    setState(() {
      if (!_selected.remove(id)) _selected.add(id);
    });
  }

  Future<void> _deleteSelected() async {
    final api = ref.read(apiClientProvider);
    final container = ProviderScope.containerOf(context, listen: false);
    // Keep the list order; ids that left the list meanwhile are not sent.
    final chosen = [
      for (final s in widget.scans)
        if (_selected.contains(s.id)) s,
    ];
    final ids = [for (final s in chosen) s.id];
    final deleted = await confirmDelete(
      context,
      title: 'Delete scans?',
      message: deleteScansQuestion(
        ids.length,
        active: chosen.any((s) => s.isActive),
      ),
      confirmLabel: 'Delete',
      action: () async {
        await deleteScansInPages(api, ids);
        invalidateScanLists(container);
      },
    );
    if (deleted && mounted) _setSelecting(false);
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final now = ref.watch(clockProvider)();
    final scans = widget.scans;
    final count = _selected.length;
    const size = Size(44, VsShapes.minTarget);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.only(left: 4, bottom: 8),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  'SCANS',
                  style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
                ),
              ),
              if (scans.isNotEmpty)
                TextButton(
                  key: const Key('project-select'),
                  style: TextButton.styleFrom(minimumSize: size),
                  onPressed: () => _setSelecting(!_selecting),
                  child: Text(_selecting ? 'Done' : 'Select'),
                ),
            ],
          ),
        ),
        if (scans.isEmpty)
          Padding(
            padding: const EdgeInsets.all(4),
            child: Text(
              'No scans yet.',
              style: VsText.body.copyWith(color: c.secondaryLabel),
            ),
          )
        else
          VsPanel(
            padding: const EdgeInsets.symmetric(vertical: 4),
            child: Column(
              children: [
                for (var i = 0; i < scans.length; i++) ...[
                  if (i > 0) Divider(height: 1, color: c.separator),
                  _ScanRow(
                    scan: scans[i],
                    now: now,
                    selecting: _selecting,
                    selected: _selected.contains(scans[i].id),
                    onToggle: () => _toggle(scans[i].id),
                  ),
                ],
              ],
            ),
          ),
        if (_selecting) ...[
          const SizedBox(height: 12),
          Align(
            alignment: Alignment.centerRight,
            child: TextButton.icon(
              key: const Key('project-delete-selected'),
              style: TextButton.styleFrom(
                minimumSize: size,
                foregroundColor: c.criticalText,
              ),
              onPressed: count == 0 ? null : _deleteSelected,
              icon: const Icon(Icons.delete_outline),
              label: Text(
                count == 0 ? 'Delete scans' : 'Delete ${scansCountText(count)}',
              ),
            ),
          ),
        ],
      ],
    );
  }
}

class _ScanRow extends StatelessWidget {
  const _ScanRow({
    required this.scan,
    required this.now,
    required this.selecting,
    required this.selected,
    required this.onToggle,
  });

  final ScanSummary scan;
  final DateTime now;
  final bool selecting;
  final bool selected;
  final VoidCallback onToggle;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final when = relativeTime(scan.finishedAt ?? scan.createdAt, now: now);
    return InkWell(
      key: Key('project-scan-${scan.id}'),
      onTap: selecting
          ? onToggle
          : () => context.push(scanRoute(scan.id, scan.status)),
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 56),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
          child: Row(
            children: [
              if (selecting) ...[
                Checkbox(
                  key: Key('project-check-${scan.id}'),
                  value: selected,
                  onChanged: (_) => onToggle(),
                ),
                const SizedBox(width: 4),
              ],
              StatusTile.forScan(scan),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    StatusLabel(scan: scan),
                    Text(
                      when,
                      style: VsText.secondary.copyWith(color: c.secondaryLabel),
                    ),
                  ],
                ),
              ),
              if (!selecting) ...[
                Icon(Icons.chevron_right, color: c.secondaryLabel),
                ScanRowMenu(scan: scan),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
