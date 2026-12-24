import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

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
import 'sparkline.dart';

/// The project page for [id]; the id is one path segment.
String projectRoute(String id) => '/projects/${Uri.encodeComponent(id)}';

/// New scan with [id] preselected.
String projectRescanRoute(String id) {
  return '/scan/new?project=${Uri.encodeQueryComponent(id)}';
}

/// `Improved D → B`, `Worse B → D` or `No change (C)`, from the first and the
/// latest grade (never the capped `grades` list); null without both.
String? changeSinceFirst(Project p) {
  final delta = projectGradeDelta(p);
  if (delta == null) return null;
  if (delta > 0) return 'Improved ${p.firstGrade} → ${p.latestGrade}';
  if (delta < 0) return 'Worse ${p.firstGrade} → ${p.latestGrade}';
  return 'No change (${p.latestGrade})';
}

/// `Last scanned 3 h ago`, or `Not scanned yet`.
String lastScannedText(Project p, DateTime now) {
  final at = p.lastScannedAt;
  if (at == null) return 'Not scanned yet';
  return 'Last scanned ${relativeTime(at, now: now)}';
}

IconData _changeIcon(int delta) {
  if (delta > 0) return Icons.trending_up;
  if (delta < 0) return Icons.trending_down;
  return Icons.trending_flat;
}

/// The change since the first scan in words, with an arrow beside it (the
/// words carry the meaning, not the colour).
class ProjectChange extends StatelessWidget {
  const ProjectChange({super.key, required this.project});

  final Project project;

  @override
  Widget build(BuildContext context) {
    final text = changeSinceFirst(project);
    if (text == null) return const SizedBox.shrink();
    final c = VsColors.of(context);
    final icon = _changeIcon(projectGradeDelta(project)!);
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(icon, size: 16, color: c.secondaryLabel),
        const SizedBox(width: 4),
        Flexible(
          child: Text(
            text,
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
        ),
      ],
    );
  }
}

/// Every project with its latest state, grade trend and a Rescan shortcut.
class ProjectsPage extends ConsumerWidget {
  const ProjectsPage({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final c = VsColors.of(context);
    final projects = ref.watch(projectsProvider);
    final padding = pagePadding(context);
    final Widget body = projects.when(
      loading: () => const Center(child: CircularProgressIndicator()),
      error: (error, _) => ListView(
        padding: padding,
        children: [
          ErrorCard(
            error: error,
            onRetry: () => ref.invalidate(projectsProvider),
          ),
        ],
      ),
      data: (items) {
        if (items.isEmpty) {
          return Center(
            child: Padding(
              padding: padding,
              child: Text(
                'Projects appear after your first scan.',
                textAlign: TextAlign.center,
                style: VsText.body.copyWith(color: c.secondaryLabel),
              ),
            ),
          );
        }
        final now = ref.watch(clockProvider)();
        return ListView.separated(
          padding: padding,
          itemCount: items.length,
          separatorBuilder: (_, _) => const SizedBox(height: 12),
          itemBuilder: (_, i) => _ProjectRow(project: items[i], now: now),
        );
      },
    );
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: Text('Projects', style: VsText.heading.copyWith(color: c.label)),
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

class _ProjectRow extends StatelessWidget {
  const _ProjectRow({required this.project, required this.now});

  final Project project;
  final DateTime now;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final p = project;
    return VsPanel(
      key: Key('project-${p.id}'),
      padding: EdgeInsets.zero,
      child: InkWell(
        onTap: () => context.push(projectRoute(p.id)),
        borderRadius: BorderRadius.circular(VsShapes.panelRadius),
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  StatusTile(
                    state: projectStateOf(p) ?? ScanState.cancelled,
                    grade: p.latestGrade,
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          p.title,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: VsText.heading.copyWith(color: c.label),
                        ),
                        ProjectChange(project: p),
                        Text(
                          lastScannedText(p, now),
                          style: VsText.secondary.copyWith(
                            color: c.secondaryLabel,
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 12),
                  Sparkline(grades: p.grades),
                ],
              ),
              const SizedBox(height: 8),
              Align(
                alignment: Alignment.centerRight,
                child: Tooltip(
                  message: kRescanTooltip,
                  child: OutlinedButton.icon(
                    key: Key('project-rescan-${p.id}'),
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(44, VsShapes.minTarget),
                    ),
                    onPressed: () => context.push(projectRescanRoute(p.id)),
                    icon: const Icon(Icons.refresh),
                    label: const Text('Rescan'),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
