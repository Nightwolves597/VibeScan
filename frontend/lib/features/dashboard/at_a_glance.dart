import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

import '../../core/families.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/status.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../projects/sparkline.dart';

/// Home's "At a glance" group (spec section 9.1): what is still open, how
/// the grades are moving and what comes up most. Shown only once a scan has
/// finished; each card (or bar) is a 44 px+ tap target.
class AtAGlance extends StatelessWidget {
  const AtAGlance({super.key, required this.stats, required this.projects});

  final StatsOverview stats;
  final List<Project> projects;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return Column(
      key: const Key('at-a-glance'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Text(
            'AT A GLANCE',
            style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
          ),
        ),
        LayoutBuilder(builder: _cards),
      ],
    );
  }

  Widget _cards(BuildContext context, BoxConstraints constraints) {
    final width = constraints.maxWidth;
    var columns = 1;
    if (width >= 720) {
      columns = 3;
    } else if (width >= 480) {
      columns = 2;
    }
    final cardWidth = (width - 12 * (columns - 1)) / columns;
    final cards = <Widget>[
      _OpenCard(stats: stats),
      _TrendCard(stats: stats, projects: projects),
      _TopCard(stats: stats),
    ];
    return Wrap(
      spacing: 12,
      runSpacing: 12,
      children: [
        for (final card in cards) SizedBox(width: cardWidth, child: card),
      ],
    );
  }
}

/// A grouped panel with a small title; tappable as a whole when [onTap] is
/// given.
class _GlanceCard extends StatelessWidget {
  const _GlanceCard({required this.title, required this.child, this.onTap});

  final String title;
  final Widget child;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    Widget body = ConstrainedBox(
      constraints: const BoxConstraints(minHeight: VsShapes.minTarget),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              title,
              style: VsText.caption.copyWith(color: c.secondaryLabel),
            ),
            const SizedBox(height: 8),
            child,
          ],
        ),
      ),
    );
    final tap = onTap;
    if (tap != null) {
      body = Semantics(
        container: true,
        button: true,
        child: InkWell(
          onTap: tap,
          borderRadius: BorderRadius.circular(VsShapes.panelRadius),
          child: body,
        ),
      );
    }
    return VsPanel(
      padding: EdgeInsets.zero,
      child: Material(type: MaterialType.transparency, child: body),
    );
  }
}

class _OpenCard extends StatelessWidget {
  const _OpenCard({required this.stats});

  final StatsOverview stats;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final parts = <String>[];
    for (final severity in kSeverityOrder) {
      final count = stats.openBySeverity[severity] ?? 0;
      if (count > 0) parts.add('$count $severity');
    }
    final open = parts.isEmpty ? 'Nothing open' : parts.join(' · ');
    return _GlanceCard(
      title: 'Still open across your projects',
      onTap: () => context.go('/projects'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(open, style: VsText.heading.copyWith(color: c.label)),
          const SizedBox(height: 4),
          Text(
            '${stats.fixedLast7Days} fixed since last week',
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
        ],
      ),
    );
  }
}

class _TrendCard extends StatelessWidget {
  const _TrendCard({required this.stats, required this.projects});

  final StatsOverview stats;
  final List<Project> projects;

  /// The first project (server order) with at least two graded scans.
  Project? get _featured {
    for (final project in projects) {
      if (gradeDelta(project.grades) != null) return project;
    }
    return null;
  }

  String get _summary {
    final count = stats.projectCount;
    final noun = count == 1 ? 'project' : 'projects';
    final best = escapeControlChars(stats.bestGrade ?? '—');
    final worst = escapeControlChars(stats.worstGrade ?? '—');
    return '$count $noun · best $best · worst $worst';
  }

  int _othersImproving(Project featured) {
    var others = 0;
    for (final project in projects) {
      if (identical(project, featured)) continue;
      final delta = projectGradeDelta(project) ?? 0;
      if (delta > 0) others++;
    }
    return others;
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final featured = _featured;
    final Widget body;
    if (featured == null) {
      body = Text(_summary, style: VsText.heading.copyWith(color: c.label));
    } else {
      final others = _othersImproving(featured);
      body = Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            featured.title,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: VsText.heading.copyWith(color: c.label),
          ),
          const SizedBox(height: 8),
          Sparkline(grades: featured.grades),
          if (others > 0) ...[
            const SizedBox(height: 8),
            Text(
              others == 1 ? '+1 other improving' : '+$others others improving',
              style: VsText.secondary.copyWith(color: c.secondaryLabel),
            ),
          ],
        ],
      );
    }
    return _GlanceCard(
      title: 'Grade trend',
      onTap: () => context.go('/projects'),
      child: body,
    );
  }
}

class _TopCard extends StatelessWidget {
  const _TopCard({required this.stats});

  final StatsOverview stats;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final families = topFamilies(stats.topRules);
    final Widget body;
    if (families.isEmpty) {
      body = Text(
        'Nothing open right now',
        style: VsText.body.copyWith(color: c.secondaryLabel),
      );
    } else {
      final largest = families.first.count;
      body = Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          for (final family in families)
            _FamilyBar(family: family, largest: largest),
        ],
      );
    }
    return _GlanceCard(title: 'What you run into most', child: body);
  }
}

class _FamilyBar extends StatelessWidget {
  const _FamilyBar({required this.family, required this.largest});

  final FamilyCount family;
  final int largest;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final share = largest <= 0 ? 0.0 : family.count / largest;
    final sample = family.sampleFindingId;
    final query = sample == null ? '' : '?finding=$sample';
    final route = '/patterns/${Uri.encodeComponent(family.id)}$query';
    return Semantics(
      container: true,
      button: true,
      label: '${family.title}, ${family.count}',
      excludeSemantics: true,
      onTap: () => context.push(route),
      child: InkWell(
        onTap: () => context.push(route),
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: VsShapes.minTarget),
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 6),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        family.title,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: VsText.body.copyWith(color: c.label),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      '${family.count}',
                      style: VsText.secondary.copyWith(color: c.secondaryLabel),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                ClipRRect(
                  borderRadius: BorderRadius.circular(3),
                  child: LinearProgressIndicator(
                    value: share,
                    minHeight: 6,
                    color: c.tint,
                    backgroundColor: c.separator,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
