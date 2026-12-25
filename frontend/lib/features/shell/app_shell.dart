import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:responsive_framework/responsive_framework.dart';

import '../../core/brand/sonar_mark.dart';
import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/status.dart';
import '../../core/theme/glass.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../honeypot/honeypot_alerts.dart';
import '../projects/projects_page.dart' show projectRoute;

class ShellDestination {
  const ShellDestination({
    required this.label,
    required this.icon,
    required this.selectedIcon,
    required this.path,
  });

  final String label;
  final IconData icon;
  final IconData selectedIcon;
  final String path;
}

const List<ShellDestination> kShellDestinations = <ShellDestination>[
  ShellDestination(
    label: 'Dashboard',
    icon: Icons.dashboard_outlined,
    selectedIcon: Icons.dashboard,
    path: '/',
  ),
  ShellDestination(
    label: 'New scan',
    icon: Icons.add_circle_outline,
    selectedIcon: Icons.add_circle,
    path: '/scan/new',
  ),
  ShellDestination(
    label: 'Attack my app',
    icon: Icons.gps_fixed,
    selectedIcon: Icons.gps_fixed,
    path: '/attack',
  ),
  ShellDestination(
    label: 'Honeypot',
    icon: Icons.hive_outlined,
    selectedIcon: Icons.hive,
    path: '/honeypot',
  ),
  ShellDestination(
    label: 'Projects',
    icon: Icons.folder_outlined,
    selectedIcon: Icons.folder,
    path: '/projects',
  ),
  ShellDestination(
    label: 'My PC',
    icon: Icons.memory_outlined,
    selectedIcon: Icons.memory,
    path: '/my-pc',
  ),
  ShellDestination(
    label: 'Settings',
    icon: Icons.settings_outlined,
    selectedIcon: Icons.settings,
    path: '/settings',
  ),
];

/// Project shortcuts shown in the sidebar.
const int kMaxProjectShortcuts = 5;

/// Width of the sidebar.
const double kSidebarWidth = 232;

/// The destination a location belongs to: results, progress, patterns and
/// anything unknown belong to the Dashboard section.
int shellIndexFor(String location) {
  if (location.startsWith('/scan/new')) return 1;
  if (location.startsWith('/attack')) return 2;
  if (location.startsWith('/honeypot')) return 3;
  if (location.startsWith('/projects')) return 4;
  if (location.startsWith('/my-pc')) return 5;
  if (location.startsWith('/settings')) return 6;
  return 0;
}

/// Sidebar at >= 800 px, bottom NavigationBar below (spec section 5),
/// content capped at 1400 px. Watches honeypots in the background so a new
/// attack badges the Honeypot tab and pops an alert from any screen.
class AppShell extends ConsumerStatefulWidget {
  const AppShell({super.key, required this.location, required this.child});

  final String location;
  final Widget child;

  @override
  ConsumerState<AppShell> createState() => _AppShellState();
}

class _AppShellState extends ConsumerState<AppShell> {
  int _lastPulse = 0;

  bool get _onHoneypot => widget.location.startsWith('/honeypot');

  @override
  void initState() {
    super.initState();
    if (_onHoneypot) _ack();
  }

  @override
  void didUpdateWidget(AppShell old) {
    super.didUpdateWidget(old);
    if (_onHoneypot && !old.location.startsWith('/honeypot')) _ack();
  }

  void _ack() => Future.microtask(
    () => ref.read(honeypotAlertProvider.notifier).acknowledge(),
  );

  /// Show the attack the moment it is detected: a desktop notification always,
  /// and an in-app banner unless the Honeypot tab is already open.
  void _onPulse(HoneypotAlert alert) {
    if (alert.pulse == _lastPulse || alert.pulse == 0) return;
    _lastPulse = alert.pulse;
    fireHoneypotNotification(alert.title, alert.body);
    if (_onHoneypot) return;
    final messenger = ScaffoldMessenger.maybeOf(context);
    messenger?.showSnackBar(
      SnackBar(
        content: Text('${alert.title} — ${alert.body}'),
        action: SnackBarAction(
          label: 'View',
          onPressed: () => context.go('/honeypot'),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<HoneypotAlert>(honeypotAlertProvider, (_, next) => _onPulse(next));
    final index = shellIndexFor(widget.location);
    final unseen = ref.watch(
      honeypotAlertProvider.select((a) => a.unseen),
    );
    final content = MaxWidthBox(maxWidth: kContentMaxWidth, child: widget.child);

    if (useNavigationRail(context)) {
      return Scaffold(
        body: Row(
          children: [
            VsSidebar(
              key: const Key('shell-rail'),
              selectedIndex: index,
              honeypotBadge: unseen,
            ),
            const VerticalDivider(width: 1),
            Expanded(child: content),
          ],
        ),
      );
    }
    return Scaffold(
      body: content,
      bottomNavigationBar: NavigationBar(
        key: const Key('shell-bar'),
        selectedIndex: index,
        // Seven labels do not fit across a phone; the icons keep tooltips.
        labelBehavior: isCompact(context)
            ? NavigationDestinationLabelBehavior.alwaysHide
            : null,
        onDestinationSelected: (i) => context.go(kShellDestinations[i].path),
        destinations: [
          for (var i = 0; i < kShellDestinations.length; i++)
            NavigationDestination(
              icon: _maybeBadge(
                kShellDestinations[i].path == '/honeypot' ? unseen : 0,
                Icon(kShellDestinations[i].icon),
              ),
              selectedIcon: _maybeBadge(
                kShellDestinations[i].path == '/honeypot' ? unseen : 0,
                Icon(kShellDestinations[i].selectedIcon),
              ),
              label: kShellDestinations[i].label,
            ),
        ],
      ),
    );
  }
}

/// Wrap [child] in a count badge when [count] > 0, otherwise return it as is.
Widget _maybeBadge(int count, Widget child) => count > 0
    ? Badge(label: Text(count > 99 ? '99+' : '$count'), child: child)
    : child;

/// The 232 px sidebar: Sonar lockup, the four destinations and up to
/// [kMaxProjectShortcuts] project shortcuts (hidden while loading, on error
/// and when there are no projects).
class VsSidebar extends ConsumerWidget {
  const VsSidebar({
    super.key,
    required this.selectedIndex,
    this.honeypotBadge = 0,
  });

  final int selectedIndex;

  /// Count shown on the Honeypot row; 0 hides it.
  final int honeypotBadge;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final c = VsColors.of(context);
    final projects = ref.watch(projectsProvider).value ?? const <Project>[];
    final shortcuts = projects.take(kMaxProjectShortcuts).toList();
    return SizedBox(
      width: kSidebarWidth,
      child: GlassSurface(
        placement: GlassPlacement.structural,
        borderRadius: BorderRadius.zero,
        child: ListView(
          padding: const EdgeInsets.fromLTRB(12, 16, 12, 16),
          children: [
            const _Lockup(),
            const SizedBox(height: 16),
            for (var i = 0; i < kShellDestinations.length; i++)
              _SidebarRow(
                selected: i == selectedIndex,
                onTap: () => context.go(kShellDestinations[i].path),
                leading: _maybeBadge(
                  kShellDestinations[i].path == '/honeypot'
                      ? honeypotBadge
                      : 0,
                  Icon(
                    i == selectedIndex
                        ? kShellDestinations[i].selectedIcon
                        : kShellDestinations[i].icon,
                    size: 22,
                    color: i == selectedIndex ? c.tintText : c.secondaryLabel,
                  ),
                ),
                label: kShellDestinations[i].label,
              ),
            if (shortcuts.isNotEmpty) ...[
              const SizedBox(height: 8),
              Divider(height: 1, color: c.separator),
              Padding(
                padding: const EdgeInsets.fromLTRB(12, 16, 12, 8),
                child: Text(
                  'PROJECTS',
                  style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
                ),
              ),
              for (final p in shortcuts)
                _SidebarRow(
                  selected: false,
                  onTap: () => context.go(projectRoute(p.id)),
                  leading: StatusTile(
                    state: projectStateOf(p) ?? ScanState.cancelled,
                    grade: p.latestGrade,
                    size: 20,
                  ),
                  label: p.title,
                ),
            ],
          ],
        ),
      ),
    );
  }
}

class _Lockup extends StatelessWidget {
  const _Lockup();

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    void home() => context.go('/');
    return Semantics(
      button: true,
      label: 'VibeScan home',
      excludeSemantics: true,
      onTap: home,
      child: InkWell(
        onTap: home,
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
        child: SizedBox(
          height: VsShapes.minTarget,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12),
            child: Row(
              children: [
                const SonarMark(size: 28),
                const SizedBox(width: 8),
                Text(
                  'VibeScan',
                  style: VsText.heading.copyWith(color: c.label),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// A 44 px sidebar row; the selected one gets a 12 % tint wash and tinted
/// label.
class _SidebarRow extends StatelessWidget {
  const _SidebarRow({
    required this.selected,
    required this.onTap,
    required this.leading,
    required this.label,
  });

  final bool selected;
  final VoidCallback onTap;
  final Widget leading;
  final String label;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final radius = BorderRadius.circular(VsShapes.innerRadius);
    return Semantics(
      button: true,
      selected: selected,
      child: Material(
        color: selected ? c.tint.withValues(alpha: 0.12) : Colors.transparent,
        borderRadius: radius,
        child: InkWell(
          onTap: onTap,
          borderRadius: radius,
          child: SizedBox(
            height: VsShapes.minTarget,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12),
              child: Row(
                children: [
                  SizedBox(width: 24, child: Center(child: leading)),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: VsText.body.copyWith(
                        color: selected ? c.tintText : c.label,
                        fontWeight: selected ? FontWeight.w600 : null,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
