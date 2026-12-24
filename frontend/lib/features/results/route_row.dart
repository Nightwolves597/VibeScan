import 'package:flutter/material.dart';

import '../../core/format.dart';
import '../../core/models.dart' show escapeControlChars;
import '../../core/routes_models.dart';
import '../../core/theme.dart' show kCodeStyle;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

/// The colour family of a route badge; the badge always carries its text.
enum BadgeTone { ok, neutral, low, medium, high }

/// One badge of a route row: its text and its colour family.
typedef RouteBadge = ({String label, BadgeTone tone});

/// Classes whose routes are meant to be reachable without signing in.
const Set<String> _publicClasses = {
  'public',
  'login',
  'reset',
  'otp',
  'signup',
  'webhook',
};

/// Classes whose routes need a rate limit.
const Set<String> _rateClasses = {'login', 'reset', 'otp', 'signup', 'payment'};

/// Class badges, in display order.
const Map<String, String> _classLabels = <String, String>{
  'admin': 'Admin',
  'debug': 'Debug',
  'webhook': 'Webhook',
  'login': 'Login',
  'reset': 'Reset',
  'otp': 'One-time code',
};

const List<String> _severityOrder = <String>[
  'critical',
  'high',
  'medium',
  'low',
  'info',
];

const Set<String> _readMethods = {'GET', 'HEAD', 'OPTIONS'};

bool _hasClass(RouteItem r, Set<String> classes) {
  return r.classes.any(classes.contains);
}

RouteBadge _noSignIn(RouteItem r) {
  if (_hasClass(r, _publicClasses)) {
    return (label: 'Public', tone: BadgeTone.neutral);
  }
  final risky = r.mutating || r.classes.contains('admin');
  final tone = risky ? BadgeTone.high : BadgeTone.medium;
  return (label: 'No sign-in check', tone: tone);
}

/// The sign-in badge; every route has one.
RouteBadge signInBadge(RouteItem r) {
  return switch (r.auth.state) {
    'explicit' => (label: 'Sign-in required', tone: BadgeTone.ok),
    'global' => (label: 'App-wide sign-in', tone: BadgeTone.ok),
    'heuristic' => (label: 'Looks checked', tone: BadgeTone.low),
    'edge' => (label: 'At the proxy', tone: BadgeTone.low),
    'none' => _noSignIn(r),
    _ => (label: "Can't tell", tone: BadgeTone.neutral),
  };
}

/// The rate-limit badge, for sign-in, reset, one-time code, sign-up and
/// payment routes only.
RouteBadge? rateLimitBadge(RouteItem r) {
  if (!_hasClass(r, _rateClasses)) return null;
  return switch (r.rateLimit.state) {
    'route' || 'router' => (label: 'Limited', tone: BadgeTone.ok),
    'global' => (label: 'App-wide limit only', tone: BadgeTone.low),
    'edge' => (label: 'Proxy limit', tone: BadgeTone.low),
    'exempt' => (label: 'Exempt', tone: BadgeTone.neutral),
    'none' => (label: 'No limit', tone: BadgeTone.high),
    _ => (label: "Can't tell", tone: BadgeTone.neutral),
  };
}

/// The CSRF badge, for mutating routes whose CSRF state is known and needed.
RouteBadge? csrfBadge(RouteItem r) {
  if (!r.mutating) return null;
  return switch (r.csrf.state) {
    'protected' => (label: 'CSRF protected', tone: BadgeTone.ok),
    'off' => (label: 'CSRF off', tone: BadgeTone.medium),
    'exempt' => (label: 'CSRF exempt', tone: BadgeTone.medium),
    _ => null,
  };
}

/// One neutral badge per notable route class, in display order.
List<RouteBadge> classBadges(RouteItem r) {
  final badges = <RouteBadge>[];
  for (final entry in _classLabels.entries) {
    if (!r.classes.contains(entry.key)) continue;
    badges.add((label: entry.value, tone: BadgeTone.neutral));
  }
  return badges;
}

int _rank(String severity) {
  final i = _severityOrder.indexOf(severity);
  return i < 0 ? _severityOrder.length : i;
}

BadgeTone _severityTone(String severity) {
  return switch (severity) {
    'critical' || 'high' => BadgeTone.high,
    'medium' => BadgeTone.medium,
    'low' => BadgeTone.low,
    _ => BadgeTone.neutral,
  };
}

/// "N finding(s)" in the worst linked severity's tone; null without findings.
RouteBadge? findingsBadge(RouteItem r) {
  final count = r.findings.length;
  if (count == 0) return null;
  var worst = r.findings.first.severity;
  for (final f in r.findings) {
    if (_rank(f.severity) < _rank(worst)) worst = f.severity;
  }
  final label = count == 1 ? '1 finding' : '$count findings';
  return (label: label, tone: _severityTone(worst));
}

List<RouteBadge> _badgesOf(RouteItem r) {
  return <RouteBadge>[
    signInBadge(r),
    ?rateLimitBadge(r),
    ?csrfBadge(r),
    ...classBadges(r),
    ?findingsBadge(r),
  ];
}

/// [path] escaped, with a break opportunity after every `/`.
String displayPath(String path) {
  return escapeControlChars(path).replaceAll('/', '/​');
}

String _where(String? file, int? line) {
  if (file == null || file.isEmpty) return '';
  final name = escapeControlChars(file);
  return line == null ? name : '$name:$line';
}

/// Badge text colour: the AA text colour of the tone (never colour alone).
Color _badgeText(VsColors c, BadgeTone tone) {
  return switch (tone) {
    BadgeTone.ok => c.ok,
    BadgeTone.neutral => c.severityText('info'),
    BadgeTone.low => c.severityText('low'),
    BadgeTone.medium => c.severityText('medium'),
    BadgeTone.high => c.severityText('high'),
  };
}

Color _badgeFill(VsColors c, BadgeTone tone) {
  return switch (tone) {
    BadgeTone.ok => c.fixBackground,
    BadgeTone.neutral => c.pillBackground('info'),
    BadgeTone.low => c.pillBackground('low'),
    BadgeTone.medium => c.pillBackground('medium'),
    BadgeTone.high => c.pillBackground('high'),
  };
}

/// One route of the Routes view. Collapsed it shows the methods, the path,
/// where it is declared and its badges; expanded it adds the handler, the
/// evidence, the body and the linked findings.
class RouteRow extends StatelessWidget {
  const RouteRow({
    super.key,
    required this.route,
    required this.expanded,
    required this.onTap,
    required this.onOpenFinding,
  });

  final RouteItem route;
  final bool expanded;
  final VoidCallback onTap;
  final ValueChanged<int> onOpenFinding;

  String _semanticLabel(List<RouteBadge> badges) {
    final methods = route.methods.map(escapeControlChars).join(' ');
    final path = escapeControlChars(route.path);
    final labels = badges.map((b) => b.label).join(', ');
    return '$methods $path. $labels';
  }

  @override
  Widget build(BuildContext context) {
    final badges = _badgesOf(route);
    return Material(
      type: MaterialType.transparency,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Semantics(
            container: true,
            button: true,
            expanded: expanded,
            label: _semanticLabel(badges),
            onTap: onTap,
            child: InkWell(
              onTap: onTap,
              excludeFromSemantics: true,
              borderRadius: BorderRadius.circular(VsShapes.innerRadius),
              child: ExcludeSemantics(
                child: _RouteHeader(
                  route: route,
                  badges: badges,
                  expanded: expanded,
                ),
              ),
            ),
          ),
          if (expanded)
            _RouteDetails(route: route, onOpenFinding: onOpenFinding),
        ],
      ),
    );
  }
}

class _RouteHeader extends StatelessWidget {
  const _RouteHeader({
    required this.route,
    required this.badges,
    required this.expanded,
  });

  final RouteItem route;
  final List<RouteBadge> badges;
  final bool expanded;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final reduceMotion = MediaQuery.disableAnimationsOf(context);
    final turnTime = reduceMotion ? Duration.zero : VsShapes.normal;
    final where = _where(route.file, route.line);
    final code = kCodeStyle.copyWith(color: c.label);
    final secondary = VsText.secondary.copyWith(color: c.secondaryLabel);
    return ConstrainedBox(
      constraints: const BoxConstraints(minHeight: VsShapes.minTarget),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 10),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      for (final m in route.methods) _MethodChip(method: m),
                      Text(displayPath(route.path), style: code),
                    ],
                  ),
                  if (where.isNotEmpty) ...[
                    const SizedBox(height: 2),
                    Text(
                      where,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: secondary,
                    ),
                  ],
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    children: [for (final b in badges) _Badge(badge: b)],
                  ),
                ],
              ),
            ),
            const SizedBox(width: 4),
            AnimatedRotation(
              turns: expanded ? 0.25 : 0,
              duration: turnTime,
              curve: VsShapes.ease,
              child: Icon(Icons.chevron_right, color: c.tertiaryText),
            ),
          ],
        ),
      ),
    );
  }
}

/// A method chip: reads are neutral, mutating methods tinted.
class _MethodChip extends StatelessWidget {
  const _MethodChip({required this.method});

  final String method;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final read = _readMethods.contains(method.toUpperCase());
    final fill = read ? c.pillBackground('info') : c.tintFill;
    final text = read ? c.severityText('info') : c.onTint;
    final style = VsText.caption.copyWith(
      color: text,
      fontWeight: FontWeight.w600,
    );
    return DecoratedBox(
      decoration: BoxDecoration(
        color: fill,
        borderRadius: BorderRadius.circular(6),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
        child: Text(escapeControlChars(method), style: style),
      ),
    );
  }
}

class _Badge extends StatelessWidget {
  const _Badge({required this.badge});

  final RouteBadge badge;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final style = VsText.caption.copyWith(color: _badgeText(c, badge.tone));
    return DecoratedBox(
      decoration: BoxDecoration(
        color: _badgeFill(c, badge.tone),
        borderRadius: BorderRadius.circular(VsShapes.pillRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
        child: Text(badge.label, style: style),
      ),
    );
  }
}

String _findingText(RouteFinding f) {
  return '${severityLabel(f.severity)} · ${escapeControlChars(f.title)}';
}

class _RouteDetails extends StatelessWidget {
  const _RouteDetails({required this.route, required this.onOpenFinding});

  final RouteItem route;
  final ValueChanged<int> onOpenFinding;

  String? _bodyLine() {
    final kinds = route.body.map(escapeControlChars).join(', ');
    final limit = route.bodyLimit ?? '';
    final parts = <String>[
      if (kinds.isNotEmpty) kinds,
      if (limit.isNotEmpty) 'limit ${escapeControlChars(limit)}',
    ];
    return parts.isEmpty ? null : 'Body: ${parts.join(' · ')}';
  }

  /// A caption, then one line per piece of evidence, per state that has any.
  List<Widget> _evidence(TextStyle caption) {
    final states = <(String, RouteState)>[
      ('Sign-in', route.auth),
      ('Rate limit', route.rateLimit),
      ('CSRF', route.csrf),
    ];
    final out = <Widget>[];
    for (final (name, state) in states) {
      if (state.evidence.isEmpty) continue;
      out.add(const SizedBox(height: 8));
      out.add(Text(name.toUpperCase(), style: caption));
      for (final e in state.evidence) {
        out.add(_EvidenceLine(evidence: e));
      }
    }
    return out;
  }

  List<Widget> _findings(TextStyle caption) {
    if (route.findings.isEmpty) return const <Widget>[];
    final out = <Widget>[
      const SizedBox(height: 8),
      Text('FINDINGS', style: caption),
    ];
    for (final f in route.findings) {
      final button = TextButton(
        key: Key('route-finding-${f.id}'),
        onPressed: () => onOpenFinding(f.id),
        child: Text(_findingText(f)),
      );
      out.add(Align(alignment: Alignment.centerLeft, child: button));
    }
    return out;
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final handler = route.handler ?? '';
    final body = _bodyLine();
    final code = kCodeStyle.copyWith(color: c.label);
    final secondary = VsText.secondary.copyWith(color: c.secondaryLabel);
    final caption = VsText.groupLabel.copyWith(color: c.secondaryLabel);
    return Padding(
      padding: const EdgeInsets.fromLTRB(8, 0, 8, 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (handler.isNotEmpty)
            Text.rich(
              TextSpan(
                children: [
                  const TextSpan(text: 'Handler '),
                  TextSpan(text: escapeControlChars(handler), style: code),
                ],
              ),
              style: secondary,
            ),
          ..._evidence(caption),
          if (body != null) ...[
            const SizedBox(height: 8),
            Text(body, style: secondary),
          ],
          ..._findings(caption),
        ],
      ),
    );
  }
}

/// "`marker` at file:line": the marker in the code font.
class _EvidenceLine extends StatelessWidget {
  const _EvidenceLine({required this.evidence});

  final RouteEvidence evidence;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final where = _where(evidence.file, evidence.line);
    final marker = escapeControlChars(evidence.marker);
    final code = kCodeStyle.copyWith(color: c.label);
    return Padding(
      padding: const EdgeInsets.only(top: 2),
      child: Text.rich(
        TextSpan(
          children: [
            TextSpan(text: marker, style: code),
            if (where.isNotEmpty) TextSpan(text: ' at $where'),
          ],
        ),
        style: VsText.secondary.copyWith(color: c.secondaryLabel),
      ),
    );
  }
}
