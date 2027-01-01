import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/api_client.dart';
import '../../core/format.dart' show severityLabel;
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import '../machine/machine_api.dart';
import '../machine/tile_panel.dart';
import 'attack_api.dart';

const List<String> kSeverities = ['critical', 'high', 'medium', 'low', 'info'];

String attackRoute(String id) => '/attack/${Uri.encodeComponent(id)}';

String _ago(Object? epoch) {
  final s = dbl(epoch);
  if (s == null) return '';
  final when = DateTime.fromMillisecondsSinceEpoch((s * 1000).round());
  final d = DateTime.now().difference(when);
  if (d.inMinutes < 1) return 'just now';
  if (d.inHours < 1) return '${d.inMinutes} min ago';
  if (d.inDays < 1) return '${d.inHours} h ago';
  return '${d.inDays} d ago';
}

/// "Attack my app": pick an app running on this computer and probe it for vulnerabilities.
class AttackPage extends ConsumerStatefulWidget {
  const AttackPage({super.key});

  @override
  ConsumerState<AttackPage> createState() => _AttackPageState();
}

class _AttackPageState extends ConsumerState<AttackPage> {
  final _url = TextEditingController(text: 'http://localhost:3000');
  final _testUser = TextEditingController();
  final _testPassword = TextEditingController();
  bool _confirmed = false;
  bool _starting = false;
  bool _showLogin = false;
  bool _manual = false; // the "enter an address myself" row is open
  String? _error;
  String? _busyUrl; // the app whose Scan button is spinning
  List<Map<String, Object?>>? _targets;
  List<Map<String, Object?>>? _history;

  ApiClient get _api => ref.read(apiClientProvider);

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  @override
  void dispose() {
    _url.dispose();
    _testUser.dispose();
    _testPassword.dispose();
    super.dispose();
  }

  Future<void> _refresh() async {
    try {
      final targets = await _api.attackTargets();
      if (mounted) setState(() => _targets = targets);
    } catch (_) {
      if (mounted) setState(() => _targets = const []);
    }
    try {
      final history = await _api.attacks();
      if (mounted) setState(() => _history = history);
    } catch (_) {
      if (mounted) setState(() => _history = const []);
    }
  }

  /// Start an attack on [url]. A detected app is clearly the user's own, so picking one counts
  /// as the confirmation; the manual box still asks for it.
  Future<void> _start(String url, {bool owned = false}) async {
    url = url.trim();
    if (!owned && !_confirmed) {
      setState(() => _error = 'Tick the box to confirm this is your own app.');
      return;
    }
    if (url.isEmpty) {
      setState(
        () => _error =
            'Enter the address of your app, for example http://localhost:3000',
      );
      return;
    }
    setState(() {
      _starting = true;
      _busyUrl = url;
      _error = null;
    });
    try {
      final run = await _api.startAttack(
        url,
        testUser: _testUser.text.trim(),
        testPassword: _testPassword.text,
      );
      if (mounted) context.go(attackRoute(str(run['id'])));
    } on ApiException catch (e) {
      setState(
        () => _error = e.hint.isEmpty ? e.message : '${e.message} ${e.hint}',
      );
    } finally {
      if (mounted) {
        setState(() {
          _starting = false;
          _busyUrl = null;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final all = (_targets ?? const []).where((t) => t['own'] == null).toList();
    final webApps = all.where((t) => t['is_web'] == true).toList();
    final others = all.where((t) => t['is_web'] != true).toList();
    return Scaffold(
      body: SafeArea(
        child: Align(
          alignment: Alignment.topCenter,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 900),
            child: ListView(
              padding: pagePadding(context),
              children: [
                Text(
                  'Attack my app',
                  style: VsText.title.copyWith(color: c.label),
                ),
                const SizedBox(height: 4),
                Text(
                  'Run your app on this computer, then let VibeScan attack it the way a hacker would: '
                  'SQL injection, XSS, leaked keys, exposed .env files, open admin pages and more. '
                  'Probes are read-only, so nothing in your app gets changed or deleted.',
                  style: VsText.secondary.copyWith(color: c.secondaryLabel),
                ),
                const SizedBox(height: 16),
                TilePanel(
                  padding: const EdgeInsets.all(20),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              'Pick an app to attack',
                              style: VsText.heading.copyWith(color: c.label),
                            ),
                          ),
                          IconButton(
                            key: const Key('attack-rescan'),
                            tooltip: 'Look again',
                            onPressed: _targets == null
                                ? null
                                : () {
                                    setState(() => _targets = null);
                                    _refresh();
                                  },
                            icon: const Icon(Icons.refresh),
                          ),
                        ],
                      ),
                      const SizedBox(height: 4),
                      if (_targets == null) ...[
                        const LinearProgressIndicator(),
                        const SizedBox(height: 8),
                        Text(
                          'Looking for apps running on this computer…',
                          style: VsText.caption.copyWith(
                            color: c.secondaryLabel,
                          ),
                        ),
                      ] else if (webApps.isEmpty && others.isEmpty)
                        Text(
                          'No running app found. Start your app first (for example npm run dev), '
                          'then tap refresh. Or enter its address below.',
                          style: VsText.body.copyWith(color: c.secondaryLabel),
                        )
                      else ...[
                        for (final t in webApps)
                          _TargetCard(
                            target: t,
                            busy: _busyUrl == str(t['url']),
                            disabled: _starting,
                            onScan: () => _start(str(t['url']), owned: true),
                          ),
                        if (others.isNotEmpty) ...[
                          const SizedBox(height: 4),
                          Text(
                            'Other things listening (probably not a website):',
                            style: VsText.caption.copyWith(
                              color: c.secondaryLabel,
                            ),
                          ),
                          const SizedBox(height: 6),
                          Wrap(
                            spacing: 8,
                            runSpacing: 8,
                            children: [
                              for (final t in others.take(10))
                                ActionChip(
                                  key: Key('target-${intOf(t['port'])}'),
                                  avatar: const Icon(
                                    Icons.lan_outlined,
                                    size: 16,
                                  ),
                                  label: Text(
                                    ':${intOf(t['port'])}'
                                    '${t['process'] is String ? '  ${str(t['process'])}' : ''}',
                                  ),
                                  onPressed: _starting
                                      ? null
                                      : () =>
                                            _start(str(t['url']), owned: true),
                                ),
                            ],
                          ),
                        ],
                      ],
                      const SizedBox(height: 12),
                      _LoginFields(
                        show: _showLogin,
                        user: _testUser,
                        password: _testPassword,
                        onToggle: () =>
                            setState(() => _showLogin = !_showLogin),
                      ),
                      const SizedBox(height: 4),
                      _ManualAddress(
                        open: _manual,
                        url: _url,
                        confirmed: _confirmed,
                        starting: _starting,
                        busy: _busyUrl == _url.text.trim(),
                        onToggle: () => setState(() => _manual = !_manual),
                        onConfirm: (v) => setState(() {
                          _confirmed = v;
                          _error = null;
                        }),
                        onStart: () => _start(_url.text),
                      ),
                      if (_error != null) ...[
                        const SizedBox(height: 8),
                        Text(
                          _error!,
                          style: VsText.secondary.copyWith(
                            color: c.criticalText,
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(height: 24),
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        'Past attacks',
                        style: VsText.heading.copyWith(color: c.label),
                      ),
                    ),
                    IconButton(
                      tooltip: 'Refresh',
                      onPressed: _refresh,
                      icon: const Icon(Icons.refresh),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                if (_history == null)
                  const LinearProgressIndicator()
                else if (_history!.isEmpty)
                  Text(
                    'None yet.',
                    style: VsText.secondary.copyWith(color: c.secondaryLabel),
                  )
                else
                  for (final h in _history!) _HistoryRow(run: h),
                const SizedBox(height: 24),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// One detected web app: its name/title and framework, with a one-tap Scan button.
class _TargetCard extends StatelessWidget {
  const _TargetCard({
    required this.target,
    required this.busy,
    required this.disabled,
    required this.onScan,
  });

  final Map<String, Object?> target;
  final bool busy;
  final bool disabled;
  final VoidCallback onScan;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final title = str(target['title']);
    final framework = str(target['framework_name']);
    final port = intOf(target['port']);
    final name = title.isNotEmpty ? title : 'App on port $port';
    final subtitle = [
      str(target['url']),
      if (framework.isNotEmpty) framework,
    ].join('  ·  ');
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: c.surface,
          border: Border.all(color: c.separator),
          borderRadius: BorderRadius.circular(VsShapes.innerRadius),
        ),
        child: Padding(
          padding: const EdgeInsets.fromLTRB(14, 10, 10, 10),
          child: Row(
            children: [
              Icon(Icons.public, color: c.tintText),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: VsText.body.copyWith(
                        color: c.label,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    Text(
                      subtitle,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: VsText.caption.copyWith(color: c.secondaryLabel),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              FilledButton.icon(
                key: Key('attack-scan-$port'),
                onPressed: disabled ? null : onScan,
                icon: busy
                    ? const SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.gps_fixed, size: 18),
                label: const Text('Scan'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Optional test-account fields: with them, VibeScan can check the login properly.
class _LoginFields extends StatelessWidget {
  const _LoginFields({
    required this.show,
    required this.user,
    required this.password,
    required this.onToggle,
  });

  final bool show;
  final TextEditingController user;
  final TextEditingController password;
  final VoidCallback onToggle;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        InkWell(
          key: const Key('attack-login-toggle'),
          onTap: onToggle,
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 6),
            child: Row(
              children: [
                Icon(
                  show ? Icons.expand_less : Icons.expand_more,
                  size: 20,
                  color: c.secondaryLabel,
                ),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    'Add a test login (optional) — lets VibeScan test your sign-in page',
                    style: VsText.body.copyWith(color: c.label),
                  ),
                ),
              ],
            ),
          ),
        ),
        if (show) ...[
          const SizedBox(height: 8),
          Text(
            'A throwaway account on your app. VibeScan tries common passwords and injection '
            'tricks against the login; nothing is created or deleted.',
            style: VsText.caption.copyWith(color: c.secondaryLabel),
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                child: TextField(
                  key: const Key('attack-test-user'),
                  controller: user,
                  decoration: const InputDecoration(
                    labelText: 'Username or email',
                    border: OutlineInputBorder(),
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: TextField(
                  key: const Key('attack-test-password'),
                  controller: password,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: 'Password',
                    border: OutlineInputBorder(),
                  ),
                ),
              ),
            ],
          ),
        ],
      ],
    );
  }
}

/// The "enter an address myself" fallback, with the ownership confirmation.
class _ManualAddress extends StatelessWidget {
  const _ManualAddress({
    required this.open,
    required this.url,
    required this.confirmed,
    required this.starting,
    required this.busy,
    required this.onToggle,
    required this.onConfirm,
    required this.onStart,
  });

  final bool open;
  final TextEditingController url;
  final bool confirmed;
  final bool starting;
  final bool busy;
  final VoidCallback onToggle;
  final ValueChanged<bool> onConfirm;
  final VoidCallback onStart;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        InkWell(
          key: const Key('attack-manual-toggle'),
          onTap: onToggle,
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 6),
            child: Row(
              children: [
                Icon(
                  open ? Icons.expand_less : Icons.expand_more,
                  size: 20,
                  color: c.secondaryLabel,
                ),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    'Not listed? Enter the address myself',
                    style: VsText.body.copyWith(color: c.label),
                  ),
                ),
              ],
            ),
          ),
        ),
        if (open) ...[
          const SizedBox(height: 8),
          TextField(
            key: const Key('attack-url'),
            controller: url,
            onSubmitted: (_) => onStart(),
            decoration: const InputDecoration(
              labelText: 'Address of your app',
              hintText: 'http://localhost:3000',
              prefixIcon: Icon(Icons.link),
              border: OutlineInputBorder(),
              helperText: "Only localhost / 127.0.0.1 addresses. VibeScan won't attack other servers.",
            ),
          ),
          CheckboxListTile(
            key: const Key('attack-confirm'),
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            value: confirmed,
            onChanged: (v) => onConfirm(v ?? false),
            title: Text(
              'This is my own app and I want to test it',
              style: VsText.body.copyWith(color: c.label),
            ),
          ),
          FilledButton.icon(
            key: const Key('attack-start'),
            onPressed: starting ? null : onStart,
            icon: busy
                ? const SizedBox(
                    width: 16,
                    height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.gps_fixed),
            label: const Text('Start attack'),
          ),
        ],
      ],
    );
  }
}

class _HistoryRow extends StatelessWidget {
  const _HistoryRow({required this.run});

  final Map<String, Object?> run;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final counts = asMap(run['counts']);
    final status = str(run['status']);
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: TilePanel(
        padding: EdgeInsets.zero,
        child: ListTile(
          onTap: () => context.go(attackRoute(str(run['id']))),
          leading: GradeBadge(
            grade: run['grade'] as String?,
            status: status,
            size: 40,
          ),
          title: Text(
            str(run['target']),
            style: VsText.body.copyWith(
              color: c.label,
              fontWeight: FontWeight.w600,
            ),
          ),
          subtitle: Text(
            status == 'running'
                ? 'Running: ${str(run['phase_label'])}'
                : status == 'failed'
                ? str(run['error'], 'Failed')
                : '${_ago(run['started_at'])}  ·  '
                      '${[for (final s in kSeverities)
                        if (intOf(counts[s]) > 0) '${intOf(counts[s])} ${severityLabel(s).toLowerCase()}'].join(', ').ifEmpty('no problems found')}',
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: VsText.caption.copyWith(color: c.secondaryLabel),
          ),
          trailing: const Icon(Icons.chevron_right),
        ),
      ),
    );
  }
}

extension on String {
  String ifEmpty(String other) => isEmpty ? other : this;
}

/// A letter grade tile (A best, F worst), or a status icon while running / after a failure.
class GradeBadge extends StatelessWidget {
  const GradeBadge({
    super.key,
    required this.grade,
    required this.status,
    this.size = 56,
  });

  final String? grade;
  final String status;
  final double size;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final (Color fg, Color bg) = switch (grade) {
      'A' => (c.fixText, c.fixBackground),
      'B' => (c.lowText, c.pillBackground('low')),
      'C' => (c.mediumText, c.pillBackground('medium')),
      'D' => (c.highText, c.pillBackground('high')),
      'F' => (c.criticalText, c.pillBackground('critical')),
      _ => (c.secondaryLabel, c.separator),
    };
    final Widget inner = grade != null
        ? Text(
            grade!,
            style: TextStyle(
              fontSize: size * 0.5,
              fontWeight: FontWeight.w700,
              color: fg,
            ),
          )
        : status == 'running'
        ? SizedBox(
            width: size * 0.45,
            height: size * 0.45,
            child: const CircularProgressIndicator(strokeWidth: 2.5),
          )
        : Icon(
            status == 'failed' ? Icons.error_outline : Icons.block,
            color: fg,
            size: size * 0.5,
          );
    return Container(
      width: size,
      height: size,
      alignment: Alignment.center,
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
      ),
      child: inner,
    );
  }
}

/// One attack: live progress while it runs, then the grade and every finding with its fix.
class AttackRunPage extends ConsumerStatefulWidget {
  const AttackRunPage({super.key, required this.runId});

  final String runId;

  @override
  ConsumerState<AttackRunPage> createState() => _AttackRunPageState();
}

class _AttackRunPageState extends ConsumerState<AttackRunPage> {
  Map<String, Object?>? _run;
  Object? _error;
  Timer? _timer;
  String _filter = 'all';

  ApiClient get _api => ref.read(apiClientProvider);

  @override
  void initState() {
    super.initState();
    _load();
    _timer = Timer.periodic(const Duration(milliseconds: 900), (_) {
      if (_run == null || str(_run!['status']) == 'running') _load();
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final run = await _api.attack(widget.runId);
      if (!mounted) return;
      setState(() {
        _run = run;
        _error = null;
      });
      if (str(run['status']) != 'running') _timer?.cancel();
    } catch (e) {
      if (mounted) setState(() => _error = e);
    }
  }

  Future<void> _again() async {
    try {
      final run = await _api.startAttack(str(_run?['target']));
      if (mounted) context.go(attackRoute(str(run['id'])));
    } on ApiException catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(e.message)));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final run = _run;
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/attack'),
        title: Text(run == null ? 'Attack' : str(run['target'])),
        actions: [
          if (run != null && str(run['status']) == 'running')
            TextButton.icon(
              key: const Key('attack-stop'),
              onPressed: () async {
                await _api.cancelAttack(widget.runId);
                _load();
              },
              icon: const Icon(Icons.stop_circle_outlined),
              label: const Text('Stop'),
            )
          else if (run != null)
            TextButton.icon(
              onPressed: _again,
              icon: const Icon(Icons.replay),
              label: const Text('Attack again'),
            ),
          const SizedBox(width: 8),
        ],
      ),
      body: SafeArea(
        child: Align(
          alignment: Alignment.topCenter,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 980),
            child: run == null
                ? (_error != null
                      ? Padding(
                          padding: pagePadding(context),
                          child: ErrorCard(error: _error!, onRetry: _load),
                        )
                      : const Center(child: CircularProgressIndicator()))
                : ListView(
                    padding: pagePadding(context),
                    children: [
                      if (str(run['status']) == 'running')
                        _Progress(run: run)
                      else
                        _Summary(run: run),
                      if (run['compared'] != null) ...[
                        const SizedBox(height: 12),
                        _CompareBanner(compared: asMap(run['compared'])),
                      ],
                      if (str(run['fix_prompt']).isNotEmpty) ...[
                        const SizedBox(height: 12),
                        _FixPrompt(prompt: str(run['fix_prompt'])),
                      ],
                      for (final n
                          in (run['notes'] as List?)?.whereType<String>() ??
                              const <String>[]) ...[
                        const SizedBox(height: 12),
                        _NoteBox(text: n),
                      ],
                      const SizedBox(height: 16),
                      ..._findings(context, c, asMaps(run['findings'])),
                      if (asMaps(run['endpoints']).isNotEmpty) ...[
                        const SizedBox(height: 16),
                        _Endpoints(rows: asMaps(run['endpoints'])),
                      ],
                      const SizedBox(height: 24),
                    ],
                  ),
          ),
        ),
      ),
    );
  }

  List<Widget> _findings(
    BuildContext context,
    VsColors c,
    List<Map<String, Object?>> all,
  ) {
    if (all.isEmpty) {
      if (str(_run?['status']) == 'running') return const [];
      if (str(_run?['status']) != 'done') return const [];
      return [
        VsPanel(
          padding: const EdgeInsets.all(24),
          child: Row(
            children: [
              Icon(Icons.verified_user_outlined, color: c.fixText, size: 32),
              const SizedBox(width: 16),
              Expanded(
                child: Text(
                  'No problems found. Nice. Remember this checks what a visitor can reach from outside; '
                  'also run a code scan to catch bugs hidden behind login.',
                  style: VsText.body.copyWith(color: c.label),
                ),
              ),
            ],
          ),
        ),
      ];
    }
    final shown = _filter == 'all'
        ? all
        : all.where((f) => f['severity'] == _filter).toList();
    return [
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          ChoiceChip(
            label: Text('All ${all.length}'),
            selected: _filter == 'all',
            onSelected: (_) => setState(() => _filter = 'all'),
          ),
          for (final s in kSeverities)
            if (all.any((f) => f['severity'] == s))
              ChoiceChip(
                label: Text(
                  '${severityLabel(s)} ${all.where((f) => f['severity'] == s).length}',
                ),
                selected: _filter == s,
                onSelected: (_) => setState(() => _filter = s),
              ),
        ],
      ),
      const SizedBox(height: 12),
      for (final f in shown)
        _FindingCard(finding: f, initiallyOpen: all.length <= 3),
    ];
  }
}

class _Progress extends StatelessWidget {
  const _Progress({required this.run});

  final Map<String, Object?> run;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final phases = asMaps(run['phases']);
    final current = str(run['phase']);
    final idx = phases.indexWhere((p) => p['id'] == current);
    final counts = asMap(run['counts']);
    final found = kSeverities.fold<int>(0, (a, s) => a + intOf(counts[s]));
    return VsPanel(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const GradeBadge(grade: null, status: 'running', size: 48),
              const SizedBox(width: 16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Attacking ${str(run['target'])}',
                      style: VsText.heading.copyWith(color: c.label),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '${intOf(run['requests'])} requests sent  ·  $found problems found so far',
                      style: VsText.caption.copyWith(color: c.secondaryLabel),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          ClipRRect(
            borderRadius: BorderRadius.circular(4),
            child: LinearProgressIndicator(
              value: dbl(run['progress']),
              minHeight: 8,
            ),
          ),
          const SizedBox(height: 16),
          for (var i = 0; i < phases.length; i++)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Row(
                children: [
                  SizedBox(
                    width: 20,
                    child: i < idx
                        ? Icon(Icons.check_circle, size: 18, color: c.fixText)
                        : i == idx
                        ? const SizedBox(
                            width: 14,
                            height: 14,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : Icon(
                            Icons.circle_outlined,
                            size: 18,
                            color: c.tertiaryLabel,
                          ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      str(phases[i]['label']),
                      style: VsText.body.copyWith(
                        color: i <= idx ? c.label : c.secondaryLabel,
                        fontWeight: i == idx ? FontWeight.w600 : null,
                      ),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}

class _Summary extends StatelessWidget {
  const _Summary({required this.run});

  final Map<String, Object?> run;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final status = str(run['status']);
    final counts = asMap(run['counts']);
    final grade = run['grade'] as String?;
    final headline = switch (status) {
      'failed' => 'The attack could not run',
      'cancelled' => 'Attack stopped',
      _ => switch (grade) {
        'A' => 'Looks solid',
        'B' => 'Mostly fine, a few things to tighten',
        'C' => 'Several weaknesses to fix',
        'D' => 'Serious holes found',
        'F' => 'Critical: fix these before anyone else finds them',
        _ => 'Done',
      },
    };
    return VsPanel(
      padding: const EdgeInsets.all(20),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          GradeBadge(grade: grade, status: status, size: 64),
          const SizedBox(width: 18),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(headline, style: VsText.heading.copyWith(color: c.label)),
                const SizedBox(height: 4),
                if (status == 'failed')
                  Text(
                    str(run['error']),
                    style: VsText.body.copyWith(color: c.criticalText),
                  )
                else ...[
                  Text(
                    '${intOf(run['requests'])} requests  ·  ${asMaps(run['pages']).length} pages mapped  ·  '
                    '${_ago(run['finished_at'])}',
                    style: VsText.caption.copyWith(color: c.secondaryLabel),
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final s in kSeverities)
                        if (intOf(counts[s]) > 0)
                          DecoratedBox(
                            decoration: BoxDecoration(
                              color: c.pillBackground(s),
                              borderRadius: BorderRadius.circular(
                                VsShapes.pillRadius,
                              ),
                            ),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 4,
                              ),
                              child: Text(
                                '${intOf(counts[s])} ${severityLabel(s)}',
                                style: VsText.caption.copyWith(
                                  color: c.severityText(s),
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                          ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _FindingCard extends StatelessWidget {
  const _FindingCard({required this.finding, required this.initiallyOpen});

  final Map<String, Object?> finding;
  final bool initiallyOpen;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final sev = str(finding['severity']);
    final confidence = str(finding['confidence'], 'high');
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: TilePanel(
        padding: EdgeInsets.zero,
        child: Theme(
          data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
          child: ExpansionTile(
            initiallyExpanded: initiallyOpen,
            tilePadding: const EdgeInsets.symmetric(
              horizontal: 16,
              vertical: 4,
            ),
            childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
            expandedCrossAxisAlignment: CrossAxisAlignment.start,
            leading: DecoratedBox(
              decoration: BoxDecoration(
                color: c.pillBackground(sev),
                borderRadius: BorderRadius.circular(VsShapes.pillRadius),
              ),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 3,
                ),
                child: Text(
                  severityLabel(sev),
                  style: VsText.caption.copyWith(color: c.severityText(sev)),
                ),
              ),
            ),
            title: Text(
              str(finding['title']),
              style: VsText.body.copyWith(
                color: c.label,
                fontWeight: FontWeight.w600,
              ),
            ),
            subtitle: Text(
              str(finding['url']),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: VsText.caption.copyWith(
                color: c.secondaryLabel,
                fontFamily: 'JetBrainsMono',
              ),
            ),
            children: [
              Text(
                "What's wrong",
                style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
              ),
              const SizedBox(height: 4),
              Text(
                str(finding['detail']),
                style: VsText.body.copyWith(color: c.label),
              ),
              const SizedBox(height: 12),
              Text(
                'PROOF',
                style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
              ),
              const SizedBox(height: 4),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: c.codeBackground,
                  borderRadius: BorderRadius.circular(VsShapes.innerRadius),
                ),
                child: SelectableText(
                  '${str(finding['url'])}\n${str(finding['evidence'])}',
                  style: TextStyle(
                    fontFamily: 'JetBrainsMono',
                    fontSize: 12,
                    color: c.codeText,
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: c.fixBackground,
                  borderRadius: BorderRadius.circular(VsShapes.innerRadius),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(
                          Icons.build_circle_outlined,
                          size: 16,
                          color: c.fixText,
                        ),
                        const SizedBox(width: 6),
                        Text(
                          'HOW TO FIX',
                          style: VsText.groupLabel.copyWith(color: c.fixText),
                        ),
                      ],
                    ),
                    const SizedBox(height: 4),
                    Text(
                      str(finding['fix']),
                      style: VsText.body.copyWith(color: c.fixText),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  if (str(finding['owasp']).isNotEmpty)
                    Text(
                      'OWASP ${str(finding['owasp'])}',
                      style: VsText.caption.copyWith(color: c.tertiaryLabel),
                    ),
                  if (confidence != 'high') ...[
                    const SizedBox(width: 12),
                    Text(
                      'Confidence: $confidence, double-check it',
                      style: VsText.caption.copyWith(color: c.amberText),
                    ),
                  ],
                  const Spacer(),
                  TextButton.icon(
                    onPressed: () {
                      Clipboard.setData(
                        ClipboardData(
                          text:
                              '${str(finding['title'])}\n${str(finding['url'])}\n\n${str(finding['detail'])}\n\n'
                              'Fix: ${str(finding['fix'])}\n\nEvidence: ${str(finding['evidence'])}',
                        ),
                      );
                      ScaffoldMessenger.of(
                        context,
                      ).showSnackBar(const SnackBar(content: Text('Copied')));
                    },
                    icon: const Icon(Icons.copy, size: 16),
                    label: const Text('Copy'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// A big, obvious button that copies a ready-made prompt for the user's AI coding tool.
class _FixPrompt extends StatelessWidget {
  const _FixPrompt({required this.prompt});

  final String prompt;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: c.tint.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          children: [
            Icon(Icons.auto_fix_high, color: c.tintText),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Fix these with your AI',
                    style: VsText.body.copyWith(
                      color: c.label,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  Text(
                    'Copy a prompt listing every problem, paste it into Claude, Cursor or '
                    'Copilot, and let it fix your code.',
                    style: VsText.caption.copyWith(color: c.secondaryLabel),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 8),
            FilledButton.icon(
              key: const Key('attack-fix-prompt'),
              onPressed: () async {
                await Clipboard.setData(ClipboardData(text: prompt));
                if (context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    const SnackBar(content: Text('Fix prompt copied')),
                  );
                }
              },
              icon: const Icon(Icons.copy, size: 18),
              label: const Text('Copy prompt'),
            ),
          ],
        ),
      ),
    );
  }
}

/// What changed since the last attack on the same app.
class _CompareBanner extends StatelessWidget {
  const _CompareBanner({required this.compared});

  final Map<String, Object?> compared;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final fixed = (compared['fixed'] as List?)?.length ?? 0;
    final added = (compared['new'] as List?)?.length ?? 0;
    final still = intOf(compared['still']);
    final previousGrade = str(compared['previous_grade']);
    final parts = <String>[
      if (fixed > 0) '$fixed fixed since last time',
      if (added > 0) '$added new',
      '$still still open',
    ];
    return DecoratedBox(
      decoration: BoxDecoration(
        color: fixed > 0 && added == 0 ? c.fixBackground : c.amberBackground,
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Row(
          children: [
            Icon(
              fixed > 0 && added == 0
                  ? Icons.trending_up
                  : Icons.compare_arrows,
              size: 18,
              color: fixed > 0 && added == 0 ? c.fixText : c.amberText,
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                'Since your last scan${previousGrade.isNotEmpty ? ' (grade $previousGrade)' : ''}: '
                '${parts.join(', ')}.',
                style: VsText.secondary.copyWith(
                  color: fixed > 0 && added == 0 ? c.fixText : c.amberText,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _NoteBox extends StatelessWidget {
  const _NoteBox({required this.text});

  final String text;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: c.amberBackground,
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(Icons.info_outline, size: 18, color: c.amberText),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                text,
                style: VsText.secondary.copyWith(color: c.amberText),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _Endpoints extends StatelessWidget {
  const _Endpoints({required this.rows});

  final List<Map<String, Object?>> rows;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return TilePanel(
      padding: EdgeInsets.zero,
      child: Theme(
        data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
        child: ExpansionTile(
          title: Text(
            'API endpoints called without logging in (${rows.length})',
            style: VsText.body.copyWith(
              color: c.label,
              fontWeight: FontWeight.w600,
            ),
          ),
          childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
          children: [
            for (final r in rows)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 3),
                child: Row(
                  children: [
                    SizedBox(
                      width: 48,
                      child: Text(
                        '${intOf(r['status'])}',
                        style: VsText.caption.copyWith(
                          color: intOf(r['status']) == 200
                              ? c.amberText
                              : c.secondaryLabel,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                    Expanded(
                      child: Text(
                        str(r['path']),
                        style: VsText.caption.copyWith(
                          color: c.label,
                          fontFamily: 'JetBrainsMono',
                        ),
                      ),
                    ),
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }
}
