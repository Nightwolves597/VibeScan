import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/api_client.dart';
import '../../core/models.dart' show escapeControlChars;
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import '../machine/machine_api.dart';
import '../machine/tile_panel.dart';
import 'honeypot_api.dart';
import 'honeypot_page.dart'
    show FieldGrid, StatusPill, honeypotIcon, kResponses;

/// One honeypot: its state, who attacked it and a log that updates by itself.
class HoneypotDetailPage extends ConsumerStatefulWidget {
  const HoneypotDetailPage({super.key, required this.id});

  final String id;

  @override
  ConsumerState<HoneypotDetailPage> createState() => _HoneypotDetailPageState();
}

class _HoneypotDetailPageState extends ConsumerState<HoneypotDetailPage> {
  Map<String, Object?>? _pot;
  Object? _error;
  Timer? _timer;
  bool _busy = false;

  ApiClient get _api => ref.read(apiClientProvider);

  @override
  void initState() {
    super.initState();
    _load();
    _timer = Timer.periodic(const Duration(milliseconds: 1200), (_) => _load());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final pot = await _api.honeypot(widget.id);
      if (!mounted) return;
      setState(() {
        _pot = pot;
        _error = null;
      });
    } catch (e) {
      if (mounted) setState(() => _error = e);
    }
  }

  Future<bool> _do(Future<void> Function() action) async {
    setState(() => _busy = true);
    try {
      await action();
      await _load();
      return true;
    } on ApiException catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('${e.message} ${e.hint}'.trim())),
        );
      }
      return false;
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<bool> _sure(String title, String text, String yes) async =>
      await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          content: Text(text),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(yes),
            ),
          ],
        ),
      ) ??
      false;

  Future<void> _clear() async {
    if (await _sure(
      'Clear the attack log?',
      'Everything this honeypot recorded is deleted.',
      'Clear log',
    )) {
      await _do(() => _api.clearHoneypot(widget.id));
    }
  }

  Future<void> _delete() async {
    if (!await _sure(
      'Delete this honeypot?',
      'It stops listening, and its attack log is deleted too.',
      'Delete',
    )) {
      return;
    }
    _timer?.cancel();
    setState(() => _busy = true);
    try {
      await _api.deleteHoneypot(widget.id);
      if (mounted) context.go('/honeypot');
    } on ApiException catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = e;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final pot = _pot;
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/honeypot'),
        title: Text(
          pot == null ? 'Honeypot' : escapeControlChars(str(pot['name'])),
        ),
        actions: [
          IconButton(
            key: const Key('honeypot-clear'),
            tooltip: 'Clear log',
            onPressed: pot == null || _busy ? null : _clear,
            icon: const Icon(Icons.cleaning_services_outlined),
          ),
          IconButton(
            key: const Key('honeypot-delete'),
            tooltip: 'Delete honeypot',
            onPressed: pot == null || _busy ? null : _delete,
            icon: const Icon(Icons.delete_outline),
          ),
          const SizedBox(width: 8),
        ],
      ),
      body: SafeArea(
        child: Align(
          alignment: Alignment.topCenter,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 980),
            child: ListView(
              padding: pagePadding(context),
              children: [
                if (_error != null) ...[
                  ErrorCard(error: _error!, onRetry: _load),
                  const SizedBox(height: 16),
                ],
                if (pot == null && _error == null)
                  const LinearProgressIndicator(),
                if (pot != null) ...[
                  _status(pot),
                  const SizedBox(height: 16),
                  if (asMaps(pot['events']).isEmpty)
                    const _Empty()
                  else ...[
                    FieldGrid(
                      children: [
                        _TopList(
                          title: 'Usernames tried',
                          rows: asMaps(pot['top_usernames']),
                        ),
                        if (pot['keep_passwords'] == true)
                          _TopList(
                            title: 'Passwords tried',
                            rows: asMaps(pot['top_passwords']),
                          ),
                      ],
                    ),
                    const SizedBox(height: 16),
                    _Attackers(rows: asMaps(pot['attackers'])),
                    const SizedBox(height: 16),
                    _Log(events: asMaps(pot['events'])),
                  ],
                ],
                const SizedBox(height: 24),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _status(Map<String, Object?> pot) {
    final c = VsColors.of(context);
    final running = pot['running'] == true;
    final testing = pot['testing'] == true;
    final counts = asMap(pot['counts']);
    final network = pot['exposure'] == 'network';
    final refused = intOf(pot['refused']);
    final port = intOf(pot['port']);
    return TilePanel(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                honeypotIcon(str(pot['type'])),
                size: 32,
                color: running ? c.fixText : c.tertiaryLabel,
              ),
              const SizedBox(width: 16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      running ? 'Listening on port $port' : 'Stopped',
                      style: VsText.heading.copyWith(color: c.label),
                    ),
                    Text(
                      '${str(pot['type_label'])}  ·  '
                      '${network ? 'other devices can reach it' : 'only this computer'}  ·  '
                      '${(kResponses[pot['response']] ?? '').toLowerCase()}',
                      style: VsText.caption.copyWith(color: c.secondaryLabel),
                    ),
                  ],
                ),
              ),
            ],
          ),
          if (pot['error'] is String) ...[
            const SizedBox(height: 12),
            Text(
              str(pot['error']),
              style: VsText.body.copyWith(color: c.criticalText),
            ),
          ],
          const SizedBox(height: 16),
          Text(
            [
              '${intOf(counts['logins'])} login tries',
              intOf(counts['attackers']) == 1
                  ? '1 attacker'
                  : '${intOf(counts['attackers'])} attackers',
              '${intOf(counts['brute_force'])} brute-forcing',
              if (refused > 0) '$refused blocked connections',
            ].join('  ·  '),
            style: VsText.body.copyWith(
              color: c.label,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 16),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              FilledButton.icon(
                key: const Key('honeypot-test'),
                onPressed: _busy || testing || !running
                    ? null
                    : () => _do(() => _api.honeypotAction(widget.id, 'test')),
                icon: const Icon(Icons.gps_fixed),
                label: Text(testing ? 'Attacking…' : 'Send a test attack'),
              ),
              OutlinedButton.icon(
                key: const Key('honeypot-toggle'),
                onPressed: _busy
                    ? null
                    : () => _do(
                        () => _api.honeypotAction(
                          widget.id,
                          running ? 'stop' : 'start',
                        ),
                      ),
                icon: Icon(running ? Icons.stop : Icons.play_arrow),
                label: Text(running ? 'Stop' : 'Start'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _Empty extends StatelessWidget {
  const _Empty();

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return TilePanel(
      padding: const EdgeInsets.all(24),
      child: Text(
        'Nobody has touched it yet. Send a test attack to see what a real one looks like.',
        style: VsText.body.copyWith(color: c.secondaryLabel),
      ),
    );
  }
}

const TextStyle _mono = TextStyle(fontFamily: 'JetBrainsMono', fontSize: 12);

class _TopList extends StatelessWidget {
  const _TopList({required this.title, required this.rows});

  final String title;
  final List<Map<String, Object?>> rows;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return TilePanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title, style: VsText.heading.copyWith(color: c.label)),
          const SizedBox(height: 8),
          if (rows.isEmpty)
            Text(
              'None',
              style: VsText.secondary.copyWith(color: c.secondaryLabel),
            ),
          for (final r in rows)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 3),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      escapeControlChars(str(r['value'])),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: _mono.copyWith(color: c.label),
                    ),
                  ),
                  Text(
                    '${intOf(r['count'])}×',
                    style: VsText.caption.copyWith(color: c.secondaryLabel),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}

class _Attackers extends StatelessWidget {
  const _Attackers({required this.rows});

  final List<Map<String, Object?>> rows;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return TilePanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('Attackers', style: VsText.heading.copyWith(color: c.label)),
          const SizedBox(height: 8),
          for (final r in rows)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Wrap(
                spacing: 10,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  SelectableText(
                    escapeControlChars(str(r['ip'])),
                    style: _mono.copyWith(color: c.label),
                  ),
                  Text(
                    '${intOf(r['events'])} recorded',
                    style: VsText.caption.copyWith(color: c.secondaryLabel),
                  ),
                  if (r['brute_force'] == true)
                    StatusPill(
                      text: 'Brute force',
                      color: c.criticalText,
                      background: c.pillBackground('critical'),
                    ),
                  if (r['blocked'] == true)
                    StatusPill(
                      text: 'Blocked',
                      color: c.fixText,
                      background: c.fixBackground,
                    ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}

class _Log extends StatelessWidget {
  const _Log({required this.events});

  final List<Map<String, Object?>> events;

  static String _clock(Object? at) {
    final when = DateTime.fromMillisecondsSinceEpoch(
      ((dbl(at) ?? 0) * 1000).round(),
    );
    String two(int n) => n.toString().padLeft(2, '0');
    final now = DateTime.now();
    final today =
        when.year == now.year && when.month == now.month && when.day == now.day;
    return '${today ? '' : '${when.year}-${two(when.month)}-${two(when.day)} '}'
        '${two(when.hour)}:${two(when.minute)}:${two(when.second)}';
  }

  static String _what(Map<String, Object?> e) {
    final detail = str(e['detail']);
    if (e['kind'] == 'login') {
      return [
        str(e['username'], '(no name)'),
        if (e['password'] is String) str(e['password']),
        if (e['password'] is! String && detail.isNotEmpty) detail,
      ].join('  /  ');
    }
    return e['kind'] == 'command' ? '\$ $detail' : detail;
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return TilePanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('Attack log', style: VsText.heading.copyWith(color: c.label)),
          Text(
            'Newest first, updates by itself. Shows the last 100.',
            style: VsText.caption.copyWith(color: c.secondaryLabel),
          ),
          const SizedBox(height: 8),
          for (final e in events)
            Padding(
              key: ValueKey(intOf(e['n'])),
              padding: const EdgeInsets.symmetric(vertical: 5),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(
                    switch (e['kind']) {
                      'login' => Icons.key,
                      'command' => Icons.terminal,
                      _ => Icons.arrow_forward,
                    },
                    size: 16,
                    color: e['brute_force'] == true
                        ? c.criticalText
                        : c.secondaryLabel,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          escapeControlChars(_what(e)),
                          maxLines: 4,
                          overflow: TextOverflow.ellipsis,
                          style: _mono.copyWith(color: c.label),
                        ),
                        Text(
                          [
                            _clock(e['at']),
                            escapeControlChars(str(e['ip'])),
                            if (e['test'] == true) 'your test',
                            if (e['client'] is String)
                              escapeControlChars(str(e['client'])),
                          ].join('  ·  '),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: VsText.caption.copyWith(
                            color: c.secondaryLabel,
                          ),
                        ),
                      ],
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
