import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/api_client.dart';
import '../../core/models.dart' show escapeControlChars;
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import '../machine/machine_api.dart';
import '../machine/tile_panel.dart';
import 'honeypot_alerts.dart';
import 'honeypot_api.dart';
import 'website_trap.dart';

String honeypotRoute(String id) => '/honeypot/${Uri.encodeComponent(id)}';

IconData honeypotIcon(String type) => switch (type) {
  'ssh' => Icons.terminal,
  'web' => Icons.web,
  'ftp' => Icons.folder_shared_outlined,
  'telnet' => Icons.router_outlined,
  'mysql' => Icons.storage,
  'redis' => Icons.bolt,
  _ => Icons.sensors,
};

/// What happens to someone who attacks: shared with the website trap form.
const Map<String, String> kResponses = {
  'watch': 'Just watch and record',
  'slow': 'Slow them down (5 s per try)',
  'block': 'Block them for an hour',
};

/// A labelled dropdown that fills its cell.
class ChoiceField extends StatelessWidget {
  const ChoiceField({
    super.key,
    required this.label,
    required this.value,
    required this.choices,
    required this.onChanged,
    this.help,
  });

  final String label;
  final String value;
  final Map<String, String> choices;
  final ValueChanged<String> onChanged;
  final String? help;

  @override
  Widget build(BuildContext context) {
    return DropdownButtonFormField<String>(
      initialValue: value,
      isExpanded: true,
      style: VsText.body.copyWith(color: VsColors.of(context).label),
      decoration: InputDecoration(
        labelText: label,
        helperText: help,
        helperMaxLines: 3,
        border: const OutlineInputBorder(),
      ),
      items: [
        for (final e in choices.entries)
          DropdownMenuItem(
            value: e.key,
            child: Text(e.value, overflow: TextOverflow.ellipsis),
          ),
      ],
      onChanged: (v) {
        if (v != null) onChanged(v);
      },
    );
  }
}

/// Two fields per row when there is room, one below 560 px.
class FieldGrid extends StatelessWidget {
  const FieldGrid({super.key, required this.children});

  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, box) {
        final width = box.maxWidth < 560
            ? box.maxWidth
            : (box.maxWidth - 16) / 2;
        return Wrap(
          spacing: 16,
          runSpacing: 16,
          children: [
            for (final child in children) SizedBox(width: width, child: child),
          ],
        );
      },
    );
  }
}

/// The Honeypot tab: fake services on this computer, and traps for your own website.
class HoneypotPage extends ConsumerStatefulWidget {
  const HoneypotPage({super.key});

  @override
  ConsumerState<HoneypotPage> createState() => _HoneypotPageState();
}

class _HoneypotPageState extends ConsumerState<HoneypotPage> {
  bool _website = false;
  List<Map<String, Object?>>? _items;
  List<Map<String, Object?>> _types = const [];
  Object? _error;
  Timer? _timer;

  ApiClient get _api => ref.read(apiClientProvider);

  @override
  void initState() {
    super.initState();
    _load();
    _timer = Timer.periodic(const Duration(seconds: 3), (_) => _load());
    // Using this tab is the moment to ask whether we may pop a desktop alert
    // when a honeypot is attacked. The shell clears the badge on navigation.
    askHoneypotNotifyPermission();
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final doc = await _api.honeypots();
      if (!mounted) return;
      setState(() {
        _items = asMaps(doc['items']);
        _types = asMaps(doc['types']);
        _error = null;
      });
    } catch (e) {
      if (mounted) setState(() => _error = e);
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final items = _items;
    return Scaffold(
      body: SafeArea(
        child: Align(
          alignment: Alignment.topCenter,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 900),
            child: ListView(
              padding: pagePadding(context),
              children: [
                Text('Honeypot', style: VsText.title.copyWith(color: c.label)),
                const SizedBox(height: 4),
                Text(
                  'Set up a fake login that looks real. Nobody has a reason to touch it, so whoever '
                  'does is an attacker, and you see who they are and what they tried.',
                  style: VsText.secondary.copyWith(color: c.secondaryLabel),
                ),
                const SizedBox(height: 16),
                Align(
                  alignment: Alignment.centerLeft,
                  child: SegmentedButton<bool>(
                    key: const Key('honeypot-where'),
                    showSelectedIcon: false,
                    segments: const [
                      ButtonSegment(
                        value: false,
                        icon: Icon(Icons.computer),
                        label: Text('This computer'),
                      ),
                      ButtonSegment(
                        value: true,
                        icon: Icon(Icons.language),
                        label: Text('My website or server'),
                      ),
                    ],
                    selected: {_website},
                    onSelectionChanged: (s) =>
                        setState(() => _website = s.single),
                  ),
                ),
                const SizedBox(height: 16),
                if (_website)
                  const WebsiteTrap()
                else if (items == null)
                  _error == null
                      ? const LinearProgressIndicator()
                      : ErrorCard(error: _error!, onRetry: _load)
                else ...[
                  for (final item in items) _HoneypotRow(item: item),
                  if (items.isNotEmpty) const SizedBox(height: 16),
                  if (_types.isNotEmpty) _AddHoneypot(types: _types),
                ],
                const SizedBox(height: 24),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _HoneypotRow extends StatelessWidget {
  const _HoneypotRow({required this.item});

  final Map<String, Object?> item;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final counts = asMap(item['counts']);
    final running = item['running'] == true;
    final brute = intOf(counts['brute_force']);
    final events = intOf(counts['events']);
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: TilePanel(
        padding: EdgeInsets.zero,
        child: ListTile(
          key: Key('honeypot-${str(item['id'])}'),
          onTap: () => context.go(honeypotRoute(str(item['id']))),
          leading: Icon(
            honeypotIcon(str(item['type'])),
            color: running ? c.fixText : c.tertiaryLabel,
          ),
          title: Text(
            escapeControlChars(str(item['name'])),
            style: VsText.body.copyWith(
              color: c.label,
              fontWeight: FontWeight.w600,
            ),
          ),
          subtitle: Text(
            [
              running ? 'Listening on port ${intOf(item['port'])}' : 'Stopped',
              events == 0 ? 'nobody yet' : '$events recorded',
              if (brute > 0) '$brute brute-forcing',
            ].join('  ·  '),
            style: VsText.caption.copyWith(
              color: brute > 0 ? c.criticalText : c.secondaryLabel,
            ),
          ),
          trailing: const Icon(Icons.chevron_right),
        ),
      ),
    );
  }
}

class _AddHoneypot extends ConsumerStatefulWidget {
  const _AddHoneypot({required this.types});

  final List<Map<String, Object?>> types;

  @override
  ConsumerState<_AddHoneypot> createState() => _AddHoneypotState();
}

class _AddHoneypotState extends ConsumerState<_AddHoneypot> {
  late Map<String, Object?> _type = widget.types.first;
  final _port = TextEditingController();
  final _name = TextEditingController();
  final _greeting = TextEditingController();
  final Map<String, String> _options = {};
  String _exposure = 'local';
  String _response = 'watch';
  String _alertAfter = '5';
  bool _confirmed = false;
  bool _keepPasswords = true;
  bool _autostart = false;
  bool _starting = false;
  bool _advanced = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _pick(_type);
  }

  @override
  void dispose() {
    _port.dispose();
    _name.dispose();
    _greeting.dispose();
    super.dispose();
  }

  void _pick(Map<String, Object?> type) {
    _type = type;
    _port.text = '${intOf(type['default_port'])}';
    _error = null;
    _greeting.clear();
    _options
      ..clear()
      ..addAll({
        for (final o in asMaps(type['options']))
          str(o['id']): str(o['default']),
      });
  }

  Future<void> _start() async {
    final port = int.tryParse(_port.text.trim());
    if (port == null || port < 1 || port > 65535) {
      setState(() => _error = 'Enter a port number between 1 and 65535.');
      return;
    }
    if (_exposure == 'network' && !_confirmed) {
      setState(
        () => _error = 'Tick the box to let other devices connect to it.',
      );
      return;
    }
    setState(() {
      _starting = true;
      _error = null;
    });
    try {
      final pot = await ref.read(apiClientProvider).addHoneypot({
        'type': str(_type['id']),
        'name': _name.text.trim(),
        'port': port,
        'exposure': _exposure,
        'confirm_exposed': _exposure == 'network' && _confirmed,
        'response': _response,
        'alert_after': int.parse(_alertAfter),
        'keep_passwords': _keepPasswords,
        'autostart': _autostart,
        'options': _options,
      });
      if (mounted) context.go(honeypotRoute(str(pot['id'])));
    } on ApiException catch (e) {
      if (mounted) {
        setState(
          () => _error = e.hint.isEmpty ? e.message : '${e.message} ${e.hint}',
        );
      }
    } finally {
      if (mounted) setState(() => _starting = false);
    }
  }

  Widget _option(Map<String, Object?> o) {
    final id = str(o['id']);
    final choices = asMaps(o['choices']);
    final help = str(o['help']);
    if (choices.isEmpty) {
      return TextField(
        key: Key('honeypot-option-$id'),
        controller: _greeting,
        maxLength: 120,
        onChanged: (v) => _options[id] = v,
        decoration: InputDecoration(
          labelText: str(o['label']),
          helperText: help,
          counterText: '',
          border: const OutlineInputBorder(),
        ),
      );
    }
    return ChoiceField(
      key: Key('honeypot-option-${str(_type['id'])}-$id'),
      label: str(o['label']),
      help: help.isEmpty ? null : help,
      value: _options[id]!,
      choices: {for (final x in choices) str(x['value']): str(x['label'])},
      onChanged: (v) => setState(() => _options[id] = v),
    );
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return TilePanel(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'Add a honeypot',
            style: VsText.heading.copyWith(color: c.label),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final t in widget.types)
                ChoiceChip(
                  key: Key('honeypot-type-${str(t['id'])}'),
                  selected: identical(t, _type) || t['id'] == _type['id'],
                  showCheckmark: false,
                  avatar: Icon(honeypotIcon(str(t['id'])), size: 16),
                  label: Text(str(t['label'])),
                  onSelected: (_) => setState(() => _pick(t)),
                ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            str(_type['summary']),
            style: VsText.body.copyWith(color: c.label),
          ),
          const SizedBox(height: 16),
          FieldGrid(
            children: [
              for (final o in asMaps(_type['options'])) _option(o),
              TextField(
                key: const Key('honeypot-port'),
                controller: _port,
                keyboardType: TextInputType.number,
                inputFormatters: [
                  FilteringTextInputFormatter.digitsOnly,
                  LengthLimitingTextInputFormatter(5),
                ],
                decoration: const InputDecoration(
                  labelText: 'Port',
                  border: OutlineInputBorder(),
                ),
              ),
              ChoiceField(
                key: const Key('honeypot-exposure'),
                label: 'Who can reach it',
                value: _exposure,
                choices: const {
                  'local': 'Only this computer (for trying it out)',
                  'network': 'Other devices too (catches real attackers)',
                },
                onChanged: (v) => setState(() {
                  _exposure = v;
                  _error = null;
                }),
              ),
            ],
          ),
          const SizedBox(height: 8),
          InkWell(
            key: const Key('honeypot-advanced-toggle'),
            onTap: () => setState(() => _advanced = !_advanced),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: Row(
                children: [
                  Icon(
                    _advanced ? Icons.expand_less : Icons.expand_more,
                    size: 20,
                    color: c.secondaryLabel,
                  ),
                  const SizedBox(width: 6),
                  Text(
                    'More options',
                    style: VsText.body.copyWith(color: c.label),
                  ),
                ],
              ),
            ),
          ),
          if (_advanced) ...[
            const SizedBox(height: 8),
            FieldGrid(
              children: [
                ChoiceField(
                  key: const Key('honeypot-response'),
                  label: 'When someone attacks',
                  value: _response,
                  choices: kResponses,
                  onChanged: (v) => setState(() => _response = v),
                ),
                ChoiceField(
                  key: const Key('honeypot-alert'),
                  label: 'Call it brute force after',
                  value: _alertAfter,
                  choices: const {
                    '3': '3 tries in a minute',
                    '5': '5 tries in a minute',
                    '10': '10 tries in a minute',
                    '30': '30 tries in a minute',
                  },
                  onChanged: (v) => setState(() => _alertAfter = v),
                ),
                TextField(
                  key: const Key('honeypot-name'),
                  controller: _name,
                  maxLength: 60,
                  decoration: const InputDecoration(
                    labelText: 'Name (optional)',
                    counterText: '',
                    border: OutlineInputBorder(),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('honeypot-passwords'),
              contentPadding: EdgeInsets.zero,
              value: _keepPasswords,
              onChanged: (v) => setState(() => _keepPasswords = v),
              title: const Text('Save the passwords they try'),
              subtitle: const Text('Stays on this computer.'),
            ),
            SwitchListTile(
              key: const Key('honeypot-autostart'),
              contentPadding: EdgeInsets.zero,
              value: _autostart,
              onChanged: (v) => setState(() => _autostart = v),
              title: const Text('Start it whenever VibeScan opens'),
            ),
          ],
          if (_exposure == 'network')
            CheckboxListTile(
              key: const Key('honeypot-confirm'),
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              value: _confirmed,
              onChanged: (v) => setState(() {
                _confirmed = v ?? false;
                _error = null;
              }),
              title: const Text(
                'This is my network and I want other devices to reach this honeypot',
              ),
              subtitle: const Text(
                'Windows may ask to allow it through the firewall. To catch attackers from the '
                'internet, your router has to forward this port here too.',
              ),
            ),
          if (_error != null) ...[
            const SizedBox(height: 4),
            Text(
              _error!,
              style: VsText.secondary.copyWith(color: c.criticalText),
            ),
          ],
          const SizedBox(height: 12),
          FilledButton.icon(
            key: const Key('honeypot-start'),
            onPressed: _starting ? null : _start,
            icon: const Icon(Icons.play_arrow),
            label: const Text('Start honeypot'),
          ),
        ],
      ),
    );
  }
}

/// A rounded status label.
class StatusPill extends StatelessWidget {
  const StatusPill({
    super.key,
    required this.text,
    required this.color,
    required this.background,
  });

  final String text;
  final Color color;
  final Color background;

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: BoxDecoration(
        color: background,
        borderRadius: BorderRadius.circular(VsShapes.pillRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
        child: Text(
          text,
          style: VsText.caption.copyWith(
            color: color,
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
    );
  }
}
