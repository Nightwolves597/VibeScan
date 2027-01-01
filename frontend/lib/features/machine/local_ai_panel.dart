import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api_client.dart';
import '../../core/providers.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_text.dart';
import 'machine_api.dart';
import 'pc_badge.dart';

const int _kModelsShown = 4;

String modelSize(int bytes) => bytes >= 1e9
    ? '${(bytes / 1e9).toStringAsFixed(1)} GB'
    : '${(bytes / 1e6).round()} MB';

/// "Local AI on this PC": every AI app, server and model that was here already.
/// It loads by itself, so a slow disk never holds up the rest of the page.
class LocalAiPanel extends ConsumerStatefulWidget {
  const LocalAiPanel({
    super.key,
    required this.activeModel,
    required this.activeServer,
    required this.busy,
    required this.onUse,
  });

  /// What VibeScan uses now; a null server is its own Ollama.
  final String? activeModel;
  final String? activeServer;
  final bool busy;
  final void Function(String model, String? server) onUse;

  @override
  ConsumerState<LocalAiPanel> createState() => _LocalAiPanelState();
}

class _LocalAiPanelState extends ConsumerState<LocalAiPanel> {
  Map<String, Object?>? _doc;
  bool _loading = true;
  bool _failed = false;
  final Set<String> _open = {};
  final _address = TextEditingController();
  Map<String, Object?>? _other;
  String? _otherError;
  bool _checking = false;

  @override
  void initState() {
    super.initState();
    _search();
  }

  @override
  void dispose() {
    _address.dispose();
    super.dispose();
  }

  Future<void> _check() async {
    final address = _address.text.trim();
    if (_checking || address.isEmpty) return;
    setState(() => _checking = true);
    Map<String, Object?>? found;
    String? error;
    try {
      found = await ref.read(apiClientProvider).checkAiServer(address);
      if (asMaps(found['models']).isEmpty) {
        error = 'It answered, but it has no model loaded. Load one, then try again.';
      }
    } on ApiException catch (e) {
      error = [e.message, e.hint].join(' ');
    } catch (_) {
      error = 'The check did not finish. Try again.';
    }
    if (!mounted) return;
    setState(() {
      _other = found;
      _otherError = error;
      _checking = false;
    });
  }

  Widget _useControl(String model, String? server) {
    final c = VsColors.of(context);
    if (model == widget.activeModel && server == widget.activeServer) {
      return PcBadge(
        text: 'In use',
        color: c.fixText,
        background: c.fixBackground,
      );
    }
    return OutlinedButton(
      key: Key('use-${server ?? 'ollama'}-$model'),
      onPressed: widget.busy ? null : () => widget.onUse(model, server),
      child: Text('Use', semanticsLabel: 'Use $model'),
    );
  }

  List<Widget> _otherServer(VsColors c) {
    final server = str(_other?['server']);
    return [
      Divider(height: 1, color: c.separator),
      const SizedBox(height: 12),
      Text(
        'Use another local AI',
        style: VsText.body.copyWith(
          color: c.label,
          fontWeight: FontWeight.w600,
        ),
      ),
      const SizedBox(height: 4),
      Text(
        'Any app on this PC with an OpenAI-style local server works. Type the address it shows.',
        style: VsText.secondary.copyWith(color: c.secondaryLabel),
      ),
      const SizedBox(height: 8),
      Row(
        children: [
          Expanded(
            child: TextField(
              key: const Key('ai-address'),
              controller: _address,
              autocorrect: false,
              decoration: const InputDecoration(
                hintText: 'http://127.0.0.1:1234',
              ),
              onSubmitted: (_) => _check(),
            ),
          ),
          const SizedBox(width: 8),
          OutlinedButton(
            key: const Key('ai-address-check'),
            onPressed: _checking ? null : _check,
            child: Text(_checking ? 'Checking...' : 'Check'),
          ),
        ],
      ),
      if (_otherError != null) ...[
        const SizedBox(height: 8),
        Text(
          _otherError!,
          style: VsText.secondary.copyWith(color: c.criticalText),
        ),
      ] else if (_other != null) ...[
        const SizedBox(height: 8),
        Text(
          '${str(_other!['name'])} at $server. VibeScan will send it your code.',
          style: VsText.secondary.copyWith(color: c.secondaryLabel),
        ),
        for (final m in asMaps(_other!['models']))
          _ModelRow(model: m, trailing: _useControl(str(m['name']), server)),
      ],
    ];
  }

  Future<void> _search({bool refresh = false}) async {
    if (refresh) setState(() => _loading = true);
    try {
      final doc = await ref.read(apiClientProvider).localAi(refresh: refresh);
      if (!mounted) return;
      setState(() {
        _doc = doc;
        _failed = false;
        _loading = false;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() {
        _failed = true;
        _loading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final items = asMaps(_doc?['items']);
    final secondary = VsText.secondary.copyWith(color: c.secondaryLabel);
    return VsPanel(
      key: const Key('local-ai'),
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  'Local AI already on this PC',
                  style: VsText.heading.copyWith(color: c.label),
                ),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                key: const Key('local-ai-search'),
                onPressed: _loading ? null : () => _search(refresh: true),
                icon: const Icon(Icons.search),
                label: const Text('Search again'),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            'VibeScan can use any AI that runs on this PC. Pick a model to explain your findings.',
            style: secondary,
          ),
          const SizedBox(height: 12),
          if (_loading) ...[
            const LinearProgressIndicator(),
            const SizedBox(height: 8),
            Text('Searching this PC...', style: secondary),
          ] else if (_failed)
            Text(
              'The search did not finish. Press Search again to retry.',
              style: VsText.body.copyWith(color: c.criticalText),
            )
          else if (items.isEmpty)
            Text(
              'No local AI was found in the usual places.',
              style: VsText.body.copyWith(color: c.label),
            )
          else
            for (final item in items) ...[
              Divider(height: 1, color: c.separator),
              _Item(
                item: item,
                useControl: (model) => _useControl(
                  model,
                  item['server'] is String ? str(item['server']) : null,
                ),
                open: _open.contains(str(item['id'])),
                onToggle: () => setState(() {
                  final id = str(item['id']);
                  _open.contains(id) ? _open.remove(id) : _open.add(id);
                }),
              ),
            ],
          if (!_loading && !_failed && _doc?['complete'] == false) ...[
            const SizedBox(height: 8),
            Text(
              'There were too many files to check them all, so some models may be missing.',
              style: VsText.caption.copyWith(color: c.secondaryLabel),
            ),
          ],
          if (!_loading) ..._otherServer(c),
        ],
      ),
    );
  }
}

class _ModelRow extends StatelessWidget {
  const _ModelRow({required this.model, this.trailing});

  final Map<String, Object?> model;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final size = intOf(model['size_bytes']);
    return Padding(
      padding: EdgeInsets.symmetric(vertical: trailing == null ? 2 : 4),
      child: Row(
        children: [
          Icon(Icons.view_in_ar_outlined, size: 14, color: c.secondaryLabel),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              str(model['name']),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: VsText.caption.copyWith(color: c.label),
            ),
          ),
          if (size > 0) ...[
            const SizedBox(width: 8),
            Text(
              modelSize(size),
              style: VsText.caption.copyWith(color: c.secondaryLabel),
            ),
          ],
          if (trailing != null) ...[const SizedBox(width: 12), trailing!],
        ],
      ),
    );
  }
}

class _Item extends StatelessWidget {
  const _Item({
    required this.item,
    required this.open,
    required this.onToggle,
    required this.useControl,
  });

  final Map<String, Object?> item;
  final Widget Function(String model) useControl;
  final bool open;
  final VoidCallback onToggle;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final caption = VsText.caption.copyWith(color: c.secondaryLabel);
    final models = asMaps(item['models']);
    final count = intOf(item['model_count']);
    final size = intOf(item['size_bytes']);
    final running = item['running'] == true;
    final use = str(item['use']);
    final version = str(item['version']);
    final shown = open ? models : models.take(_kModelsShown).toList();
    final facts = [
      if (running && intOf(item['port']) > 0) 'Port ${intOf(item['port'])}',
      if (count > 0) '$count ${count == 1 ? 'model' : 'models'}',
      if (size > 0) modelSize(size),
      if (str(item['location']).isNotEmpty) str(item['location']),
    ];
    return Padding(
      key: Key('local-ai-${str(item['id'])}'),
      padding: const EdgeInsets.symmetric(vertical: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(
                version.isEmpty
                    ? str(item['name'])
                    : '${str(item['name'])} $version',
                style: VsText.body.copyWith(
                  color: c.label,
                  fontWeight: FontWeight.w600,
                ),
              ),
              if (running)
                PcBadge(
                  text: 'Running',
                  color: c.fixText,
                  background: c.fixBackground,
                )
              else
                PcBadge(
                  text: item['installed'] == true
                      ? 'Installed, not running'
                      : 'Files only',
                  color: c.secondaryLabel,
                  background: c.separator,
                ),
              if (use == 'ready')
                PcBadge(
                  text: 'Works with VibeScan',
                  color: c.tintText,
                  background: c.tint.withValues(alpha: 0.12),
                ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            str(item['note']),
            style: VsText.secondary.copyWith(
              color: use == 'setup' ? c.amberText : c.secondaryLabel,
            ),
          ),
          if (facts.isNotEmpty) ...[
            const SizedBox(height: 2),
            Text(facts.join('  ·  '), style: caption),
          ],
          if (shown.isNotEmpty) const SizedBox(height: 6),
          for (final m in shown)
            _ModelRow(
              model: m,
              trailing: m['usable'] == true ? useControl(str(m['name'])) : null,
            ),
          if (models.length > _kModelsShown)
            TextButton(
              onPressed: onToggle,
              child: Text(
                open ? 'Show fewer' : 'Show all ${models.length} models',
              ),
            ),
        ],
      ),
    );
  }
}
