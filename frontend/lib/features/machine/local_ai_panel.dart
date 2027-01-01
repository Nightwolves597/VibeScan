import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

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
  const LocalAiPanel({super.key});

  @override
  ConsumerState<LocalAiPanel> createState() => _LocalAiPanelState();
}

class _LocalAiPanelState extends ConsumerState<LocalAiPanel> {
  Map<String, Object?>? _doc;
  bool _loading = true;
  bool _failed = false;
  final Set<String> _open = {};

  @override
  void initState() {
    super.initState();
    _search();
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
            'Ollama, LM Studio, Jan, GPT4All and others, plus models you already downloaded.',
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
        ],
      ),
    );
  }
}

class _Item extends StatelessWidget {
  const _Item({required this.item, required this.open, required this.onToggle});

  final Map<String, Object?> item;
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
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 2),
              child: Row(
                children: [
                  Icon(
                    Icons.view_in_ar_outlined,
                    size: 14,
                    color: c.secondaryLabel,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      str(m['name']),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: VsText.caption.copyWith(color: c.label),
                    ),
                  ),
                  if (intOf(m['size_bytes']) > 0) ...[
                    const SizedBox(width: 8),
                    Text(modelSize(intOf(m['size_bytes'])), style: caption),
                  ],
                ],
              ),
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
