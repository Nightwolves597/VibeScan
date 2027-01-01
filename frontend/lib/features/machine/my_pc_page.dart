import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/ai_copy.dart';
import '../../core/api_client.dart';
import '../../core/local_store.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import 'local_ai_panel.dart';
import 'machine_api.dart';
import 'pc_badge.dart';
import 'tile_panel.dart';

const String kStartupPrefKey = 'vibescan.showSpecsAtStartup';

/// Whether "My PC" opens when VibeScan starts (default yes).
bool showSpecsAtStartup() => readLocal(kStartupPrefKey) != 'no';

void setShowSpecsAtStartup(bool value) =>
    writeLocal(kStartupPrefKey, value ? 'yes' : 'no');

/// "My PC": the hardware, the local AI's state, and the model that suits this computer.
/// With [startup] it is the welcome screen and ends with a Continue button.
class MyPcPage extends ConsumerStatefulWidget {
  const MyPcPage({super.key, this.startup = false});

  final bool startup;

  @override
  ConsumerState<MyPcPage> createState() => _MyPcPageState();
}

class _MyPcPageState extends ConsumerState<MyPcPage> {
  Map<String, Object?>? _doc;
  Object? _error;
  bool _loading = true;
  bool _busy = false;
  Map<String, Object?>? _pull;
  Timer? _poll;
  bool _showAtStartup = showSpecsAtStartup();

  ApiClient get _api => ref.read(apiClientProvider);

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _poll?.cancel();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() => _loading = _doc == null);
    try {
      final doc = await _api.systemSpecs();
      if (!mounted) return;
      setState(() {
        _doc = doc;
        _error = null;
        _loading = false;
        _pull = asMap(doc['pull']);
      });
      if (str(_pull?['status']) == 'running' ||
          str(_pull?['status']) == 'starting') {
        _startPolling();
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e;
        _loading = false;
      });
    }
  }

  void _toast(String text) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  void _startPolling() {
    _poll?.cancel();
    _poll = Timer.periodic(const Duration(seconds: 1), (_) async {
      try {
        final state = await _api.pullStatus();
        if (!mounted) return;
        setState(() => _pull = state);
        final status = str(state['status']);
        if (status == 'done' || status == 'failed') {
          _poll?.cancel();
          if (status == 'done') {
            _toast('Download finished.');
            await _use(str(state['model']), quiet: true);
          } else {
            _toast('Download failed: ${str(state['error'], 'unknown error')}');
          }
          await _load();
        }
      } catch (_) {
        // The next tick tries again.
      }
    });
  }

  Future<void> _run(Future<void> Function() action) async {
    setState(() => _busy = true);
    try {
      await action();
    } on ApiException catch (e) {
      _toast(e.message);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _download(String model) => _run(() async {
    final state = await _api.pullModel(model);
    setState(() => _pull = state);
    _startPolling();
  });

  /// Use [model] from [server], or from VibeScan's own Ollama when that is null.
  Future<void> _use(String model, {String? server, bool quiet = false}) =>
      _run(() async {
        await _api.patchSettings({'ai_server': server, 'model_tag': model});
        try {
          await _api.requestJson('POST', '/api/ai/calibrate');
        } on ApiException {
          // Calibration also runs on its own before the next AI pass.
        }
        if (!quiet) _toast('VibeScan now uses $model.');
        ref.invalidate(settingsProvider);
        await _load();
      });

  Future<void> _gpu(bool on) => _run(() async {
    await _api.patchSettings({'ai_force_cpu': !on});
    _toast(
      on ? 'The AI now runs on your GPU.' : 'The AI now runs on your CPU.',
    );
    ref.invalidate(settingsProvider);
    await _load();
  });

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final doc = _doc;
    return Scaffold(
      body: SafeArea(
        child: Align(
          alignment: Alignment.topCenter,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 980),
            child: RefreshIndicator(
              onRefresh: _load,
              child: ListView(
                padding: pagePadding(context),
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          widget.startup ? 'Welcome to VibeScan' : 'Your PC',
                          style: VsText.title.copyWith(color: c.label),
                        ),
                      ),
                      IconButton(
                        tooltip: 'Refresh',
                        onPressed: _busy ? null : _load,
                        icon: const Icon(Icons.refresh),
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'What this computer has, and the local AI that suits it best.',
                    style: VsText.secondary.copyWith(color: c.secondaryLabel),
                  ),
                  const SizedBox(height: 16),
                  if (_loading)
                    const Padding(
                      padding: EdgeInsets.all(48),
                      child: Center(child: CircularProgressIndicator()),
                    )
                  else if (_error != null && doc == null)
                    ErrorCard(
                      error: _error!,
                      onRetry: _load,
                      title: 'Could not read your PC',
                    )
                  else if (doc != null) ...[
                    _Recommendation(
                      rec: asMap(doc['recommendation']),
                      ai: asMap(doc['ai']),
                      pull: _pull,
                      busy: _busy,
                      onDownload: _download,
                      onUse: _use,
                      onGpu: _gpu,
                    ),
                    const SizedBox(height: 16),
                    _SpecsGrid(
                      specs: asMap(doc['specs']),
                      ai: asMap(doc['ai']),
                    ),
                    const SizedBox(height: 16),
                    LocalAiPanel(
                      activeModel: asMap(doc['ai'])['active_model'] as String?,
                      activeServer: asMap(doc['ai'])['server'] as String?,
                      busy: _busy,
                      onUse: (model, server) => _use(model, server: server),
                    ),
                    const SizedBox(height: 16),
                    _Models(
                      rec: asMap(doc['recommendation']),
                      pull: _pull,
                      busy: _busy,
                      onDownload: _download,
                      onUse: _use,
                    ),
                    const SizedBox(height: 16),
                    _Generic(
                      rows: asMaps(asMap(doc['recommendation'])['generic']),
                    ),
                  ],
                  const SizedBox(height: 16),
                  TilePanel(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 4,
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          child: CheckboxListTile(
                            key: const Key('startup-toggle'),
                            contentPadding: const EdgeInsets.symmetric(
                              horizontal: 8,
                            ),
                            controlAffinity: ListTileControlAffinity.leading,
                            value: _showAtStartup,
                            onChanged: (v) {
                              setShowSpecsAtStartup(v ?? true);
                              setState(() => _showAtStartup = v ?? true);
                            },
                            title: Text(
                              'Show this when VibeScan starts',
                              style: VsText.body.copyWith(color: c.label),
                            ),
                          ),
                        ),
                        if (widget.startup)
                          Padding(
                            padding: const EdgeInsets.only(right: 8),
                            child: FilledButton.icon(
                              key: const Key('startup-continue'),
                              onPressed: () => context.go('/'),
                              icon: const Icon(Icons.arrow_forward),
                              label: const Text('Continue'),
                            ),
                          ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 24),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

bool _pulling(Map<String, Object?>? pull) =>
    const {'running', 'starting'}.contains(str(pull?['status']));

String _gb(Object? v) {
  final d = dbl(v);
  if (d == null) return 'unknown';
  return d >= 10 ? '${d.round()} GB' : '${d.toStringAsFixed(1)} GB';
}

class _Recommendation extends StatelessWidget {
  const _Recommendation({
    required this.rec,
    required this.ai,
    required this.pull,
    required this.busy,
    required this.onDownload,
    required this.onUse,
    required this.onGpu,
  });

  final Map<String, Object?> rec;
  final Map<String, Object?> ai;
  final Map<String, Object?>? pull;
  final bool busy;
  final void Function(String) onDownload;
  final void Function(String) onUse;
  final void Function(bool) onGpu;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final server = ai['server'] is String;
    final active = str(ai['active_model']);
    final own = asMaps(rec['models']).any((m) => m['active'] == true);
    if (server || (active.isNotEmpty && !own)) {
      return _OtherAi(ai: ai, suggestion: str(rec['label']), pull: pull);
    }
    final ready = rec['ready'] == true;
    final onGpuText = str(rec['run_on']) == 'gpu'
        ? 'on your graphics card (GPU)'
        : 'on your processor (CPU)';
    final ollamaUp = ai['ollama_running'] == true;
    final ollamaOk = ai['ollama_ok'] == true;
    final pulling = _pulling(pull);
    return VsPanel(
      key: const Key('recommendation'),
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 44,
                height: 44,
                decoration: BoxDecoration(
                  color: c.tint.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(VsShapes.innerRadius),
                ),
                child: Icon(Icons.auto_awesome, color: c.tintText),
              ),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'BEST AI FOR THIS PC',
                      style: VsText.groupLabel.copyWith(
                        color: c.secondaryLabel,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '${str(rec['label'])} $onGpuText',
                      style: VsText.heading.copyWith(color: c.label),
                    ),
                  ],
                ),
              ),
              PcBadge(
                text: ready ? 'Set up' : 'Not set up yet',
                color: ready ? c.fixText : c.amberText,
                background: ready ? c.fixBackground : c.amberBackground,
                icon: ready ? Icons.check_circle : Icons.info_outline,
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(str(rec['reason']), style: VsText.body.copyWith(color: c.label)),
          if (!ollamaUp || !ollamaOk) ...[
            const SizedBox(height: 12),
            _Notice(
              text: !ollamaUp
                  ? 'The local AI (Ollama) is not running, so AI explanations are off. Start Ollama, then refresh.'
                  : 'Ollama ${str(ai['ollama_version'])} is too old (VibeScan needs ${str(ai['min_version'])} or newer). '
                        'Update it from ollama.com/download.',
            ),
          ],
          if (pulling) ...[
            const SizedBox(height: 16),
            _PullProgress(pull: pull!),
          ],
          if (!pulling && asMaps(rec['actions']).isNotEmpty && ollamaUp) ...[
            const SizedBox(height: 16),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                for (final a in asMaps(rec['actions']))
                  switch (str(a['kind'])) {
                    'pull' => FilledButton.icon(
                      key: const Key('action-pull'),
                      onPressed: busy
                          ? null
                          : () => onDownload(str(a['model'])),
                      icon: const Icon(Icons.download),
                      label: Text(str(a['label'])),
                    ),
                    'use' => OutlinedButton.icon(
                      key: const Key('action-use'),
                      onPressed:
                          busy ||
                              !asMaps(rec['models']).any(
                                (m) =>
                                    m['tag'] == a['model'] &&
                                    m['installed'] == true,
                              )
                          ? null
                          : () => onUse(str(a['model'])),
                      icon: const Icon(Icons.check),
                      label: Text(str(a['label'])),
                    ),
                    'gpu_on' => OutlinedButton.icon(
                      key: const Key('action-gpu'),
                      onPressed: busy ? null : () => onGpu(true),
                      icon: const Icon(Icons.bolt),
                      label: Text(str(a['label'])),
                    ),
                    _ => const SizedBox.shrink(),
                  },
              ],
            ),
          ],
        ],
      ),
    );
  }
}

/// The top card when the person picked an AI that is not one of VibeScan's own.
class _OtherAi extends StatelessWidget {
  const _OtherAi({required this.ai, required this.suggestion, this.pull});

  final Map<String, Object?> ai;
  final String suggestion;
  final Map<String, Object?>? pull;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final ready = ai['ready'] == true;
    final app = str(ai['server_name'], 'Ollama');
    final model = str(ai['active_model']);
    return VsPanel(
      key: const Key('other-ai'),
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 44,
                height: 44,
                decoration: BoxDecoration(
                  color: c.tint.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(VsShapes.innerRadius),
                ),
                child: Icon(Icons.auto_awesome, color: c.tintText),
              ),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'YOUR AI',
                      style: VsText.groupLabel.copyWith(
                        color: c.secondaryLabel,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      model.isEmpty ? app : '$model in $app',
                      style: VsText.heading.copyWith(color: c.label),
                    ),
                  ],
                ),
              ),
              PcBadge(
                text: ready ? 'In use' : 'Not answering',
                color: ready ? c.fixText : c.amberText,
                background: ready ? c.fixBackground : c.amberBackground,
                icon: ready ? Icons.check_circle : Icons.info_outline,
              ),
            ],
          ),
          const SizedBox(height: 12),
          if (ready)
            Text(
              'This AI explains your findings. Your code stays on this PC.',
              style: VsText.body.copyWith(color: c.label),
            )
          else
            _Notice(
              text: aiReasonCopy(
                str(ai['reason'], 'server_unreachable'),
                version: str(ai['ollama_version'], 'unknown'),
              ),
            ),
          const SizedBox(height: 8),
          Text(
            'Small or older models give weaker explanations. Our pick for this PC is $suggestion.',
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
          if (_pulling(pull)) ...[
            const SizedBox(height: 16),
            _PullProgress(pull: pull!),
          ],
        ],
      ),
    );
  }
}

class _PullProgress extends StatelessWidget {
  const _PullProgress({required this.pull});

  final Map<String, Object?> pull;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final pct = dbl(pull['percent']);
    final done = intOf(pull['completed']);
    final total = intOf(pull['total']);
    String mb(int b) => '${(b / 1048576).toStringAsFixed(0)} MB';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          'Downloading ${str(pull['model'])}'
          '${total > 0 ? '  ${mb(done)} of ${mb(total)}' : ''}',
          style: VsText.secondary.copyWith(color: c.label),
        ),
        const SizedBox(height: 8),
        ClipRRect(
          borderRadius: BorderRadius.circular(4),
          child: LinearProgressIndicator(
            value: pct == null ? null : pct / 100,
            minHeight: 8,
          ),
        ),
        const SizedBox(height: 4),
        Text(
          'You can keep using VibeScan while it downloads.',
          style: VsText.caption.copyWith(color: c.secondaryLabel),
        ),
      ],
    );
  }
}

class _SpecsGrid extends StatelessWidget {
  const _SpecsGrid({required this.specs, required this.ai});

  final Map<String, Object?> specs;
  final Map<String, Object?> ai;

  @override
  Widget build(BuildContext context) {
    final gpus = asMaps(specs['gpus']);
    final ghz = dbl(specs['cpu_ghz']);
    final tiles = <_SpecTile>[
      _SpecTile(
        icon: Icons.memory,
        title: 'Processor',
        value: str(specs['cpu'], 'Unknown'),
        detail:
            '${intOf(specs['cores_physical'])} cores, ${intOf(specs['cores_logical'])} threads'
            '${ghz != null ? ', up to ${ghz.toStringAsFixed(1)} GHz' : ''}',
      ),
      _SpecTile(
        icon: Icons.storage_rounded,
        title: 'Memory (RAM)',
        value: _gb(specs['ram_total_gb']),
        detail: '${_gb(specs['ram_free_gb'])} free right now',
      ),
      if (gpus.isEmpty)
        const _SpecTile(
          icon: Icons.videogame_asset_outlined,
          title: 'Graphics',
          value: 'No dedicated GPU found',
          detail: 'The AI runs on the processor',
        )
      else
        for (final g in gpus)
          _SpecTile(
            icon: Icons.videogame_asset_outlined,
            title: 'Graphics',
            value: str(g['name']),
            detail: [
              if (dbl(g['vram_gb']) != null)
                '${_gb(g['vram_gb'])} video memory',
              g['usable_for_ai'] == true
                  ? 'Can run the AI'
                  : 'Not used for the AI',
            ].join(', '),
          ),
      _SpecTile(
        icon: Icons.sd_storage_outlined,
        title: 'Free disk space',
        value: _gb(specs['disk_free_gb']),
        detail: 'Where VibeScan keeps its data',
      ),
      _SpecTile(
        icon: Icons.desktop_windows_outlined,
        title: 'System',
        value: str(specs['os']),
        detail: '',
      ),
      _SpecTile(
        icon: Icons.psychology_outlined,
        title: 'Local AI',
        value: ai['server'] is String
            ? str(ai['server_name'])
            : ai['ollama_running'] == true
            ? 'Ollama ${str(ai['ollama_version'])}'
            : 'Ollama not running',
        detail: ai['server'] is String
            ? str(ai['active_model'], 'Not answering')
            : ai['active_model'] is String
            ? '${str(ai['active_model'])} on the ${ai['force_cpu'] == true ? 'CPU' : 'GPU'}'
            : ai['ollama_running'] == true
            ? 'No model installed yet'
            : 'Start Ollama to use its models',
      ),
    ];
    return LayoutBuilder(
      builder: (context, box) {
        final cols = box.maxWidth >= 760 ? 3 : (box.maxWidth >= 480 ? 2 : 1);
        final w = (box.maxWidth - (cols - 1) * 12) / cols;
        return Wrap(
          spacing: 12,
          runSpacing: 12,
          children: [for (final t in tiles) SizedBox(width: w, child: t)],
        );
      },
    );
  }
}

class _SpecTile extends StatelessWidget {
  const _SpecTile({
    required this.icon,
    required this.title,
    required this.value,
    required this.detail,
  });

  final IconData icon;
  final String title;
  final String value;
  final String detail;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return VsPanel(
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 92),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(icon, color: c.tintText, size: 22),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title.toUpperCase(),
                    style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    value,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: VsText.body.copyWith(
                      color: c.label,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  if (detail.isNotEmpty) ...[
                    const SizedBox(height: 2),
                    Text(
                      detail,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: VsText.caption.copyWith(color: c.secondaryLabel),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _Models extends StatelessWidget {
  const _Models({
    required this.rec,
    required this.pull,
    required this.busy,
    required this.onDownload,
    required this.onUse,
  });

  final Map<String, Object?> rec;
  final Map<String, Object?>? pull;
  final bool busy;
  final void Function(String) onDownload;
  final void Function(String) onUse;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final pulling = _pulling(pull);
    return VsPanel(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            "VibeScan's AI models",
            style: VsText.heading.copyWith(color: c.label),
          ),
          const SizedBox(height: 4),
          Text(
            'No AI yet, or not sure which? VibeScan is tuned for these two coding models.',
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
          const SizedBox(height: 12),
          for (final m in asMaps(rec['models'])) ...[
            Divider(height: 1, color: c.separator),
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 12),
              child: Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Wrap(
                          spacing: 8,
                          runSpacing: 4,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Text(
                              str(m['label']),
                              style: VsText.body.copyWith(
                                color: c.label,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            if (m['recommended'] == true)
                              PcBadge(
                                text: 'Best fit',
                                color: c.tintText,
                                background: c.tint.withValues(alpha: 0.12),
                              ),
                            if (m['active'] == true)
                              PcBadge(
                                text: 'In use',
                                color: c.fixText,
                                background: c.fixBackground,
                              ),
                            if (m['installed'] == true && m['active'] != true)
                              PcBadge(
                                text: 'Downloaded',
                                color: c.secondaryLabel,
                                background: c.separator,
                              ),
                          ],
                        ),
                        const SizedBox(height: 4),
                        Text(
                          '${str(m['quality'])}  Download ${dbl(m['download_gb'])?.toStringAsFixed(1)} GB. ${str(m['fit'])}.',
                          style: VsText.caption.copyWith(
                            color: m['fits'] == true
                                ? c.secondaryLabel
                                : c.criticalText,
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 12),
                  if (m['installed'] != true)
                    OutlinedButton(
                      onPressed: busy || pulling || m['fits'] != true
                          ? null
                          : () => onDownload(str(m['tag'])),
                      child: const Text('Download'),
                    )
                  else if (m['active'] != true)
                    OutlinedButton(
                      onPressed: busy ? null : () => onUse(str(m['tag'])),
                      child: const Text('Use'),
                    ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _Generic extends StatelessWidget {
  const _Generic({required this.rows});

  final List<Map<String, Object?>> rows;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    Color dot(String level) => switch (level) {
      'great' => c.fixText,
      'ok' => c.tintText,
      'slow' => c.amberText,
      _ => c.criticalText,
    };
    return VsPanel(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'What size of AI can this PC run?',
            style: VsText.heading.copyWith(color: c.label),
          ),
          const SizedBox(height: 4),
          Text(
            'For any local model in Ollama (4-bit), not just VibeScan\'s. Bigger is smarter but needs more memory.',
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
          const SizedBox(height: 12),
          for (final r in rows)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 6),
              child: Row(
                children: [
                  SizedBox(
                    width: 64,
                    child: Text(
                      str(r['size']),
                      style: VsText.body.copyWith(
                        color: c.label,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                  SizedBox(
                    width: 96,
                    child: Text(
                      '~${_gb(r['needs_gb'])}',
                      style: VsText.caption.copyWith(color: c.secondaryLabel),
                    ),
                  ),
                  Icon(Icons.circle, size: 10, color: dot(str(r['level']))),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      str(r['verdict']),
                      style: VsText.body.copyWith(color: c.label),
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

class _Notice extends StatelessWidget {
  const _Notice({required this.text});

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
            Icon(Icons.warning_amber_rounded, size: 18, color: c.amberText),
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
