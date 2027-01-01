import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api_client.dart';
import '../../core/providers.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../machine/machine_api.dart';
import '../machine/tile_panel.dart';
import 'honeypot_api.dart';
import 'honeypot_page.dart' show ChoiceField, FieldGrid, kResponses;

const Map<String, String> _targets = {
  'express': 'Express (Node.js)',
  'nextjs': 'Next.js',
  'flask': 'Flask',
  'fastapi': 'FastAPI',
  'django': 'Django',
  'php': 'PHP',
  'ssh': 'My server: fake SSH login (brute force)',
};

const Map<String, (String, String)> _traps = {
  'login': ('Fake admin login', 'Catches bots that look for an admin page.'),
  'files': (
    'Fake leaked files',
    'Catches bots hunting for .env, .git and backups.',
  ),
  'form': (
    'Hidden form field',
    'Catches spam bots that fill in your contact or sign-up form.',
  ),
};

/// Pick a framework and traps, get code to paste into your own website.
class WebsiteTrap extends ConsumerStatefulWidget {
  const WebsiteTrap({super.key});

  @override
  ConsumerState<WebsiteTrap> createState() => _WebsiteTrapState();
}

class _WebsiteTrapState extends ConsumerState<WebsiteTrap> {
  String _target = 'express';
  final Set<String> _chosen = {..._traps.keys};
  String _response = 'watch';
  String _visitor = 'direct';
  String _sshPort = '2222';
  bool _busy = false;
  String? _error;
  Map<String, Object?>? _result;

  bool get _ssh => _target == 'ssh';

  /// Old code no longer matches the form once something changes.
  void _change(VoidCallback fn) => setState(() {
    fn();
    _result = null;
    _error = null;
  });

  Future<void> _build() async {
    if (!_ssh && _chosen.isEmpty) {
      setState(() => _error = 'Pick at least one trap.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    final asked = {
      'target': _target,
      'traps': _ssh ? const <String>[] : _chosen.toList(),
      'response': _response,
      'visitor': _visitor,
      'ssh_port': int.parse(_sshPort),
    };
    try {
      final result = await ref.read(apiClientProvider).websiteCode(asked);
      if (mounted) setState(() => _result = result);
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = '${e.message} ${e.hint}'.trim());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final result = _result;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TilePanel(
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Add a trap to my website',
                style: VsText.heading.copyWith(color: c.label),
              ),
              const SizedBox(height: 4),
              Text(
                'VibeScan writes the code, you paste it into your site. Real visitors never see it.',
                style: VsText.secondary.copyWith(color: c.secondaryLabel),
              ),
              const SizedBox(height: 16),
              FieldGrid(
                children: [
                  ChoiceField(
                    key: const Key('trap-target'),
                    label: 'My website uses',
                    value: _target,
                    choices: _targets,
                    onChanged: (v) => _change(() {
                      _target = v;
                      if (!_ssh && _response == 'slow') _response = 'watch';
                    }),
                  ),
                  ChoiceField(
                    // Its choices depend on the target.
                    key: Key('trap-response-$_ssh'),
                    label: 'When someone attacks',
                    value: _response,
                    choices: {
                      for (final e in kResponses.entries)
                        if (_ssh || e.key != 'slow') e.key: e.value,
                    },
                    onChanged: (v) => _change(() => _response = v),
                  ),
                  if (_ssh)
                    ChoiceField(
                      key: const Key('trap-ssh-port'),
                      label: 'Port on the server',
                      value: _sshPort,
                      choices: const {
                        '2222': '2222 (safe, next to your real SSH)',
                        '22': '22 (only if you moved your real SSH)',
                      },
                      onChanged: (v) => _change(() => _sshPort = v),
                    )
                  else
                    ChoiceField(
                      key: const Key('trap-visitor'),
                      label: 'How visitors reach my site',
                      value: _visitor,
                      choices: const {
                        'direct': 'Straight to my server',
                        'cloudflare': 'Through Cloudflare',
                        'proxy': 'Through Vercel, Render, Nginx or similar',
                      },
                      onChanged: (v) => _change(() => _visitor = v),
                    ),
                ],
              ),
              if (!_ssh) ...[
                const SizedBox(height: 8),
                for (final e in _traps.entries)
                  CheckboxListTile(
                    key: Key('trap-${e.key}'),
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    value: _chosen.contains(e.key),
                    onChanged: (v) => _change(
                      () => v == true
                          ? _chosen.add(e.key)
                          : _chosen.remove(e.key),
                    ),
                    title: Text(e.value.$1),
                    subtitle: Text(e.value.$2),
                  ),
              ],
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(
                  _error!,
                  style: VsText.secondary.copyWith(color: c.criticalText),
                ),
              ],
              const SizedBox(height: 12),
              FilledButton.icon(
                key: const Key('trap-build'),
                onPressed: _busy ? null : _build,
                icon: const Icon(Icons.code),
                label: const Text('Get the code'),
              ),
            ],
          ),
        ),
        if (result != null) ...[
          const SizedBox(height: 16),
          for (final (i, f) in asMaps(result['files']).indexed)
            _CodeCard(step: i + 1, file: f),
          TilePanel(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Good to know',
                  style: VsText.heading.copyWith(color: c.label),
                ),
                for (final n
                    in (result['notes'] as List?)?.whereType<String>() ??
                        const <String>[])
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Text(n, style: VsText.body.copyWith(color: c.label)),
                  ),
              ],
            ),
          ),
        ],
      ],
    );
  }
}

class _CodeCard extends StatelessWidget {
  const _CodeCard({required this.step, required this.file});

  final int step;
  final Map<String, Object?> file;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final code = str(file['code']);
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: TilePanel(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '$step. ${str(file['name'])}',
                        style: VsText.body.copyWith(
                          color: c.label,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      Text(
                        str(file['where']),
                        style: VsText.caption.copyWith(color: c.secondaryLabel),
                      ),
                    ],
                  ),
                ),
                TextButton.icon(
                  key: Key('trap-copy-$step'),
                  onPressed: () async {
                    await Clipboard.setData(ClipboardData(text: code));
                    if (context.mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(content: Text('Copied ${str(file['name'])}')),
                      );
                    }
                  },
                  icon: const Icon(Icons.copy, size: 16),
                  label: const Text('Copy'),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Container(
              constraints: const BoxConstraints(maxHeight: 320),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: c.codeBackground,
                borderRadius: BorderRadius.circular(VsShapes.innerRadius),
              ),
              child: SingleChildScrollView(
                child: SelectableText(
                  code.trimRight(),
                  style: TextStyle(
                    fontFamily: 'JetBrainsMono',
                    fontSize: 12,
                    color: c.codeText,
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
