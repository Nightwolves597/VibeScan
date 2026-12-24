/// New scan → Network (M5, spec §11.1): what to check, which checks run, the
/// ownership statement and Start. Nothing typed or ticked here is remembered
/// between scans.
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/api_client.dart';
import '../../core/models.dart' show escapeControlChars;
import '../../core/providers.dart';
import '../../core/theme/glass.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import '../scan_kinds/attestation_panel.dart';
import 'network_copy.dart';
import 'network_models.dart';
import 'network_providers.dart';

const String _hostLabel = 'IP address or name, e.g. 192.168.1.20 or nas.local';

/// The plan's never-send ports, until the policy has loaded.
const Set<int> _neverSend = {102, 502, 515, 631, 5678, 9100, 20000, 47808};

/// Extra ports one check takes at most (contract caps).
const int _maxPorts = 20;

const String _confirmCode = 'public_confirmation_required';

/// What one `POST /api/scans` gave: the new scan id, or the refusal.
typedef _Sent = ({String? id, ApiException? error});

/// The text inside the last parentheses of [message]: the address in
/// "vps.example.net is a public address (203.0.113.5)".
String _lastParenthesised(String message) {
  final open = message.lastIndexOf('(');
  final close = open < 0 ? -1 : message.indexOf(')', open);
  return close < 0 ? '' : message.substring(open + 1, close);
}

/// "192.168.1.14 · 127.0.0.1 · 9 programs listening" (spec §11.1).
String _selfSummary(NetworkSelf self) {
  final parts = <String>[];
  for (final a in self.addresses) {
    if (a.ip.isEmpty || a.ip == '127.0.0.1') continue;
    parts.add(escapeControlChars(a.ip));
  }
  parts.add('127.0.0.1');
  final n = self.listeners;
  if (self.listenersSource != null) {
    parts.add(n == 1 ? '1 program listening' : '$n programs listening');
  }
  return parts.join(' · ');
}

/// The Network form of New scan. `query['host']` pre-fills the host field
/// (and picks "Another device or server"); it never ticks the ownership box.
class NetworkScanForm extends ConsumerStatefulWidget {
  const NetworkScanForm({super.key, this.query = const {}});

  final Map<String, String> query;

  @override
  ConsumerState<NetworkScanForm> createState() => _NetworkScanFormState();
}

class _NetworkScanFormState extends ConsumerState<NetworkScanForm> {
  final TextEditingController _host = TextEditingController();
  final TextEditingController _portInput = TextEditingController();
  final List<int> _ports = <int>[];
  bool _hostMode = false;
  bool _banners = true;
  bool _http = true;
  bool _tls = true;
  bool _rateLimit = false;
  String? _portError;
  AttestationValue? _attest;
  bool _busy = false;
  Object? _error;

  @override
  void initState() {
    super.initState();
    final host = widget.query['host']?.trim() ?? '';
    _host.text = host;
    _hostMode = host.isNotEmpty;
  }

  @override
  void dispose() {
    _host.dispose();
    _portInput.dispose();
    super.dispose();
  }

  String get _hostText => _host.text.trim();

  /// The host field's syntax hint; none while it is empty.
  String? get _hostHint {
    if (_hostText.isEmpty) return null;
    return hostSyntaxHint(_hostText);
  }

  bool get _canStart {
    final attest = _attest;
    if (_busy || attest == null || !attest.owned) return false;
    if (!_hostMode) return true;
    if (_hostText.isEmpty || hostSyntaxHint(_hostText) != null) return false;
    // The panel reports a new target after the frame; compare here as well.
    final retyped = attest.retyped ?? '';
    return attest.retypeMatches && sameRetypedHost(retyped, _hostText);
  }

  Set<int> get _neverSendPorts {
    final ports = ref.watch(networkPolicyProvider).value?.neverSendPorts;
    return ports == null || ports.isEmpty ? _neverSend : ports.toSet();
  }

  void _setHostMode(bool hostMode) {
    if (hostMode == _hostMode) return;
    setState(() {
      _hostMode = hostMode;
      _error = null;
    });
  }

  String? _portProblem(int? port) {
    if (port == null || port < 1 || port > 65535) {
      return 'Type a port number from 1 to 65535';
    }
    if (_ports.contains(port)) return 'Port $port is already on the list';
    if (_ports.length >= _maxPorts) return 'Up to $_maxPorts extra ports';
    return null;
  }

  void _addPort() {
    final port = int.tryParse(_portInput.text.trim());
    final problem = _portProblem(port);
    setState(() {
      _portError = problem;
      if (problem != null || port == null) return;
      _ports.add(port);
      _portInput.clear();
    });
  }

  Map<String, Object?> get _target {
    if (!_hostMode) return const <String, Object?>{'mode': 'this_machine'};
    return <String, Object?>{'mode': 'host', 'host': _hostText};
  }

  Map<String, Object?> _body(AttestationValue attest, bool confirmedPublic) {
    final attestation = attest.toJson(confirmedPublic: confirmedPublic);
    // The R56 body always names `retyped`: null when no retype is asked.
    attestation.putIfAbsent('retyped', () => null);
    return <String, Object?>{
      'kind': 'network',
      'target': _target,
      'attestation': attestation,
      'probes': <String, Object?>{
        'banners': _banners,
        'http': _http,
        'tls': _tls,
        'rate_limit': _rateLimit,
      },
      'custom_ports': List<int>.of(_ports),
    };
  }

  Future<_Sent> _send(Map<String, Object?> body) async {
    try {
      final id = await ref.read(apiClientProvider).createKindScan(body);
      return (id: id, error: null);
    } on ApiException catch (e) {
      return (id: null, error: e);
    }
  }

  Future<void> _start() async {
    final attest = _attest;
    if (attest == null || !_canStart) return;
    final host = _hostText;
    final body = _body(attest, false);
    final confirmed = _body(attest, true);
    setState(() {
      _busy = true;
      _error = null;
    });
    var sent = await _send(body);
    final refusal = sent.error;
    if (refusal != null && refusal.code == _confirmCode && mounted) {
      // The dialog asks; no spinner turns behind it.
      setState(() => _busy = false);
      if (!await _confirmPublic(host, refusal) || !mounted) return;
      setState(() => _busy = true);
      sent = await _send(confirmed);
    }
    if (!mounted) return;
    final id = sent.id;
    if (id != null) {
      context.go('/scans/${Uri.encodeComponent(id)}');
      return;
    }
    setState(() {
      _busy = false;
      _error = sent.error;
    });
  }

  /// The public wording with `{host}` and `{ip}`; null when it cannot load.
  Future<String?> _publicTemplate() async {
    final api = ref.read(apiClientProvider);
    try {
      return (await api.attestationText('network')).publicText;
    } on ApiException {
      return null;
    }
  }

  /// The public-server dialog (spec §3.1); true when the owner confirms.
  Future<bool> _confirmPublic(String host, ApiException refusal) async {
    final template = await _publicTemplate();
    if (!mounted) return false;
    final ip = _lastParenthesised(refusal.message);
    var text = refusal.display;
    if (template != null) {
      text = template.replaceAll('{host}', host).replaceAll('{ip}', ip);
    }
    final yes = await showVsDialog<bool>(
      context,
      builder: (_) => _PublicDialog(text: text),
    );
    return yes ?? false;
  }

  void _openAllowList() {
    final query = {'add_server': _hostText};
    context.go(Uri(path: '/settings', queryParameters: query).toString());
  }

  @override
  Widget build(BuildContext context) {
    final error = _errorCard();
    final small = Theme.of(context).textTheme.bodySmall;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _heading('What to check'),
        _targets(),
        if (_hostMode) ...[const SizedBox(height: 12), _hostField()],
        const SizedBox(height: 24),
        _heading('Checks'),
        ..._checks(),
        _morePorts(),
        const SizedBox(height: 24),
        AttestationPanel(
          kind: 'network',
          retypeTarget: _hostMode ? _hostText : null,
          onChanged: (value) => setState(() => _attest = value),
        ),
        const SizedBox(height: 8),
        Text(kAntivirusNote, style: small),
        const SizedBox(height: 16),
        if (error != null) ...[error, const SizedBox(height: 16)],
        Align(alignment: Alignment.centerLeft, child: _startButton()),
      ],
    );
  }

  Widget _heading(String title) {
    final style = Theme.of(context).textTheme.titleMedium;
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Text(title, style: style),
    );
  }

  String _selfLine() {
    final self = ref.watch(networkSelfProvider);
    if (self.hasError) return 'Could not read the addresses of this computer';
    final value = self.value;
    if (value == null) return 'Looking at this computer…';
    return _selfSummary(value);
  }

  Widget _targets() {
    final self = _ChoiceCard(
      key: const Key('net-this-machine'),
      selected: !_hostMode,
      title: 'This computer',
      subtitle: _selfLine(),
      onTap: () => _setHostMode(false),
    );
    final other = _ChoiceCard(
      key: const Key('net-host-mode'),
      selected: _hostMode,
      title: 'Another device or server',
      subtitle: 'A router, NAS, printer or server you own',
      onTap: () => _setHostMode(true),
    );
    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth < 560) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [self, const SizedBox(height: 8), other],
          );
        }
        return Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(child: self),
            const SizedBox(width: 12),
            Expanded(child: other),
          ],
        );
      },
    );
  }

  Widget _hostField() {
    return TextField(
      key: const Key('net-host'),
      controller: _host,
      autocorrect: false,
      enableSuggestions: false,
      decoration: InputDecoration(labelText: _hostLabel, errorText: _hostHint),
      onChanged: (_) => setState(() => _error = null),
    );
  }

  Widget _probe({
    required String key,
    required String title,
    required String subtitle,
    required bool value,
    required ValueChanged<bool> onChanged,
  }) {
    return SwitchListTile(
      key: Key(key),
      contentPadding: EdgeInsets.zero,
      title: Text(title),
      subtitle: Text(subtitle),
      value: value,
      onChanged: (v) => setState(() => onChanged(v)),
    );
  }

  List<Widget> _checks() {
    return [
      _probe(
        key: 'net-probe-banners',
        title: 'Service greetings',
        subtitle: 'Reads what each service says about itself',
        value: _banners,
        onChanged: (v) => _banners = v,
      ),
      _probe(
        key: 'net-probe-http',
        title: 'Web pages and admin tools',
        subtitle: 'Loads a few well-known pages on web ports',
        value: _http,
        onChanged: (v) => _http = v,
      ),
      _probe(
        key: 'net-probe-tls',
        title: 'Encryption (TLS)',
        subtitle: 'Checks the encryption and certificate of secure ports',
        value: _tls,
        onChanged: (v) => _tls = v,
      ),
      _probe(
        key: 'net-probe-rate',
        title: 'Login rate-limit check',
        subtitle: kRateLimitExplain,
        value: _rateLimit,
        onChanged: (v) => _rateLimit = v,
      ),
    ];
  }

  Widget _morePorts() {
    final line = _ports.isEmpty ? 'None added' : _ports.join(', ');
    return ExpansionTile(
      key: const Key('net-more-ports'),
      tilePadding: EdgeInsets.zero,
      title: const Text('More ports'),
      subtitle: Text(line),
      expandedCrossAxisAlignment: CrossAxisAlignment.start,
      childrenPadding: const EdgeInsets.only(bottom: 8),
      children: [
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              child: TextField(
                key: const Key('net-ports'),
                controller: _portInput,
                keyboardType: TextInputType.number,
                inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                decoration: InputDecoration(
                  labelText: 'Port number',
                  helperText: 'Up to 20 extra ports, 1 to 65535',
                  errorText: _portError,
                ),
                onSubmitted: (_) => _addPort(),
              ),
            ),
            const SizedBox(width: 8),
            TextButton(
              key: const Key('net-ports-add'),
              onPressed: _addPort,
              child: const Text('Add'),
            ),
          ],
        ),
        if (_ports.isNotEmpty) ...[
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [for (final port in _ports) _portChip(port)],
          ),
        ],
      ],
    );
  }

  Widget _portChip(int port) {
    final neverSend = _neverSendPorts.contains(port);
    final small = Theme.of(context).textTheme.bodySmall;
    return InputChip(
      key: Key('net-port-$port'),
      label: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Text('$port'),
          if (neverSend) ...[
            const SizedBox(width: 6),
            Text(kNeverSendNote, style: small),
          ],
        ],
      ),
      onDeleted: () => setState(() => _ports.remove(port)),
    );
  }

  Widget? _errorCard() {
    final error = _error;
    if (error == null) return null;
    if (error is ApiException && error.code == 'public_not_allowed') {
      return _RefusalCard(
        key: const Key('net-error-public'),
        error: error,
        action: FilledButton.tonal(
          key: const Key('net-add-allowed'),
          onPressed: _openAllowList,
          child: const Text('Add to allowed servers'),
        ),
      );
    }
    if (error is ApiException && error.code == 'network_disabled') {
      return _RefusalCard(
        key: const Key('net-error-disabled'),
        error: error,
        action: FilledButton.tonal(
          key: const Key('net-open-settings'),
          onPressed: () => context.go('/settings'),
          child: const Text('Open Settings'),
        ),
      );
    }
    return ErrorCard(title: 'Could not start the check', error: error);
  }

  Widget _startButton() {
    final label = _hostMode ? 'Check this device' : 'Check this computer';
    return FilledButton.icon(
      key: const Key('net-start'),
      onPressed: _canStart ? _start : null,
      icon: _busy
          ? const SizedBox.square(
              dimension: 16,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : const Icon(Icons.play_arrow),
      label: Text(label),
    );
  }
}

/// One of the two "What to check" cards.
class _ChoiceCard extends StatelessWidget {
  const _ChoiceCard({
    super.key,
    required this.selected,
    required this.title,
    required this.subtitle,
    required this.onTap,
  });

  final bool selected;
  final String title;
  final String subtitle;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    var mark = Icons.radio_button_unchecked;
    if (selected) mark = Icons.radio_button_checked;
    final side = BorderSide(
      color: selected ? scheme.primary : scheme.outlineVariant,
      width: selected ? 2 : 1,
    );
    return Semantics(
      selected: selected,
      inMutuallyExclusiveGroup: true,
      child: Card(
        margin: EdgeInsets.zero,
        clipBehavior: Clip.antiAlias,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: side,
        ),
        child: InkWell(
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(mark, color: scheme.primary),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(title, style: theme.textTheme.titleSmall),
                      const SizedBox(height: 4),
                      Text(subtitle, style: theme.textTheme.bodySmall),
                    ],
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

/// A refusal the owner can act on: the message, the hint and one button.
class _RefusalCard extends StatelessWidget {
  const _RefusalCard({super.key, required this.error, required this.action});

  final ApiException error;
  final Widget action;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              escapeControlChars(error.message),
              style: theme.textTheme.titleSmall,
            ),
            if (error.hint.isNotEmpty) ...[
              const SizedBox(height: 4),
              Text(escapeControlChars(error.hint)),
            ],
            const SizedBox(height: 12),
            action,
          ],
        ),
      ),
    );
  }
}

/// "This server is on the internet": the public wording, Cancel and
/// Check my server.
class _PublicDialog extends StatelessWidget {
  const _PublicDialog({required this.text});

  final String text;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return ConstrainedBox(
      key: const Key('net-public-dialog'),
      constraints: const BoxConstraints(maxWidth: 480),
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'This server is on the internet',
              style: VsText.heading.copyWith(color: c.label),
            ),
            const SizedBox(height: 12),
            Text(escapeControlChars(text, keepWhitespace: true)),
            const SizedBox(height: 20),
            Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                TextButton(
                  key: const Key('net-public-cancel'),
                  onPressed: () => Navigator.of(context).pop(false),
                  child: const Text('Cancel'),
                ),
                const SizedBox(width: 8),
                FilledButton(
                  key: const Key('net-public-confirm'),
                  onPressed: () => Navigator.of(context).pop(true),
                  child: const Text('Check my server'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
