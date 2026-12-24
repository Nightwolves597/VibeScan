/// The email check form of New scan (M6 spec §11.1): the domains, how to
/// check them (pasted records or live lookups), the paste with its preview,
/// the optional DKIM selectors, the ownership statement and Start.
library;

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/api_client.dart';
import '../../core/models.dart' show escapeControlChars;
import '../../core/providers.dart';
import '../../core/theme.dart' show kCodeStyle;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart' show ErrorCard;
import '../scan_kinds/attestation_panel.dart';
import 'email_api.dart';
import 'email_copy.dart';
import 'email_models.dart';

/// `GET /api/email/status`: whether live lookups are allowed, the resolver
/// and the caps.
final emailStatusProvider = FutureProvider.autoDispose<EmailStatus>((ref) {
  return ref.watch(apiClientProvider).emailStatus();
});

/// How long the paste must stay unchanged before it is previewed.
const Duration kPreviewDebounce = Duration(milliseconds: 600);

/// Enter, a comma or a space ends a domain or a selector.
final RegExp _separators = RegExp(r'[,\s]');

/// The most selectors one check takes: spec §10.1 "selectors <= 10 per
/// scan" (`EmailTargetIn.selectors`, `max_length=10`). Not
/// `EMAIL_CAPS.max_selectors`, which caps the names the live probe tries.
const int _maxSelectors = 10;

/// The characters a help command may hold of a domain: letters, digits, dots
/// and hyphens, so a pasted command can never run anything else.
final RegExp _helpHostChars = RegExp(r'^[\p{L}\p{N}.-]+$', unicode: true);

class EmailForm extends ConsumerStatefulWidget {
  const EmailForm({super.key, this.query = const {}});

  /// `domains` (split like typed input), `mode` (`live` preselects live
  /// lookups when they are allowed) and `from` (the code scan the domains
  /// came from).
  final Map<String, String> query;

  @override
  ConsumerState<EmailForm> createState() => _EmailFormState();
}

class _EmailFormState extends ConsumerState<EmailForm> {
  final TextEditingController _domainInput = TextEditingController();
  final FocusNode _domainFocus = FocusNode(debugLabel: 'email-domains');
  final TextEditingController _selectorInput = TextEditingController();
  final FocusNode _selectorFocus = FocusNode(debugLabel: 'email-selectors');
  final TextEditingController _paste = TextEditingController();

  final List<String> _domains = <String>[];
  final List<String> _selectors = <String>[];

  /// The types the person said do not exist, per preview domain.
  final Map<String, Set<String>> _absent = <String, Set<String>>{};

  /// The mode the person picked; null follows the query.
  String? _mode;
  bool _domainLimitHit = false;
  bool _selectorLimitHit = false;

  Timer? _debounce;

  /// Counts the previews; only the newest answer is shown.
  int _previewGeneration = 0;
  EmailPreview? _preview;

  /// The domains and text [_preview] was made for.
  String? _previewKey;
  bool _previewing = false;
  ApiException? _previewError;

  AttestationValue? _attest;
  bool _starting = false;
  ApiException? _startError;

  /// The help command copied last, to show a tick on its button.
  int? _copied;

  @override
  void initState() {
    super.initState();
    final domains = widget.query['domains'] ?? '';
    for (final part in domains.split(_separators)) {
      _addDomain(part);
    }
    _domainFocus.addListener(_onDomainFocus);
    _selectorFocus.addListener(_onSelectorFocus);
  }

  @override
  void dispose() {
    _debounce?.cancel();
    _domainFocus.removeListener(_onDomainFocus);
    _selectorFocus.removeListener(_onSelectorFocus);
    _domainInput.dispose();
    _domainFocus.dispose();
    _selectorInput.dispose();
    _selectorFocus.dispose();
    _paste.dispose();
    super.dispose();
  }

  // --- state helpers -------------------------------------------------------

  /// The status the last build saw; null until it has loaded.
  EmailStatus? _status;

  EmailLimits get _limits => _status?.limits ?? const EmailLimits();

  /// `pasted` or `live`; live only while the server allows it.
  String _modeFor(EmailStatus? status) {
    final allowed = status?.liveAllowed ?? false;
    final asked = widget.query['mode'] == 'live' ? 'live' : 'pasted';
    final wanted = _mode ?? asked;
    return wanted == 'live' && allowed ? 'live' : 'pasted';
  }

  String? get _sourceScanId {
    final from = widget.query['from']?.trim() ?? '';
    return from.isEmpty ? null : from;
  }

  int get _pasteLength => _paste.text.runes.length;

  bool get _pasteTooLong => _pasteLength > _limits.maxPasteChars;

  /// The domains the server will accept in pasted mode, for the preview.
  List<String> get _previewDomains => _domains.where(_pasteOk).toList();

  bool _pasteOk(String domain) => domainProblem(domain, live: false) == null;

  /// The domain the help commands name: the first one that is fine and holds
  /// only letters, digits, dots and hyphens; `example.com` otherwise.
  String get _helpDomain {
    for (final d in _domains) {
      if (_pasteOk(d) && _helpHostChars.hasMatch(d)) return d;
    }
    return 'example.com';
  }

  String _keyFor(List<String> domains, String text) {
    return '${domains.join(',')}\n$text';
  }

  /// The preview of what is pasted now; null when there is none yet or the
  /// paste or the domains changed since.
  EmailPreview? get _currentPreview {
    final preview = _preview;
    if (preview == null) return null;
    final key = _keyFor(_previewDomains, _paste.text);
    return _previewKey == key ? preview : null;
  }

  bool get _canPreview {
    if (_modeFor(_status) != 'pasted') return false;
    if (_paste.text.trim().isEmpty || _pasteTooLong) return false;
    return _previewDomains.isNotEmpty;
  }

  /// Adds [raw] as a domain chip; call inside `setState`.
  void _addDomain(String raw) {
    final text = raw.trim();
    if (text.isEmpty) return;
    final lower = text.toLowerCase();
    if (_domains.any((d) => d.toLowerCase() == lower)) return;
    if (_domains.length >= _limits.maxDomains) {
      _domainLimitHit = true;
      return;
    }
    _domains.add(text);
  }

  void _removeDomain(String domain) {
    setState(() {
      _domains.remove(domain);
      _domainLimitHit = false;
    });
    _schedulePreview();
  }

  void _onDomainChanged(String value) {
    if (!value.contains(_separators)) return;
    final parts = value.split(_separators);
    final rest = parts.removeLast();
    setState(() {
      for (final part in parts) {
        _addDomain(part);
      }
    });
    _domainInput.value = TextEditingValue(
      text: rest,
      selection: TextSelection.collapsed(offset: rest.length),
    );
    _schedulePreview();
  }

  void _commitDomainInput() {
    final text = _domainInput.text;
    if (text.trim().isEmpty) return;
    setState(() => _addDomain(text));
    _domainInput.clear();
    _schedulePreview();
  }

  void _onDomainFocus() {
    if (!_domainFocus.hasFocus && mounted) _commitDomainInput();
  }

  /// Adds [raw] as a selector chip; call inside `setState`.
  void _addSelector(String raw) {
    final text = raw.trim();
    if (text.isEmpty || _selectors.contains(text)) return;
    if (_selectors.length >= _maxSelectors) {
      _selectorLimitHit = true;
      return;
    }
    _selectors.add(text);
  }

  void _removeSelector(String selector) {
    setState(() {
      _selectors.remove(selector);
      _selectorLimitHit = false;
    });
  }

  void _onSelectorChanged(String value) {
    if (!value.contains(_separators)) return;
    final parts = value.split(_separators);
    final rest = parts.removeLast();
    setState(() {
      for (final part in parts) {
        _addSelector(part);
      }
    });
    _selectorInput.value = TextEditingValue(
      text: rest,
      selection: TextSelection.collapsed(offset: rest.length),
    );
  }

  void _commitSelectorInput() {
    final text = _selectorInput.text;
    if (text.trim().isEmpty) return;
    setState(() => _addSelector(text));
    _selectorInput.clear();
  }

  void _onSelectorFocus() {
    if (!_selectorFocus.hasFocus && mounted) _commitSelectorInput();
  }

  void _setMode(String mode) {
    setState(() => _mode = mode);
    _schedulePreview();
  }

  void _onPasteChanged(String value) {
    setState(() {});
    _schedulePreview();
  }

  /// Previews the paste [kPreviewDebounce] after the last change; drops the
  /// preview when there is nothing left to preview.
  void _schedulePreview() {
    _debounce?.cancel();
    if (_canPreview) {
      _debounce = Timer(kPreviewDebounce, () => unawaited(_runPreview()));
      return;
    }
    if (_paste.text.trim().isNotEmpty || _preview == null) return;
    setState(() {
      _preview = null;
      _previewKey = null;
      _previewError = null;
      _absent.clear();
    });
  }

  Future<void> _runPreview() async {
    _debounce?.cancel();
    if (!mounted || !_canPreview) return;
    final domains = _previewDomains;
    final text = _paste.text;
    final generation = ++_previewGeneration;
    setState(() {
      _previewing = true;
      _previewError = null;
    });
    try {
      final api = ref.read(apiClientProvider);
      final preview = await api.emailPreview(domains, text);
      if (!mounted || generation != _previewGeneration) return;
      setState(() {
        _preview = preview;
        _previewKey = _keyFor(domains, text);
        _previewing = false;
        _keepAbsentIn(preview);
      });
    } on ApiException catch (e) {
      if (!mounted || generation != _previewGeneration) return;
      setState(() {
        _previewError = e;
        _previewing = false;
      });
    }
  }

  /// Keeps only the "no such record" ticks [preview] still offers.
  void _keepAbsentIn(EmailPreview preview) {
    final offered = <String, Set<String>>{};
    for (final d in preview.domains) {
      offered[d.domain] = d.notProvided.where((t) => t != 'dkim').toSet();
    }
    _absent.removeWhere((domain, _) => !offered.containsKey(domain));
    for (final entry in _absent.entries) {
      entry.value.retainWhere(offered[entry.key]!.contains);
    }
  }

  void _setAbsent(String domain, String type, bool absent) {
    setState(() {
      final types = _absent.putIfAbsent(domain, () => <String>{});
      if (absent) {
        types.add(type);
      } else {
        types.remove(type);
      }
    });
  }

  /// `declared_absent`, in the preview's order.
  Map<String, List<String>> _declaredAbsent() {
    final preview = _currentPreview;
    final out = <String, List<String>>{};
    if (preview == null) return out;
    for (final d in preview.domains) {
      final types = _absent[d.domain] ?? const <String>{};
      final listed = d.notProvided.where(types.contains).toList();
      if (listed.isNotEmpty) out[d.domain] = listed;
    }
    return out;
  }

  bool _canStart(String mode) {
    if (_starting || _domains.isEmpty) return false;
    final live = mode == 'live';
    if (_domains.any((d) => domainProblem(d, live: live) != null)) {
      return false;
    }
    if (!(_attest?.owned ?? false)) return false;
    if (live) return true;
    if (_pasteTooLong) return false;
    final preview = _currentPreview;
    if (preview == null) return false;
    return preview.domains.any((d) => d.records.isNotEmpty);
  }

  Future<void> _start(String mode) async {
    final attest = _attest;
    if (attest == null) return;
    _commitSelectorInput();
    final draft = EmailTargetDraft(
      domains: List<String>.of(_domains),
      mode: mode,
      pasted: _paste.text,
      declaredAbsent: _declaredAbsent(),
      selectors: List<String>.of(_selectors),
      sourceScanId: _sourceScanId,
    );
    setState(() {
      _starting = true;
      _startError = null;
    });
    try {
      final api = ref.read(apiClientProvider);
      final id = await api.startEmailCheck(draft, attest);
      if (!mounted) return;
      ref.invalidate(scansProvider);
      context.go('/scans/${Uri.encodeComponent(id)}');
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _starting = false;
        _startError = e;
      });
    }
  }

  Future<void> _copy(int index, String command) async {
    await Clipboard.setData(ClipboardData(text: command));
    if (!mounted) return;
    setState(() => _copied = index);
  }

  // --- build ---------------------------------------------------------------

  @override
  Widget build(BuildContext context) {
    final status = ref.watch(emailStatusProvider);
    _status = status.value;
    final mode = _modeFor(status.value);
    final c = VsColors.of(context);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _domainsSection(c, mode == 'live'),
        const SizedBox(height: 24),
        _modeSection(c, status, mode),
        if (mode == 'pasted') _pasteSection(c),
        const SizedBox(height: 16),
        _selectorsTile(c),
        const SizedBox(height: 16),
        AttestationPanel(
          kind: 'email',
          onChanged: (value) => setState(() => _attest = value),
        ),
        const SizedBox(height: 16),
        _startSection(c, mode),
      ],
    );
  }

  Widget _heading(VsColors c, String text) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Text(text, style: VsText.heading.copyWith(color: c.label)),
    );
  }

  Widget _domainsSection(VsColors c, bool live) {
    final problems = <String>[];
    for (final d in _domains) {
      final problem = domainProblem(d, live: live);
      if (problem != null) problems.add(problem);
    }
    final max = _limits.maxDomains;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _heading(c, 'Domains'),
        if (_domains.isNotEmpty) ...[
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [for (final d in _domains) _domainChip(c, d, live)],
          ),
          const SizedBox(height: 8),
        ],
        TextField(
          key: const Key('email-domains'),
          controller: _domainInput,
          focusNode: _domainFocus,
          autocorrect: false,
          enableSuggestions: false,
          keyboardType: TextInputType.url,
          decoration: const InputDecoration(
            labelText: 'Domain',
            hintText: 'example.com',
            helperText: kDomainsHelper,
            helperMaxLines: 2,
          ),
          onChanged: _onDomainChanged,
          onSubmitted: (_) => _commitDomainInput(),
        ),
        if (problems.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(
              problems.join('\n'),
              key: const Key('email-domain-error'),
              style: VsText.secondary.copyWith(color: c.criticalText),
            ),
          ),
        if (_domainLimitHit)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(
              'Up to $max domains per check',
              key: const Key('email-domain-limit'),
              style: VsText.secondary.copyWith(color: c.secondaryLabel),
            ),
          ),
      ],
    );
  }

  Widget _domainChip(VsColors c, String domain, bool live) {
    final problem = domainProblem(domain, live: live);
    final shown = escapeControlChars(domain);
    return InputChip(
      key: Key('email-domain-chip-$domain'),
      avatar: problem == null ? null : _problemIcon(c),
      label: Text(shown),
      deleteButtonTooltipMessage: 'Remove $shown',
      onDeleted: () => _removeDomain(domain),
    );
  }

  Widget _problemIcon(VsColors c) {
    return Icon(
      Icons.error_outline,
      color: c.criticalText,
      semanticLabel: 'Problem',
    );
  }

  Widget _modeSection(VsColors c, AsyncValue<EmailStatus> load, String mode) {
    final status = load.value;
    final allowed = status?.liveAllowed ?? false;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        _heading(c, 'How to check'),
        SegmentedButton<String>(
          key: const Key('email-mode'),
          segments: [
            const ButtonSegment<String>(
              value: 'pasted',
              label: Text('Paste records'),
            ),
            ButtonSegment<String>(
              value: 'live',
              label: const Text('Look up live'),
              enabled: allowed,
            ),
          ],
          selected: <String>{mode},
          onSelectionChanged: _starting ? null : (s) => _setMode(s.first),
        ),
        const SizedBox(height: 8),
        if (status == null && load.hasError)
          ErrorCard(
            title: 'Could not load the email check settings',
            error: load.error!,
            onRetry: () => ref.invalidate(emailStatusProvider),
          )
        else if (status == null)
          const LinearProgressIndicator()
        else if (!allowed)
          _liveOff(c)
        else
          _liveOn(c, status),
      ],
    );
  }

  Widget _liveOff(VsColors c) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(kLiveOff, style: VsText.secondary.copyWith(color: c.label)),
        TextButton(
          key: const Key('email-settings-link'),
          onPressed: () => context.go('/settings'),
          child: const Text('Settings'),
        ),
      ],
    );
  }

  Widget _liveOn(VsColors c, EmailStatus status) {
    final style = VsText.secondary.copyWith(color: c.label);
    final error = status.resolverError;
    final resolvers = status.resolvers;
    final resolver = resolvers.isEmpty ? null : resolvers.first;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (error != null)
          Text(error, style: style)
        else if (resolver != null)
          Text(liveOnLine(resolver), style: style),
        const SizedBox(height: 4),
        Text(kLiveIncludes, style: style),
      ],
    );
  }

  Widget _pasteSection(VsColors c) {
    final max = _limits.maxPasteChars;
    final tooLong = _pasteTooLong;
    final counterColor = tooLong ? c.criticalText : c.secondaryLabel;
    final tooLongText = tooLong ? 'Paste at most $max characters' : null;
    return Padding(
      padding: const EdgeInsets.only(top: 24),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _heading(c, 'Paste records'),
          TextField(
            key: const Key('email-paste'),
            controller: _paste,
            maxLines: 12,
            minLines: 6,
            keyboardType: TextInputType.multiline,
            autocorrect: false,
            enableSuggestions: false,
            style: kCodeStyle,
            decoration: InputDecoration(
              hintText: 'The output of nslookup or dig, or the records',
              errorText: tooLongText,
            ),
            onChanged: _onPasteChanged,
          ),
          const SizedBox(height: 4),
          Align(
            alignment: Alignment.centerRight,
            child: Text(
              '$_pasteLength / $max',
              key: const Key('email-paste-counter'),
              style: VsText.caption.copyWith(color: counterColor),
            ),
          ),
          _helpTile(c),
          const SizedBox(height: 8),
          _previewButton(),
          if (_previewError case final error?)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(
                escapeControlChars(error.display),
                key: const Key('email-preview-error'),
                style: VsText.secondary.copyWith(color: c.criticalText),
              ),
            ),
          if (_preview case final preview?) ..._previewRows(c, preview),
        ],
      ),
    );
  }

  Widget _helpTile(VsColors c) {
    final commands = helpCommands(_helpDomain);
    final firstDig = commands.indexWhere((cmd) => cmd.startsWith('dig'));
    final caption = VsText.caption.copyWith(color: c.secondaryLabel);
    final body = VsText.secondary.copyWith(color: c.label);
    return ExpansionTile(
      key: const Key('email-help'),
      title: const Text('How do I get these?'),
      tilePadding: EdgeInsets.zero,
      childrenPadding: const EdgeInsets.only(bottom: 8),
      expandedCrossAxisAlignment: CrossAxisAlignment.start,
      expandedAlignment: Alignment.centerLeft,
      children: [
        for (final (i, command) in commands.indexed) ...[
          if (i == 0) Text('Windows (Command Prompt)', style: caption),
          if (i == firstDig) Text('macOS or Linux', style: caption),
          _commandRow(i, command),
        ],
        const SizedBox(height: 8),
        Text("or copy the records from your DNS host's panel", style: body),
        Text(
          'or paste the headers of a message you sent '
          '(Show original in Gmail)',
          style: body,
        ),
      ],
    );
  }

  Widget _commandRow(int index, String command) {
    final copied = _copied == index;
    return Row(
      children: [
        Expanded(child: Text(command, style: kCodeStyle)),
        IconButton(
          key: Key('email-copy-$index'),
          tooltip: copied ? 'Copied' : 'Copy',
          icon: Icon(copied ? Icons.check : Icons.copy_outlined),
          onPressed: () => unawaited(_copy(index, command)),
        ),
      ],
    );
  }

  Widget _previewButton() {
    return Row(
      children: [
        FilledButton.tonal(
          key: const Key('email-preview-button'),
          onPressed: _canPreview ? () => unawaited(_runPreview()) : null,
          child: const Text('Check what I pasted'),
        ),
        if (_previewing) ...[
          const SizedBox(width: 12),
          const SizedBox.square(
            dimension: 16,
            child: CircularProgressIndicator(strokeWidth: 2),
          ),
        ],
      ],
    );
  }

  List<Widget> _previewRows(VsColors c, EmailPreview preview) {
    final note = VsText.secondary.copyWith(color: c.secondaryLabel);
    final lines = preview.unrecognisedLines;
    final unrecognised = lines == 1
        ? '1 line not recognised'
        : '$lines lines not recognised';
    final stale = _currentPreview == null;
    return [
      const SizedBox(height: 12),
      if (stale) Text('The paste changed since this preview.', style: note),
      for (final d in preview.domains) _previewDomain(c, d),
      if (lines > 0) Text(unrecognised, style: note),
      for (final warning in preview.warnings) Text(warning, style: note),
    ];
  }

  Widget _previewDomain(VsColors c, PreviewDomain d) {
    final note = VsText.secondary.copyWith(color: c.label);
    final seen = <String, int>{};
    final records = <Widget>[];
    for (final r in d.records) {
      final n = seen.update(r.type, (v) => v + 1, ifAbsent: () => 0);
      records.add(_recordRow(c, d.domain, r, n));
    }
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(d.domain, style: VsText.body.copyWith(color: c.label)),
          const SizedBox(height: 4),
          ...records,
          for (final type in d.notProvided) ...[
            _notPastedRow(c, d.domain, type),
            if (type != 'dkim') _absentBox(d.domain, type),
          ],
          for (final s in d.selectorsFromHeaders)
            Text(
              'Selector $s found in the message headers — paste '
              '$s._domainkey.${d.domain} to check it',
              style: note,
            ),
        ],
      ),
    );
  }

  Widget _stateIcon(VsColors c, String state) {
    final (icon, color) = switch (state) {
      'found' => (Icons.check_circle, c.fixText),
      'missing' => (Icons.cancel, c.criticalText),
      'not_provided' => (Icons.remove, c.secondaryLabel),
      'truncated' || 'lookup_failed' => (Icons.warning_amber, c.amberText),
      _ => (Icons.help_outline, c.secondaryLabel),
    };
    return Icon(icon, size: 20, color: color);
  }

  Widget _recordRow(VsColors c, String domain, PreviewRecord r, int n) {
    final suffix = n == 0 ? '' : '-$n';
    final selector = r.selector;
    final type = recordTypeLabel(r.type);
    final label = selector == null ? type : '$type ($selector)';
    final state = '${previewStateLabel(r.state)} (${sourceLabel(r.source)})';
    final code = kCodeStyle.copyWith(color: c.secondaryLabel);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        key: Key('email-preview-$domain-${r.type}$suffix'),
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _stateIcon(c, r.state),
          const SizedBox(width: 8),
          SizedBox(width: 140, child: Text(label)),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(state),
                if (r.rawPreview.isNotEmpty)
                  Text(
                    r.rawPreview,
                    style: code,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _notPastedRow(VsColors c, String domain, String type) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        key: Key('email-preview-$domain-$type'),
        children: [
          _stateIcon(c, 'not_provided'),
          const SizedBox(width: 8),
          SizedBox(width: 140, child: Text(recordTypeLabel(type))),
          Expanded(child: Text(previewStateLabel('not_provided'))),
        ],
      ),
    );
  }

  Widget _absentBox(String domain, String type) {
    return CheckboxListTile(
      key: Key('email-absent-$domain-$type'),
      contentPadding: const EdgeInsets.only(left: 28),
      controlAffinity: ListTileControlAffinity.leading,
      value: _absent[domain]?.contains(type) ?? false,
      title: const Text('There is no such record'),
      onChanged: (value) => _setAbsent(domain, type, value ?? false),
    );
  }

  Widget _selectorsTile(VsColors c) {
    return ExpansionTile(
      key: const Key('email-selectors-tile'),
      title: const Text('DKIM selectors (optional)'),
      tilePadding: EdgeInsets.zero,
      childrenPadding: const EdgeInsets.only(bottom: 8),
      expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_selectors.isNotEmpty) ...[
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [for (final s in _selectors) _selectorChip(s)],
          ),
          const SizedBox(height: 8),
        ],
        TextField(
          key: const Key('email-selectors'),
          controller: _selectorInput,
          focusNode: _selectorFocus,
          autocorrect: false,
          enableSuggestions: false,
          decoration: const InputDecoration(
            labelText: 'Selector',
            hintText: 'google',
            helperText: kSelectorsHelper,
            helperMaxLines: 2,
          ),
          onChanged: _onSelectorChanged,
          onSubmitted: (_) => _commitSelectorInput(),
        ),
        if (_selectorLimitHit)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(
              'Up to $_maxSelectors selectors per check',
              key: const Key('email-selector-limit'),
              style: VsText.secondary.copyWith(color: c.secondaryLabel),
            ),
          ),
      ],
    );
  }

  Widget _selectorChip(String selector) {
    final shown = escapeControlChars(selector);
    return InputChip(
      key: Key('email-selector-chip-$selector'),
      label: Text(shown),
      deleteButtonTooltipMessage: 'Remove $shown',
      onDeleted: () => _removeSelector(selector),
    );
  }

  Widget _startSection(VsColors c, String mode) {
    final error = _startError;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        FilledButton(
          key: const Key('email-start'),
          onPressed: _canStart(mode) ? () => unawaited(_start(mode)) : null,
          child: const Text('Start check'),
        ),
        if (error != null)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(
              escapeControlChars(error.display),
              key: const Key('email-error'),
              style: VsText.secondary.copyWith(color: c.criticalText),
            ),
          ),
      ],
    );
  }
}
