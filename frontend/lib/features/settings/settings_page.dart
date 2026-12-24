import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/ai_api.dart';
import '../../core/ai_copy.dart';
import '../../core/ai_models.dart';
import '../../core/api_client.dart';
import '../../core/appearance.dart';
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/status.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import '../ai/ai_providers.dart';
import '../cleanup/delete_actions.dart';
import '../network/network_providers.dart';
import '../network/network_settings_card.dart';

/// Mirror of `capabilities.ALLOWED_MODELS` on the backend.
const List<String> kAllowedModels = <String>[
  'qwen2.5-coder:7b',
  'qwen2.5-coder:1.5b',
];

/// The `settings-dns` subtitle (contract "Settings", M6 section 11.6).
const String kDnsSubtitle =
    'Lets an email check look up SPF, DKIM and DMARC records for the '
    "domains you enter, through this PC's DNS resolver. Nothing is looked "
    'up until you start a check. Off by default.';

/// The note under the `settings-dns` tile while live lookups are on (R99).
const String kDnsLiveNote =
    'DNS lookups go to your usual resolver (your router or provider) and '
    'reveal which domains you checked, as any website visit would.';

/// Backend bounds for `ai_time_budget_min` and `retention_hours`.
const int kMinBudgetMin = 1;
const int kMaxBudgetMin = 120;
const int kMinRetentionHours = 1;
const int kMaxRetentionHours = 720;

/// The model menu: one entry per allow-listed model of `/api/ai/status`, in
/// order. A model that is not installed is listed but cannot be chosen.
List<DropdownMenuEntry<String>> modelMenuEntries(AiStatus? status) {
  if (status == null) return const <DropdownMenuEntry<String>>[];
  return <DropdownMenuEntry<String>>[
    for (final m in status.models)
      if (m.installed)
        DropdownMenuEntry<String>(
          value: m.tag,
          label:
              m.tag +
              (m.recommended ? ' · Recommended for this PC' : '') +
              (m.ramOk ? '' : ' · Needs more memory than this PC has free'),
        )
      else
        DropdownMenuEntry<String>(
          value: m.tag,
          label: '${m.tag} — Not installed — run setup again',
          enabled: false,
        ),
  ];
}

/// Plain-language next step per capability (spec section 15, "capability
/// cards with fix hints").
String capabilityHint(String tool, Health h) {
  switch (tool) {
    case 'db':
      return h.db && h.schemaOk
          ? 'Findings are cached in data/vibescan.db. Delete the data/ folder '
                'to reset everything.'
          : 'Stop VibeScan, delete data/vibescan.db (it is only a cache) and '
                'start it again.';
    case 'ollama':
      if (!h.ollama.reachable) {
        return 'Start Ollama (run.cmd / run.sh starts it for you) and reload '
            'this page. AI explanations are optional; scans work without '
            'them.';
      }
      if (!h.ollama.ai.aiReady) {
        final why = aiReasonCopy(
          h.ollama.ai.aiReason,
          version: h.ollama.version,
        );
        if (why.isNotEmpty) return why;
      }
      final model =
          h.ollama.model ??
          'no allow-listed model installed - run setup again to pull '
              'qwen2.5-coder';
      final tokS = h.ollama.tokS;
      final speed = tokS == null ? '' : ' · ${tokS.toStringAsFixed(1)} tok/s';
      final cpu = h.ollama.cpuOnly ? ' · CPU only' : '';
      return 'Model: ${escapeControlChars(model)}$speed$cpu';
    case 'semgrep':
      if (!h.semgrep.available) {
        if ((h.semgrep.reason ?? '').contains('did not resolve')) {
          return "Semgrep doesn't run on ARM-based Windows. Bandit and the "
              'built-in checks still run.';
        }
        return 'Semgrep is optional. Install it with: cd backend && uv sync '
            '--frozen --extra semgrep (not available on Windows ARM64), '
            'then restart VibeScan.';
      }
      if (h.semgrep.rulesAvailable == false) {
        return 'Installed, but its rule packs are missing. Run setup again '
            'while online.';
      }
      return 'Installed. Semgrep scans alongside Bandit on every upload.';
    case 'bandit':
      return h.bandit.available
          ? 'Bandit scans every Python file in the upload.'
          : 'Bandit is required. Run setup.cmd / setup.sh again and check '
                'setup.log.';
    default:
      return '';
  }
}

/// The status tile state and words of one capability: a missing Bandit stops
/// scans, an absent Semgrep or Ollama is optional (colour is never the only
/// signal).
({ScanState state, String text}) capabilityStatus({
  required String id,
  required bool available,
  String? version,
  String? reason,
}) {
  if (available) {
    final v = version == null ? '' : ' · ${escapeControlChars(version)}';
    return (state: ScanState.clean, text: 'Ready$v');
  }
  switch (id) {
    case 'bandit':
      return (state: ScanState.failed, text: 'Missing — scans cannot run');
    case 'semgrep':
    case 'ollama':
      return (
        state: ScanState.nothingScanned,
        text: 'Optional — not installed',
      );
    default:
      return (
        state: ScanState.failed,
        text: escapeControlChars(reason ?? 'Unavailable'),
      );
  }
}

class CapabilityCard extends StatelessWidget {
  const CapabilityCard({
    super.key,
    required this.id,
    required this.title,
    required this.available,
    required this.hint,
    this.version,
    this.reason,
    this.versionOk,
  });

  final String id;
  final String title;
  final bool available;
  final String hint;
  final String? version;
  final String? reason;

  /// `false` when the tool is too old: the version text turns amber.
  final bool? versionOk;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final status = capabilityStatus(
      id: id,
      available: available,
      version: version,
      reason: reason,
    );
    final statusColor = switch (status.state) {
      ScanState.clean => versionOk == false ? c.amberText : c.fixText,
      ScanState.nothingScanned => c.amberText,
      _ => c.criticalText,
    };
    return SizedBox(
      width: 300,
      child: VsPanel(
        key: Key('capability-$id'),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                StatusTile(state: status.state),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        title,
                        style: VsText.heading.copyWith(color: c.label),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        status.text,
                        style: VsText.secondary.copyWith(color: statusColor),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            SelectableText(
              hint,
              style: VsText.secondary.copyWith(color: c.secondaryLabel),
            ),
          ],
        ),
      ),
    );
  }
}

/// Segments and buttons keep a 44 px touch target.
const _kMinTarget = WidgetStatePropertyAll<Size>(Size(0, 44));

/// Backend bound for `display_name`.
const int kMaxDisplayName = 40;

/// Null when [v] is an acceptable display name. Empty is allowed (no name).
/// Counts code points, not UTF-16 units, and uses the shared contract rule
/// for control and direction characters.
String? validateDisplayName(String v) {
  final trimmed = v.trim();
  if (trimmed.runes.length > kMaxDisplayName) {
    return 'Use at most 40 characters.';
  }
  if (hasForbiddenControls(v)) {
    return 'Names can’t contain control or direction characters.';
  }
  return null;
}

/// Theme, glass and the name shown in the Home greeting. Every change sends a
/// one-key PATCH and refreshes the settings; a refusal shows its message and
/// the control snaps back.
class AppearanceSection extends ConsumerStatefulWidget {
  const AppearanceSection({super.key, required this.settings});

  final AppSettings settings;

  @override
  ConsumerState<AppearanceSection> createState() => _AppearanceSectionState();
}

class _AppearanceSectionState extends ConsumerState<AppearanceSection> {
  late String _theme = widget.settings.theme;
  late String _glass = widget.settings.glass;
  late final TextEditingController _name = TextEditingController(
    text: widget.settings.displayName,
  );
  String? _nameError;
  bool _busy = false;

  @override
  void didUpdateWidget(covariant AppearanceSection oldWidget) {
    super.didUpdateWidget(oldWidget);
    final s = widget.settings;
    if (oldWidget.settings.theme != s.theme) _theme = s.theme;
    if (oldWidget.settings.glass != s.glass) _glass = s.glass;
    if (oldWidget.settings.displayName != s.displayName) {
      _name.text = s.displayName;
    }
  }

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  /// Sends [patch]; true when it was saved.
  Future<bool> _send(Map<String, Object?> patch) async {
    final messenger = ScaffoldMessenger.of(context);
    setState(() => _busy = true);
    try {
      await ref.read(apiClientProvider).patchSettings(patch);
      if (!mounted) return true;
      ref.invalidate(settingsProvider);
      return true;
    } on ApiException catch (e) {
      messenger.showSnackBar(
        SnackBar(content: Text(escapeControlChars(e.display))),
      );
      return false;
    } on Object catch (_) {
      messenger.showSnackBar(
        const SnackBar(content: Text('Could not save setting')),
      );
      return false;
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _setTheme(String v) async {
    if (_busy || v == _theme) return;
    setState(() => _theme = v);
    final ok = await _send(<String, Object?>{'theme': v});
    if (!ok && mounted) setState(() => _theme = widget.settings.theme);
  }

  Future<void> _setGlass(String v) async {
    if (_busy || v == _glass) return;
    setState(() => _glass = v);
    final ok = await _send(<String, Object?>{'glass': v});
    if (!ok && mounted) setState(() => _glass = widget.settings.glass);
  }

  Future<void> _saveName() async {
    if (_busy) return;
    final error = validateDisplayName(_name.text);
    if (error != null) {
      setState(() => _nameError = error);
      return;
    }
    setState(() => _nameError = null);
    final trimmed = _name.text.trim();
    final ok = await _send(<String, Object?>{'display_name': trimmed});
    if (!ok && mounted) _name.text = widget.settings.displayName;
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final reduce = ref.watch(reduceTransparencyProvider);
    final label = VsText.body.copyWith(
      color: c.label,
      fontWeight: FontWeight.w600,
    );
    final helper = VsText.secondary.copyWith(color: c.secondaryLabel);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Text(
            'APPEARANCE',
            style: VsText.groupLabel.copyWith(color: c.secondaryLabel),
          ),
        ),
        VsPanel(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('Theme', style: label),
              const SizedBox(height: 8),
              SegmentedButton<String>(
                key: const Key('settings-theme'),
                style: const ButtonStyle(minimumSize: _kMinTarget),
                showSelectedIcon: false,
                segments: const [
                  ButtonSegment<String>(value: 'system', label: Text('System')),
                  ButtonSegment<String>(value: 'light', label: Text('Light')),
                  ButtonSegment<String>(value: 'dark', label: Text('Dark')),
                ],
                selected: {_theme},
                onSelectionChanged: (v) => _setTheme(v.first),
              ),
              const SizedBox(height: 20),
              Text('Glass', style: label),
              const SizedBox(height: 8),
              SegmentedButton<String>(
                key: const Key('settings-glass'),
                style: const ButtonStyle(minimumSize: _kMinTarget),
                showSelectedIcon: false,
                segments: const [
                  ButtonSegment<String>(value: 'off', label: Text('Off')),
                  ButtonSegment<String>(
                    value: 'floating',
                    label: Text('Floating only'),
                  ),
                  ButtonSegment<String>(
                    value: 'everywhere',
                    label: Text('Everywhere'),
                  ),
                ],
                selected: {_glass},
                onSelectionChanged: (v) => _setGlass(v.first),
              ),
              const SizedBox(height: 6),
              Text(
                'Frosted panels. Off is lightest on older laptops.',
                style: helper,
              ),
              if (reduce) ...[
                const SizedBox(height: 4),
                Text(
                  'Your system asks for less transparency, so glass stays '
                  'off.',
                  style: helper,
                ),
              ],
              const SizedBox(height: 20),
              Text('Display name', style: label),
              const SizedBox(height: 8),
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Flexible(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 320),
                      child: TextField(
                        key: const Key('settings-display-name'),
                        controller: _name,
                        maxLength: kMaxDisplayName,
                        onChanged: (_) {
                          if (_nameError != null) {
                            setState(() => _nameError = null);
                          }
                        },
                        onSubmitted: (_) => _saveName(),
                        decoration: InputDecoration(
                          errorText: _nameError,
                          helperText:
                              'Shown in the greeting on Home. Leave blank for '
                              'none.',
                          helperMaxLines: 2,
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(width: 12),
                  FilledButton.tonal(
                    key: const Key('settings-display-name-save'),
                    style: const ButtonStyle(minimumSize: _kMinTarget),
                    onPressed: _busy ? null : _saveName,
                    child: const Text('Save'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class SettingsPage extends ConsumerWidget {
  const SettingsPage({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final health = ref.watch(healthProvider);
    final settings = ref.watch(settingsProvider);
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: const Text('Settings'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            icon: const Icon(Icons.refresh),
            onPressed: () {
              ref.invalidate(healthProvider);
              ref.invalidate(settingsProvider);
            },
          ),
        ],
      ),
      body: ListView(
        padding: pagePadding(context),
        children: [
          if (settings.value case final s?) ...[
            AppearanceSection(settings: s),
            const SizedBox(height: 32),
          ],
          const SectionTitle('Capabilities'),
          health.when(
            loading: () => const LinearProgressIndicator(),
            error: (error, _) => ErrorCard(
              title: 'Backend unreachable',
              error: error,
              onRetry: () => ref.invalidate(healthProvider),
            ),
            data: (h) => Wrap(
              spacing: 16,
              runSpacing: 16,
              children: [
                CapabilityCard(
                  id: 'db',
                  title: 'Database',
                  available: h.db && h.schemaOk,
                  reason: h.db ? 'schema mismatch' : 'not writable',
                  hint: capabilityHint('db', h),
                ),
                CapabilityCard(
                  id: 'ollama',
                  title: 'Ollama (AI)',
                  available: h.ollama.reachable,
                  version: h.ollama.version,
                  versionOk: h.ollama.ai.versionOk,
                  reason: 'not reachable',
                  hint: capabilityHint('ollama', h),
                ),
                CapabilityCard(
                  id: 'semgrep',
                  title: 'Semgrep',
                  available: h.semgrep.available,
                  version: h.semgrep.version,
                  reason: h.semgrep.reason ?? 'not installed',
                  hint: capabilityHint('semgrep', h),
                ),
                CapabilityCard(
                  id: 'bandit',
                  title: 'Bandit',
                  available: h.bandit.available,
                  version: h.bandit.version,
                  reason: h.bandit.reason ?? 'not installed',
                  hint: capabilityHint('bandit', h),
                ),
              ],
            ),
          ),
          const SizedBox(height: 32),
          const SectionTitle('Preferences'),
          settings.when(
            loading: () => const LinearProgressIndicator(),
            error: (error, _) => ErrorCard(
              title: 'Could not load settings',
              error: error,
              onRetry: () => ref.invalidate(settingsProvider),
            ),
            data: (s) => SettingsForm(settings: s, health: health.value),
          ),
          const SizedBox(height: 32),
          const SectionTitle('Scan history'),
          const ClearHistorySection(),
        ],
      ),
    );
  }
}

const String kClearHistoryNote =
    'Deletes every scan with its findings and AI explanations. Queued and '
    'running scans are cancelled first. Projects stay, with no scans.';

/// "Clear scan history": counts the scans, asks, then deletes them all
/// through the bulk endpoint in pages of 500.
class ClearHistorySection extends ConsumerStatefulWidget {
  const ClearHistorySection({super.key});

  @override
  ConsumerState<ClearHistorySection> createState() =>
      _ClearHistorySectionState();
}

class _ClearHistorySectionState extends ConsumerState<ClearHistorySection> {
  bool _busy = false;

  Future<void> _clear() async {
    final api = ref.read(apiClientProvider);
    final container = ProviderScope.containerOf(context, listen: false);
    final messenger = ScaffoldMessenger.maybeOf(context);
    setState(() => _busy = true);
    final List<ScanSummary> scans;
    try {
      scans = await api.scans();
    } catch (e) {
      final text = e is ApiException
          ? escapeControlChars(e.display)
          : 'Could not load the scans. Try again.';
      messenger?.showSnackBar(SnackBar(content: Text(text)));
      if (mounted) setState(() => _busy = false);
      return;
    }
    if (!mounted) return;
    if (scans.isEmpty) {
      setState(() => _busy = false);
      messenger?.showSnackBar(
        const SnackBar(content: Text('There are no scans to clear.')),
      );
      return;
    }
    final ids = [for (final s in scans) s.id];
    var removed = 0;
    final cleared = await confirmDelete(
      context,
      title: 'Clear scan history?',
      message:
          'Delete all ${scansCountText(ids.length)}? '
          '${deleteConsequence(active: scans.any((s) => s.isActive))}',
      confirmLabel: 'Clear history',
      action: () async {
        try {
          removed = await deleteScansInPages(api, ids);
        } finally {
          // A failed later page still removed the earlier ones.
          invalidateScanLists(container);
        }
      },
    );
    if (!mounted) return;
    setState(() => _busy = false);
    if (cleared) {
      messenger?.showSnackBar(
        SnackBar(content: Text('Deleted ${scansCountText(removed)}.')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return VsPanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            kClearHistoryNote,
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
          const SizedBox(height: 12),
          OutlinedButton.icon(
            key: const Key('settings-clear-history'),
            style: OutlinedButton.styleFrom(
              minimumSize: const Size(44, 44),
              foregroundColor: c.criticalText,
            ),
            onPressed: _busy ? null : _clear,
            icon: const Icon(Icons.delete_sweep_outlined),
            label: const Text('Clear scan history'),
          ),
        ],
      ),
    );
  }
}

class SettingsForm extends ConsumerStatefulWidget {
  const SettingsForm({super.key, required this.settings, required this.health});

  final AppSettings settings;
  final Health? health;

  @override
  ConsumerState<SettingsForm> createState() => _SettingsFormState();
}

class _SettingsFormState extends ConsumerState<SettingsForm> {
  late AppSettings _settings = widget.settings;
  late double _budget = _budgetOf(widget.settings);
  late final TextEditingController _retention = TextEditingController(
    text: '${widget.settings.retentionHours}',
  );
  bool _busy = false;
  bool _starting = false;

  @override
  void didUpdateWidget(covariant SettingsForm oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.settings != widget.settings) {
      _adopt(widget.settings);
    }
  }

  @override
  void dispose() {
    _retention.dispose();
    super.dispose();
  }

  static double _budgetOf(AppSettings s) {
    return s.aiTimeBudgetMin.clamp(kMinBudgetMin, kMaxBudgetMin).toDouble();
  }

  void _adopt(AppSettings s) {
    _settings = s;
    _budget = _budgetOf(s);
    _retention.text = '${s.retentionHours}';
  }

  /// PATCH one key; the response is the full SettingsOut, adopted immediately.
  Future<void> _patch(Map<String, Object?> patch) async {
    final messenger = ScaffoldMessenger.of(context);
    setState(() => _busy = true);
    try {
      final updated = await ref.read(apiClientProvider).patchSettings(patch);
      if (!mounted) return;
      ref.invalidate(settingsProvider);
      ref.invalidate(aiStatusProvider);
      setState(() => _adopt(updated));
    } on ApiException catch (e) {
      messenger.showSnackBar(
        SnackBar(content: Text(escapeControlChars(e.display))),
      );
      // The slider and text field moved ahead of the server; snap them back.
      if (mounted) setState(() => _adopt(_settings));
    } on Object catch (_) {
      // Anything else (a malformed response, a bug): never let it escape as an
      // unhandled async error.
      messenger.showSnackBar(
        const SnackBar(content: Text('Could not save setting')),
      );
      if (mounted) setState(() => _adopt(_settings));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Starts the speed test, then re-reads the status so the button shows it.
  Future<void> _testTheAi() async {
    if (_starting) return;
    final messenger = ScaffoldMessenger.of(context);
    setState(() => _starting = true);
    try {
      await ref.read(apiClientProvider).aiCalibrate();
      if (mounted) ref.invalidate(aiStatusProvider);
    } on ApiException catch (e) {
      messenger.showSnackBar(
        SnackBar(content: Text(escapeControlChars(e.display))),
      );
      if (mounted) ref.invalidate(aiStatusProvider);
    } on Object catch (_) {
      messenger.showSnackBar(
        const SnackBar(content: Text('Could not start the AI test')),
      );
    } finally {
      if (mounted) setState(() => _starting = false);
    }
  }

  Widget _testTheAiButton(AiStatus? status) {
    final job = status?.calibrationJob ?? 'idle';
    final testing = job == 'queued' || job == 'running';
    final String? why;
    if (status == null) {
      why = null;
    } else if (!status.ready) {
      why = aiReasonCopy(status.reason, version: status.version);
    } else if (status.busyKind != null) {
      why = 'Busy: wait for the current scan or AI run to finish';
    } else {
      why = null;
    }
    final blocked = status == null || why != null;
    final button = FilledButton.tonal(
      key: const Key('settings-ai-test'),
      style: const ButtonStyle(minimumSize: _kMinTarget),
      onPressed: blocked || testing || _starting ? null : _testTheAi,
      child: Text(testing ? 'Testing… (up to 2 min)' : 'Test the AI'),
    );
    if (testing || why == null || why.isEmpty) return button;
    return Tooltip(message: why, child: button);
  }

  /// The "Speed: …" line, or the reason the last test failed.
  List<Widget> _speedLines(AiStatus? status, double budgetMin) {
    if (status == null) return const <Widget>[];
    final theme = Theme.of(context);
    final speed = _speedOf(status, budgetMin);
    return [
      if (speed != null) ...[
        const SizedBox(height: 8),
        Text(
          'Speed: ${speed.genTokS.toStringAsFixed(1)} tokens/s · a '
          '${budgetMin.round()}-minute budget explains about '
          '${speed.findings} findings',
          key: const Key('settings-ai-speed'),
          style: theme.textTheme.bodySmall,
        ),
      ],
      if (status.calibrationJob == 'failed') ...[
        const SizedBox(height: 8),
        Text(
          'The AI test failed: ${aiReasonCopy(status.calibrationError)}',
          key: const Key('settings-ai-test-failed'),
          style: theme.textTheme.bodySmall,
        ),
      ],
    ];
  }

  /// The stored speed of the selected model and what the budget buys.
  ({double genTokS, int findings})? _speedOf(
    AiStatus? status,
    double budgetMin,
  ) {
    final option = status?.selectedOption;
    final calibration = option?.calibration;
    if (option == null || calibration == null) return null;
    final findings = findingsEstimate(
      budgetMin: budgetMin.round(),
      genTokS: calibration.genTokS,
      prefillTokS: calibration.prefillTokS,
      model: option.tag,
    );
    return (genTokS: calibration.genTokS, findings: findings);
  }

  void _saveRetention() {
    if (_busy) return;
    final hours = int.tryParse(_retention.text.trim());
    if (hours == null ||
        hours < kMinRetentionHours ||
        hours > kMaxRetentionHours) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Enter a number of hours between 1 and 720'),
        ),
      );
      return;
    }
    _patch(<String, Object?>{'retention_hours': hours});
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final status = ref.watch(aiStatusProvider).value;
    // R106: VIBESCAN_NETWORK_OFF stops live DNS too (the backend reports
    // `live_allowed: false`); the DNS tile reads the hard off from the same
    // policy as the Network card and shows its copy.
    final policy = ref.watch(networkPolicyProvider);
    final hardOff = !policy.hasError && (policy.value?.hardOff ?? false);
    final dnsLive = _settings.allowDnsLive && !hardOff;
    final entries = modelMenuEntries(status);
    final options = <String>[
      for (final e in entries)
        if (e.enabled) e.value,
    ];
    final current = _settings.modelTag;
    final initial = options.contains(current) ? current : status?.selected;
    final speed = _speedOf(status, _budget);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('AI model', style: theme.textTheme.labelLarge),
            const SizedBox(height: 6),
            // Rebuilt when the shown choice changes: the menu reads its
            // initial selection once.
            KeyedSubtree(
              key: ValueKey<String?>(initial),
              child: DropdownMenu<String>(
                key: const Key('settings-model'),
                enabled: options.isNotEmpty && !_busy,
                width: 320,
                initialSelection: initial,
                hintText: options.isEmpty
                    ? 'No installed model'
                    : 'Choose a model',
                helperText: options.isEmpty
                    ? 'Start Ollama and install an allow-listed model (setup '
                          'pulls qwen2.5-coder) to choose one.'
                    : 'Only installed, allow-listed models are offered.',
                onSelected: (v) {
                  if (v != null) _patch(<String, Object?>{'model_tag': v});
                },
                dropdownMenuEntries: entries,
              ),
            ),
            const SizedBox(height: 12),
            _testTheAiButton(status),
            ..._speedLines(status, _budget),
            const SizedBox(height: 16),
            SwitchListTile(
              key: const Key('settings-force-cpu'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Force CPU for AI'),
              subtitle: const Text(
                'Keeps the model off the GPU (num_gpu: 0). Slower but '
                'predictable on laptops.',
              ),
              value: _settings.aiForceCpu,
              onChanged: _busy
                  ? null
                  : (v) => _patch(<String, Object?>{'ai_force_cpu': v}),
            ),
            SwitchListTile(
              key: const Key('settings-dns'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Allow live DNS lookups'),
              subtitle: Text(hardOff ? kNetworkHardOffText : kDnsSubtitle),
              value: dnsLive,
              onChanged: _busy || hardOff
                  ? null
                  : (v) => _patch(<String, Object?>{'allow_dns_live': v}),
            ),
            if (dnsLive)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(
                  kDnsLiveNote,
                  key: const Key('settings-dns-note'),
                  style: VsText.secondary.copyWith(
                    color: VsColors.of(context).secondaryLabel,
                  ),
                ),
              ),
            const SizedBox(height: 8),
            NetworkSettingsCard(
              enabled: _settings.networkEnabled,
              busy: _busy,
              onChanged: (v) => _patch(<String, Object?>{'network_enabled': v}),
            ),
            const SizedBox(height: 8),
            Text(
              'AI time budget: ${_budget.round()} min',
              style: theme.textTheme.labelLarge,
            ),
            Slider(
              key: const Key('settings-ai-budget'),
              value: _budget,
              min: 1,
              max: 120,
              divisions: 119,
              label: '${_budget.round()} min',
              onChanged: _busy ? null : (v) => setState(() => _budget = v),
              onChangeEnd: (v) =>
                  _patch(<String, Object?>{'ai_time_budget_min': v.round()}),
            ),
            Text(
              speed == null
                  ? 'Up to ${_budget.round()} min of AI per scan'
                  : 'Up to ${_budget.round()} min of AI per scan; about '
                        "${speed.findings} findings at this PC's speed",
              style: theme.textTheme.bodySmall,
            ),
            const SizedBox(height: 16),
            Text(
              'Workspace retention (hours)',
              style: theme.textTheme.labelLarge,
            ),
            const SizedBox(height: 6),
            Row(
              children: [
                SizedBox(
                  width: 140,
                  child: TextField(
                    key: const Key('settings-retention'),
                    controller: _retention,
                    keyboardType: TextInputType.number,
                    inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                    onSubmitted: (_) => _saveRetention(),
                  ),
                ),
                const SizedBox(width: 12),
                FilledButton.tonal(
                  key: const Key('settings-retention-save'),
                  onPressed: _busy ? null : _saveRetention,
                  child: const Text('Save'),
                ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              'Extracted workspaces under data/ws/ are deleted after this many '
              'hours.',
              style: theme.textTheme.bodySmall,
            ),
          ],
        ),
      ),
    );
  }
}
