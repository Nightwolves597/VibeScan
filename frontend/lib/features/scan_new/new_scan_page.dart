import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/ai_copy.dart';
import '../../core/api_client.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/responsive.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_text.dart';
import '../../core/widgets.dart';
import '../scan_kinds/registry.dart';
import '../scan_kinds/scan_kind.dart';
import 'archive_drop_zone.dart';

/// Client-side limit (spec section 9.1: 200 MB); the backend enforces the
/// same 200 MiB.
const int kMaxUploadBytes = 200 * 1024 * 1024;
const List<String> kArchiveExtensions = <String>[
  '.zip',
  '.tgz',
  '.tar',
  '.tar.gz',
  '.gz',
];
const String kWrongTypeMessage =
    'Only .zip, .tgz, .tar and .tar.gz archives are accepted.';

bool hasArchiveExtension(String name) {
  final lower = name.toLowerCase();
  return kArchiveExtensions.any(lower.endsWith);
}

const Object _keep = Object();

@immutable
class NewScanState {
  const NewScanState({
    this.file,
    this.mode = 'full',
    this.categories = const <String>{},
    this.error,
    this.busy = false,
    this.stage = '',
    this.projectId,
    this.ai,
  });

  final PickedArchive? file;
  final String mode;
  final Set<String> categories;
  final String? error;
  final bool busy;
  final String stage;

  /// Project the scan joins; null lets the backend group by the zip's name.
  final String? projectId;

  /// The AI switch as the user set it; null follows the AI's readiness.
  final bool? ai;

  bool get canStart =>
      file != null && !busy && (mode == 'full' || categories.isNotEmpty);

  NewScanState copyWith({
    Object? file = _keep,
    String? mode,
    Set<String>? categories,
    Object? error = _keep,
    bool? busy,
    String? stage,
    Object? projectId = _keep,
    Object? ai = _keep,
  }) {
    return NewScanState(
      file: identical(file, _keep) ? this.file : file as PickedArchive?,
      mode: mode ?? this.mode,
      categories: categories ?? this.categories,
      error: identical(error, _keep) ? this.error : error as String?,
      busy: busy ?? this.busy,
      stage: stage ?? this.stage,
      projectId: identical(projectId, _keep)
          ? this.projectId
          : projectId as String?,
      ai: identical(ai, _keep) ? this.ai : ai as bool?,
    );
  }
}

class NewScanController extends Notifier<NewScanState> {
  @override
  NewScanState build() => const NewScanState();

  void pick(PickedArchive file) {
    if (!hasArchiveExtension(file.name)) {
      state = state.copyWith(file: null, error: kWrongTypeMessage);
      return;
    }
    if (file.size > kMaxUploadBytes) {
      state = state.copyWith(file: null, error: tooLargeMessage(file.size));
      return;
    }
    state = state.copyWith(file: file, error: null);
  }

  /// Runs [load] (a picker or drop handler) and turns anything it throws into
  /// the page's error card instead of an unhandled async error.
  Future<void> pickGuarded(Future<PickedArchive?> Function() load) async {
    try {
      final file = await load();
      if (file != null) pick(file);
    } catch (_) {
      state = state.copyWith(file: null, error: kUnreadableMessage);
    }
  }

  void clearFile() => state = state.copyWith(file: null, error: null);

  void setError(String message) => state = state.copyWith(error: message);

  void setMode(String mode) => state = state.copyWith(mode: mode);

  void setProject(String? id) => state = state.copyWith(projectId: id);

  void setAi(bool on) => state = state.copyWith(ai: on);

  void toggleCategory(String id, bool selected) {
    final next = <String>{...state.categories};
    if (selected) {
      next.add(id);
    } else {
      next.remove(id);
    }
    state = state.copyWith(categories: next);
  }

  /// Upload, then create the scan. Returns the scan id or null on failure.
  Future<String?> start() async {
    final file = state.file;
    if (file == null || !state.canStart) return null;
    // The AI runs only when it is ready, whatever the switch said earlier.
    final aiReady = ref.read(healthProvider).value?.ollama.ai.aiReady ?? false;
    final ai = (state.ai ?? aiReady) && aiReady;
    state = state.copyWith(busy: true, error: null, stage: 'Reading file...');
    try {
      final bytes = await file.read();
      if (bytes.length > kMaxUploadBytes) {
        state = state.copyWith(
          busy: false,
          stage: '',
          error: tooLargeMessage(bytes.length),
        );
        return null;
      }
      final api = ref.read(apiClientProvider);
      state = state.copyWith(
        stage: 'Uploading ${formatBytes(bytes.length)}...',
      );
      final upload = await api.upload(file.name, bytes);
      state = state.copyWith(stage: 'Starting scan...');
      final scanId = await api.createScan(
        uploadId: upload.uploadId,
        mode: state.mode,
        categories: state.mode == 'targeted'
            ? state.categories.toList()
            : const <String>[],
        aiTriage: ai,
        aiReview: ai,
        projectId: state.projectId,
      );
      ref.invalidate(scansProvider);
      // The new scan changes a project's history, grade and open count.
      ref.invalidate(projectsProvider);
      ref.invalidate(statsOverviewProvider);
      state = const NewScanState();
      return scanId;
    } on ApiException catch (e) {
      state = state.copyWith(busy: false, stage: '', error: e.display);
      return null;
    } catch (e) {
      state = state.copyWith(
        busy: false,
        stage: '',
        error: 'Could not read or upload the file: $e',
      );
      return null;
    }
  }
}

final newScanControllerProvider =
    NotifierProvider<NewScanController, NewScanState>(NewScanController.new);

class NewScanPage extends ConsumerStatefulWidget {
  const NewScanPage({
    super.key,
    this.initialProjectId,
    this.initialKind = 'code',
    this.kindQuery = const <String, String>{},
  });

  /// Project preselected from `/scan/new?project=<id>`.
  final String? initialProjectId;

  /// The kind from `/scan/new?kind=`: `code` or a [kScanKinds] key. A
  /// disabled or unknown kind opens Code.
  final String initialKind;

  /// The query without `kind` and `project`, handed to the kind's form.
  final KindQuery kindQuery;

  @override
  ConsumerState<NewScanPage> createState() => _NewScanPageState();
}

const String kAutomaticProjectLabel = 'Automatic (by file name)';
const String kChooseZipToRescan = 'Choose a zip to rescan';

/// Why a rescan needs the zip, and when Re-run AI is enough: VibeScan keeps
/// the extracted code for [hours] (Settings), then cleans it up.
String rescanNote(int hours) {
  final window = hours == 1 ? 'hour' : '$hours hours';
  return 'A rescan checks your latest code, so it needs the updated zip — '
      "VibeScan can't see changes made since your last upload. To refresh "
      'only the AI explanations for code scanned in the last $window, open '
      'its results and use Re-run AI.';
}

/// The Rescan header; [name] is the project's escaped title, when known.
String rescanHeader(String? name) {
  final who = name ?? 'this project';
  return 'Rescanning $who — drop the updated zip of this project';
}

const String kAiSwitchReadySubtitle =
    'The local AI checks the results after the scan, on this PC.';
const String kProjectHelper =
    'Scans of the same project share a history. Automatic groups by the '
    'zip’s name.';

/// [kind] when it is `code` or an enabled registered kind, else `code`.
String _usableKind(String kind) {
  final ui = kScanKinds[kind];
  return ui != null && ui.enabled ? kind : 'code';
}

class _NewScanPageState extends ConsumerState<NewScanPage> {
  final TextEditingController _projectText = TextEditingController();
  bool _projectMenuBuilt = false;
  late String _kind = _usableKind(widget.initialKind);

  @override
  void initState() {
    super.initState();
    _preselect();
  }

  @override
  void didUpdateWidget(NewScanPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    // The same page instance is reused when only `?project=` changes.
    if (oldWidget.initialProjectId != widget.initialProjectId) _preselect();
    if (oldWidget.initialKind != widget.initialKind) {
      _kind = _usableKind(widget.initialKind);
    }
  }

  /// Always syncs the selector with the link: `?project=` picks that project,
  /// no query clears whatever an earlier visit (Rescan) left behind, so a
  /// later upload never joins a project the user did not choose.
  void _preselect() {
    final initial = widget.initialProjectId;
    final id = (initial == null || initial.isEmpty) ? null : initial;
    // Providers cannot be modified while the tree is building.
    Future.microtask(() {
      if (mounted) _controller.setProject(id);
    });
  }

  @override
  void dispose() {
    _projectText.dispose();
    super.dispose();
  }

  NewScanController get _controller =>
      ref.read(newScanControllerProvider.notifier);

  Future<void> _start() async {
    final id = await _controller.start();
    if (id != null && mounted) context.go('/scans/$id');
  }

  /// One switch for both AI passes: on by default when the AI is ready,
  /// off and disabled with the reason when it is not.
  Widget _aiSwitch(NewScanState state) {
    final ollama = ref.watch(healthProvider).value?.ollama;
    final ready = ollama?.ai.aiReady ?? false;
    final String subtitle;
    if (ready) {
      subtitle = kAiSwitchReadySubtitle;
    } else if (ollama == null) {
      subtitle = '';
    } else {
      subtitle = aiReasonCopy(healthAiReason(ollama), version: ollama.version);
    }
    return SwitchListTile(
      key: const Key('new-scan-ai'),
      title: const Text('Explain findings with the local AI'),
      subtitle: subtitle.isEmpty ? null : Text(subtitle),
      value: (state.ai ?? ready) && ready,
      onChanged: ready && !state.busy ? _controller.setAi : null,
    );
  }

  Widget _projectSelector(NewScanState state) {
    final projects = ref.watch(projectsProvider);
    if (projects.isLoading && !projects.hasValue) {
      return const LinearProgressIndicator();
    }
    // A failed list hides quietly: Automatic (and any preselected id) remain.
    final list = projects.value ?? const <Project>[];
    final chosen = state.projectId;
    final titles = <String?, String>{
      null: kAutomaticProjectLabel,
      for (final p in list) p.id: p.title,
    };
    // An id that is not in the list (deleted, or a stale link) still submits;
    // the backend answers 404 and the error card shows its message.
    if (chosen != null && !titles.containsKey(chosen)) {
      titles[chosen] = escapeControlChars(chosen);
    }
    final label = titles[chosen]!;
    if (!_projectMenuBuilt) {
      _projectText.text = label;
      _projectMenuBuilt = true;
    } else if (_projectText.text != label) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _projectText.text = label;
      });
    }
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: DropdownMenu<String?>(
            key: const Key('new-scan-project'),
            label: const Text('Project'),
            controller: _projectText,
            initialSelection: chosen,
            expandedInsets: EdgeInsets.zero,
            enableFilter: false,
            requestFocusOnTap: false,
            enabled: !state.busy,
            dropdownMenuEntries: [
              for (final e in titles.entries)
                DropdownMenuEntry<String?>(value: e.key, label: e.value),
            ],
            onSelected: _controller.setProject,
          ),
        ),
        const SizedBox(height: 8),
        Text(kProjectHelper, style: theme.textTheme.bodySmall),
      ],
    );
  }

  /// The project a Rescan link (`?project=`) points at; null for New scan.
  String? get _rescanId {
    final id = widget.initialProjectId;
    return (id == null || id.isEmpty) ? null : id;
  }

  Widget _rescanIntro(String projectId) {
    final c = VsColors.of(context);
    final projects = ref.watch(projectsProvider).value ?? const <Project>[];
    final hours = ref.watch(settingsProvider).value?.retentionHours ?? 24;
    String? name;
    for (final p in projects) {
      if (p.id == projectId) name = p.title;
    }
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            rescanHeader(name),
            key: const Key('new-scan-rescan-header'),
            style: VsText.heading.copyWith(color: c.label),
          ),
          const SizedBox(height: 4),
          Text(
            rescanNote(hours),
            key: const Key('new-scan-rescan-note'),
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
        ],
      ),
    );
  }

  Widget _startButton(NewScanState state) {
    // A Rescan without a file asks for the zip instead of offering Start.
    if (_rescanId != null && state.file == null && !state.busy) {
      return FilledButton.icon(
        key: const Key('new-scan-start'),
        onPressed: null,
        icon: const Icon(Icons.folder_zip_outlined),
        label: const Text(kChooseZipToRescan),
      );
    }
    return FilledButton.icon(
      key: const Key('new-scan-start'),
      onPressed: state.canStart ? _start : null,
      icon: state.busy
          ? const SizedBox.square(
              dimension: 16,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : const Icon(Icons.play_arrow),
      label: Text(state.busy ? state.stage : 'Start scan'),
    );
  }

  /// Code, then every registered kind; a disabled kind's segment is greyed.
  Widget _kindSwitcher(NewScanState state) {
    return Align(
      alignment: Alignment.centerLeft,
      child: SegmentedButton<String>(
        key: const Key('new-scan-kind'),
        segments: [
          const ButtonSegment<String>(value: 'code', label: Text('Code')),
          for (final e in kScanKinds.entries)
            ButtonSegment<String>(
              value: e.key,
              label: Text(e.value.label),
              enabled: e.value.enabled,
            ),
        ],
        selected: {_kind},
        onSelectionChanged: state.busy
            ? null
            : (s) => setState(() => _kind = s.first),
      ),
    );
  }

  /// New scan for a network or email check: the switcher above its form.
  Widget _kindPage(NewScanState state, ScanKindUi kind) {
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: const Text('New scan'),
      ),
      body: SingleChildScrollView(
        padding: pagePadding(context),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _kindSwitcher(state),
            const SizedBox(height: 16),
            kind.form(context, widget.kindQuery),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(newScanControllerProvider);
    final other = kScanKinds[_kind];
    if (_kind != 'code' && other != null) return _kindPage(state, other);
    final categories = ref.watch(categoriesProvider);
    final theme = Theme.of(context);
    final error = state.error;
    final rescanId = _rescanId;
    // A plain scroll view (not a lazy ListView) so every control is built.
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: const Text('New scan'),
      ),
      body: SingleChildScrollView(
        padding: pagePadding(context),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _kindSwitcher(state),
            const SizedBox(height: 16),
            if (rescanId != null) _rescanIntro(rescanId),
            ArchiveDropZone(
              file: state.file,
              enabled: !state.busy,
              highlight: rescanId != null && state.file == null,
              onPicked: _controller.pick,
              onError: _controller.setError,
              onClear: _controller.clearFile,
            ),
            if (error != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Card(
                  key: const Key('new-scan-error'),
                  color: theme.colorScheme.errorContainer,
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: Row(
                      children: [
                        Icon(
                          Icons.error_outline,
                          color: theme.colorScheme.onErrorContainer,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            escapeControlChars(error, keepWhitespace: true),
                            style: TextStyle(
                              color: theme.colorScheme.onErrorContainer,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            const SizedBox(height: 24),
            _projectSelector(state),
            const SizedBox(height: 24),
            const SectionTitle('Mode'),
            Align(
              alignment: Alignment.centerLeft,
              child: SegmentedButton<String>(
                segments: const [
                  ButtonSegment(
                    value: 'full',
                    label: Text('Full'),
                    icon: Icon(Icons.all_inclusive),
                  ),
                  ButtonSegment(
                    value: 'targeted',
                    label: Text('Targeted'),
                    icon: Icon(Icons.filter_alt_outlined),
                  ),
                ],
                selected: {state.mode},
                onSelectionChanged: state.busy
                    ? null
                    : (s) => _controller.setMode(s.first),
              ),
            ),
            const SizedBox(height: 8),
            Text(
              state.mode == 'full'
                  ? 'Full: every detector runs; findings are grouped into '
                        'the 12 categories.'
                  : 'Targeted: pick the categories to scan for. A check mark '
                        'means a detector is available; a dash means none '
                        'is, so that category is reported as "skipped".',
              style: theme.textTheme.bodySmall,
            ),
            const SizedBox(height: 16),
            categories.when(
              loading: () => const LinearProgressIndicator(),
              error: (err, _) => ErrorCard(
                title: 'Could not load categories',
                error: err,
                onRetry: () => ref.invalidate(categoriesProvider),
              ),
              data: (items) => _CategoryChips(
                categories: items,
                selected: state.categories,
                enabled: state.mode == 'targeted' && !state.busy,
                onToggle: _controller.toggleCategory,
              ),
            ),
            const SizedBox(height: 24),
            const SectionTitle('AI'),
            _aiSwitch(state),
            const SizedBox(height: 24),
            Align(alignment: Alignment.centerLeft, child: _startButton(state)),
          ],
        ),
      ),
    );
  }
}

class _CategoryChips extends StatelessWidget {
  const _CategoryChips({
    required this.categories,
    required this.selected,
    required this.enabled,
    required this.onToggle,
  });

  final List<CategoryInfo> categories;
  final Set<String> selected;
  final bool enabled;
  final void Function(String id, bool selected) onToggle;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        for (final c in categories)
          FilterChip(
            avatar: Icon(
              c.available
                  ? Icons.check_circle_outline
                  : Icons.remove_circle_outline,
              size: 18,
              color: c.available ? scheme.primary : scheme.outline,
            ),
            label: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(categoryIcon(c.id), size: 16),
                const SizedBox(width: 6),
                Text(escapeControlChars(c.label)),
              ],
            ),
            tooltip: c.available
                ? 'Detectors: ${c.detectors.map(escapeControlChars).join(', ')}'
                : 'No detector available - coverage will be reported as '
                      '"skipped"',
            selected: selected.contains(c.id),
            onSelected: enabled ? (v) => onToggle(c.id, v) : null,
          ),
      ],
    );
  }
}
