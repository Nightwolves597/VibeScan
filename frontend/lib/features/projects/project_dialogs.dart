import 'package:flutter/material.dart';

import '../../core/api_client.dart';
import '../../core/models.dart';
import '../../core/theme/glass.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

const int kMaxProjectNameLength = 80;

/// Null when [name] is acceptable, else the message to show. Lengths count
/// code points, and the forbidden characters are the contract's one rule.
String? validateProjectName(String name) {
  final trimmed = name.trim();
  if (trimmed.isEmpty) return 'Enter a name.';
  if (trimmed.runes.length > kMaxProjectNameLength) {
    return 'Use at most 80 characters.';
  }
  if (hasForbiddenControls(name)) {
    return 'Names can’t contain control or direction characters.';
  }
  return null;
}

/// What a failed call shows inside a dialog: the escaped API message.
String _failureText(Object error, String fallback) {
  if (error is ApiException) return escapeControlChars(error.display);
  return fallback;
}

/// Asks for a new project name. [save] performs the rename; while it throws
/// the dialog stays open and shows the escaped message. Resolves to the saved
/// (trimmed) name, or null when cancelled.
Future<String?> showRenameDialog(
  BuildContext context, {
  required String current,
  Future<void> Function(String name)? save,
}) {
  return showVsDialog<String>(
    context,
    builder: (_) => _RenameDialog(current: current, save: save),
  );
}

/// Asks which project to merge [source] into. [onMerge] performs the merge
/// and returns the target project; while it throws the dialog stays open and
/// shows the escaped message. Resolves to the merged project, or null when
/// cancelled.
Future<Project?> showMergeDialog(
  BuildContext context, {
  required Project source,
  required List<Project> others,
  Future<Project> Function(Project target)? onMerge,
}) {
  return showVsDialog<Project>(
    context,
    builder: (_) =>
        _MergeDialog(source: source, others: others, onMerge: onMerge),
  );
}

class _DialogActions extends StatelessWidget {
  const _DialogActions({
    required this.cancelKey,
    required this.confirmKey,
    required this.confirmLabel,
    required this.onConfirm,
  });

  final Key cancelKey;
  final Key confirmKey;
  final String confirmLabel;
  final VoidCallback? onConfirm;

  @override
  Widget build(BuildContext context) {
    const size = Size(VsShapes.minTarget, VsShapes.minTarget);
    return Wrap(
      alignment: WrapAlignment.end,
      spacing: 8,
      runSpacing: 8,
      children: [
        TextButton(
          key: cancelKey,
          style: TextButton.styleFrom(minimumSize: size),
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: confirmKey,
          style: FilledButton.styleFrom(minimumSize: size),
          onPressed: onConfirm,
          child: Text(confirmLabel),
        ),
      ],
    );
  }
}

class _RenameDialog extends StatefulWidget {
  const _RenameDialog({required this.current, required this.save});

  final String current;
  final Future<void> Function(String name)? save;

  @override
  State<_RenameDialog> createState() => _RenameDialogState();
}

class _RenameDialogState extends State<_RenameDialog> {
  late final TextEditingController _controller;
  bool _touched = false;
  bool _busy = false;
  String? _apiError;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.current);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  String? get _error {
    final invalid = _touched ? validateProjectName(_controller.text) : null;
    return invalid ?? _apiError;
  }

  void _edited() {
    setState(() {
      _touched = true;
      _apiError = null;
    });
  }

  Future<void> _submit() async {
    if (validateProjectName(_controller.text) != null) {
      _edited();
      return;
    }
    final name = _controller.text.trim();
    final save = widget.save;
    if (save != null) {
      setState(() {
        _busy = true;
        _apiError = null;
      });
      String? failure;
      try {
        await save(name);
      } catch (e) {
        failure = _failureText(e, 'Could not rename the project. Try again.');
      }
      if (!mounted) return;
      if (failure != null) {
        setState(() {
          _busy = false;
          _apiError = failure;
        });
        return;
      }
    }
    Navigator.of(context).pop(name);
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            'Rename project',
            style: VsText.heading.copyWith(color: c.label),
          ),
          const SizedBox(height: 12),
          TextField(
            key: const Key('rename-field'),
            controller: _controller,
            autofocus: true,
            enabled: !_busy,
            maxLength: kMaxProjectNameLength,
            decoration: InputDecoration(
              labelText: 'Project name',
              errorText: _error,
              errorMaxLines: 3,
            ),
            onChanged: (_) => _edited(),
            onSubmitted: (_) => _submit(),
          ),
          const SizedBox(height: 12),
          _DialogActions(
            cancelKey: const Key('rename-cancel'),
            confirmKey: const Key('rename-save'),
            confirmLabel: 'Save',
            onConfirm: _busy ? null : _submit,
          ),
        ],
      ),
    );
  }
}

class _MergeDialog extends StatefulWidget {
  const _MergeDialog({
    required this.source,
    required this.others,
    required this.onMerge,
  });

  final Project source;
  final List<Project> others;
  final Future<Project> Function(Project target)? onMerge;

  @override
  State<_MergeDialog> createState() => _MergeDialogState();
}

class _MergeDialogState extends State<_MergeDialog> {
  Project? _chosen;
  bool _busy = false;
  String? _error;

  Future<void> _submit() async {
    final target = _chosen;
    if (target == null) return;
    final merge = widget.onMerge;
    if (merge == null) {
      Navigator.of(context).pop(target);
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    Project? merged;
    String? failure;
    try {
      merged = await merge(target);
    } catch (e) {
      failure = _failureText(e, 'Could not merge the projects. Try again.');
    }
    if (!mounted) return;
    if (merged == null) {
      setState(() {
        _busy = false;
        _error = failure;
      });
      return;
    }
    Navigator.of(context).pop(merged);
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final name = widget.source.title;
    final error = _error;
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            'Merge into another project',
            style: VsText.heading.copyWith(color: c.label),
          ),
          const SizedBox(height: 8),
          Text(
            'Scans from $name move into the project you pick. '
            'Future uploads named $name land there too.',
            style: VsText.secondary.copyWith(color: c.secondaryLabel),
          ),
          const SizedBox(height: 12),
          if (widget.others.isEmpty)
            Text(
              'There is no other project to merge into.',
              style: VsText.body.copyWith(color: c.label),
            )
          else
            Flexible(
              child: SingleChildScrollView(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    for (final p in widget.others)
                      _ChoiceRow(
                        key: Key('merge-option-${p.id}'),
                        label: p.title,
                        selected: identical(_chosen, p),
                        onTap: _busy ? null : () => setState(() => _chosen = p),
                      ),
                  ],
                ),
              ),
            ),
          if (error != null) ...[
            const SizedBox(height: 8),
            Text(
              error,
              style: VsText.secondary.copyWith(color: c.criticalText),
            ),
          ],
          const SizedBox(height: 12),
          _DialogActions(
            cancelKey: const Key('merge-cancel'),
            confirmKey: const Key('merge-confirm'),
            confirmLabel: 'Merge',
            onConfirm: _chosen == null || _busy ? null : _submit,
          ),
        ],
      ),
    );
  }
}

/// One radio-style choice. Built from an icon and [InkWell] so it makes no
/// use of the Radio widgets whose API is moving.
class _ChoiceRow extends StatelessWidget {
  const _ChoiceRow({
    super.key,
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return Semantics(
      inMutuallyExclusiveGroup: true,
      checked: selected,
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: VsShapes.minTarget),
          child: Row(
            children: [
              Icon(
                selected
                    ? Icons.radio_button_checked
                    : Icons.radio_button_unchecked,
                color: selected ? c.tintText : c.secondaryLabel,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  label,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: VsText.body.copyWith(color: c.label),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
