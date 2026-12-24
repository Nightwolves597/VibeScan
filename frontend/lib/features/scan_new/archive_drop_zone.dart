import 'dart:typed_data';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

const String kDropTitle = 'Drop a project zip here to scan it';
const String kChooseFile = 'or choose a file';
const String kDropLimits = 'up to 200 MB · nothing leaves this computer';

/// The zone's semantics label (spec section 9.1, verbatim).
const String kDropZoneSentence = '$kDropTitle · $kChooseFile · $kDropLimits';

const String kOversizeAdvice =
    'Zip only your source folder; skip node_modules, .venv, .git and build '
    'output';
const String kUnreadableMessage =
    'Could not read that file. Choose or drop a single .zip, .tgz, .tar or '
    '.tar.gz archive (folders are not supported).';
const String kSingleArchiveMessage =
    'Drop a single archive file (.zip, .tgz, .tar or .tar.gz).';

String tooLargeMessage(int size) =>
    'That file is ${formatBytes(size)}, over the 200 MB limit. '
    '$kOversizeAdvice';

/// A file chosen via drag-and-drop or the picker. Bytes are read lazily so an
/// oversized file is rejected without loading it into memory.
class PickedArchive {
  const PickedArchive({
    required this.name,
    required this.size,
    required this.read,
  });

  final String name;
  final int size;
  final Future<Uint8List> Function() read;
}

/// The drop zone and file chooser shared by Home and New scan.
class ArchiveDropZone extends StatefulWidget {
  const ArchiveDropZone({
    super.key,
    required this.onPicked,
    required this.onError,
    this.file,
    this.onClear,
    this.enabled = true,
    this.highlight = false,
  });

  final void Function(PickedArchive file) onPicked;
  final void Function(String message) onError;
  final PickedArchive? file;
  final VoidCallback? onClear;
  final bool enabled;

  /// Tints the border to draw the eye (a Rescan waiting for its zip).
  final bool highlight;

  @override
  State<ArchiveDropZone> createState() => _ArchiveDropZoneState();
}

class _ArchiveDropZoneState extends State<ArchiveDropZone> {
  bool _dragging = false;

  Future<void> _pickFile() async {
    try {
      final picked = await FilePicker.pickFile(
        type: FileType.custom,
        allowedExtensions: const ['zip', 'tgz', 'tar', 'gz'],
      );
      if (picked == null) return;
      final size = await picked.length();
      if (!mounted) return;
      if (size == null) {
        final name = escapeControlChars(picked.name);
        widget.onError('Could not read the size of $name.');
        return;
      }
      final file = PickedArchive(
        name: picked.name,
        size: size,
        read: picked.readAsBytes,
      );
      widget.onPicked(file);
    } catch (_) {
      if (mounted) widget.onError(kUnreadableMessage);
    }
  }

  Future<void> _onDrop(DropDoneDetails details) async {
    try {
      if (details.files.length != 1) {
        widget.onError(kSingleArchiveMessage);
        return;
      }
      final dropped = details.files.first;
      final size = await dropped.length();
      if (!mounted) return;
      final file = PickedArchive(
        name: dropped.name,
        size: size,
        read: dropped.readAsBytes,
      );
      widget.onPicked(file);
    } catch (_) {
      if (mounted) widget.onError(kUnreadableMessage);
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final picked = widget.file;
    final String label;
    final List<Widget> children;
    if (picked == null) {
      label = kDropZoneSentence;
      children = _emptyContent(c);
    } else {
      final name = escapeControlChars(picked.name);
      label = 'Chosen file: $name, ${formatBytes(picked.size)}';
      children = _chosenContent(c, picked);
    }
    final active = _dragging && widget.enabled;
    final fill = active ? c.tint.withValues(alpha: 0.08) : c.surface;
    final edge = active || widget.highlight ? c.tint : c.separator;
    final reduceMotion = MediaQuery.disableAnimationsOf(context);
    final fade = reduceMotion ? Duration.zero : VsShapes.fast;
    return DropTarget(
      enable: widget.enabled,
      onDragEntered: (_) => setState(() => _dragging = true),
      onDragExited: (_) => setState(() => _dragging = false),
      onDragDone: (details) {
        setState(() => _dragging = false);
        _onDrop(details);
      },
      child: Semantics(
        container: true,
        label: label,
        child: AnimatedContainer(
          duration: fade,
          width: double.infinity,
          padding: const EdgeInsets.all(24),
          decoration: BoxDecoration(
            color: fill,
            borderRadius: BorderRadius.circular(VsShapes.panelRadius),
            border: Border.all(color: edge, width: 1.5),
          ),
          child: Column(mainAxisSize: MainAxisSize.min, children: children),
        ),
      ),
    );
  }

  List<Widget> _emptyContent(VsColors c) {
    return [
      ExcludeSemantics(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.cloud_upload_outlined, size: 32, color: c.tintText),
            const SizedBox(height: 8),
            Text(
              kDropTitle,
              textAlign: TextAlign.center,
              style: VsText.heading.copyWith(color: c.label),
            ),
          ],
        ),
      ),
      TextButton(
        onPressed: widget.enabled ? _pickFile : null,
        style: TextButton.styleFrom(
          foregroundColor: c.tintText,
          minimumSize: const Size.square(VsShapes.minTarget),
        ),
        child: const Text(kChooseFile),
      ),
      ExcludeSemantics(
        child: Text(
          kDropLimits,
          textAlign: TextAlign.center,
          style: VsText.secondary.copyWith(color: c.secondaryLabel),
        ),
      ),
    ];
  }

  List<Widget> _chosenContent(VsColors c, PickedArchive picked) {
    // The name is user-controlled: escape bidi and control characters.
    final name = escapeControlChars(picked.name);
    return [
      ExcludeSemantics(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.folder_zip_outlined, size: 32, color: c.tintText),
            const SizedBox(height: 8),
            Text(
              name,
              textAlign: TextAlign.center,
              style: VsText.heading.copyWith(color: c.label),
            ),
            Text(
              formatBytes(picked.size),
              style: VsText.secondary.copyWith(color: c.secondaryLabel),
            ),
          ],
        ),
      ),
      const SizedBox(height: 4),
      Wrap(
        alignment: WrapAlignment.center,
        spacing: 8,
        children: [
          TextButton(
            onPressed: widget.enabled ? _pickFile : null,
            child: const Text('Choose another'),
          ),
          TextButton(
            onPressed: widget.enabled ? widget.onClear : null,
            child: const Text('Remove'),
          ),
        ],
      ),
    ];
  }
}
