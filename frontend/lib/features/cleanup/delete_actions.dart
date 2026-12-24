import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/api_client.dart';
import '../../core/appearance.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/theme/glass.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';

const String kActiveCancelled = 'Queued or running scans are cancelled.';

/// The tail of every delete question; [active] adds that queued or running
/// scans are cancelled (the bulk endpoint cancels them first).
String deleteConsequence({
  bool active = false,
  String removed = 'Their findings and AI explanations are removed.',
}) {
  const end = 'This cannot be undone.';
  return active ? '$removed $kActiveCancelled $end' : '$removed $end';
}

/// "Delete flask-vibe.zip scanned 2 h ago? …" (the title is already escaped).
String deleteScanQuestion(ScanSummary scan, DateTime now) {
  final when = relativeTime(scan.createdAt, now: now);
  final tail = deleteConsequence(
    active: scan.isActive,
    removed: 'Its findings and AI explanations are removed.',
  );
  return 'Delete ${scan.title} scanned $when? $tail';
}

String scansCountText(int n) => n == 1 ? '1 scan' : '$n scans';

/// "Delete 3 scans? …"
String deleteScansQuestion(int n, {bool active = false}) {
  return 'Delete ${scansCountText(n)}? ${deleteConsequence(active: active)}';
}

/// "Delete shop and its 4 scans? …" (the title is already escaped).
String deleteProjectQuestion(Project project, {bool active = false}) {
  final n = project.scanCount;
  final scans = n == 0 ? '' : ' and its ${scansCountText(n)}';
  final tail = deleteConsequence(active: active);
  return 'Delete ${project.title}$scans? $tail';
}

/// Every list a deleted scan can appear in: Home, Projects, every project's
/// page and At a glance. Takes the container (read before any await) so it
/// still works when the row that asked has left the tree.
void invalidateScanLists(ProviderContainer container) {
  container.invalidate(scansProvider);
  container.invalidate(projectsProvider);
  container.invalidate(statsOverviewProvider);
  container.invalidate(projectProvider);
}

/// Deletes [ids] through `POST /api/scans/delete`, at most [kBulkDeleteMax]
/// per call; returns how many the backend deleted.
Future<int> deleteScansInPages(ApiClient api, List<String> ids) async {
  var deleted = 0;
  for (var i = 0; i < ids.length; i += kBulkDeleteMax) {
    final page = ids.skip(i).take(kBulkDeleteMax).toList();
    deleted += (await api.deleteScans(page)).deleted;
  }
  return deleted;
}

/// Asks before a destructive [action]. Cancel closes without calling it; a
/// failure keeps the dialog open with the escaped message and its hint.
/// Resolves to true once [action] has succeeded.
Future<bool> confirmDelete(
  BuildContext context, {
  required String title,
  required String message,
  required String confirmLabel,
  required Future<void> Function() action,
}) async {
  final done = await showVsDialog<bool>(
    context,
    builder: (_) => _ConfirmDeleteDialog(
      title: title,
      message: message,
      confirmLabel: confirmLabel,
      action: action,
    ),
  );
  return done ?? false;
}

/// The "Delete scan" question for one scan; on success the scan lists are
/// refreshed. Resolves to true when the scan was deleted.
Future<bool> confirmDeleteScan(
  BuildContext context,
  WidgetRef ref,
  ScanSummary scan,
) {
  final api = ref.read(apiClientProvider);
  final now = ref.read(clockProvider)();
  final container = ProviderScope.containerOf(context, listen: false);
  return confirmDelete(
    context,
    title: 'Delete scan?',
    message: deleteScanQuestion(scan, now),
    confirmLabel: 'Delete',
    action: () async {
      // A queued or running scan goes through the bulk endpoint, which
      // cancels it first; the single DELETE would refuse a running one.
      if (scan.isActive) {
        await api.deleteScans([scan.id]);
      } else {
        await api.deleteScan(scan.id);
      }
      invalidateScanLists(container);
    },
  );
}

class _ConfirmDeleteDialog extends StatefulWidget {
  const _ConfirmDeleteDialog({
    required this.title,
    required this.message,
    required this.confirmLabel,
    required this.action,
  });

  final String title;
  final String message;
  final String confirmLabel;
  final Future<void> Function() action;

  @override
  State<_ConfirmDeleteDialog> createState() => _ConfirmDeleteDialogState();
}

class _ConfirmDeleteDialogState extends State<_ConfirmDeleteDialog> {
  bool _busy = false;
  String? _error;

  Future<void> _confirm() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    String? failure;
    try {
      await widget.action();
    } on ApiException catch (e) {
      failure = escapeControlChars(e.display);
    } catch (_) {
      failure = 'Could not delete. Try again.';
    }
    if (!mounted) return;
    if (failure != null) {
      setState(() {
        _busy = false;
        _error = failure;
      });
      return;
    }
    Navigator.of(context).pop(true);
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final error = _error;
    const size = Size(VsShapes.minTarget, VsShapes.minTarget);
    // No Escape or barrier tap while the delete is in flight.
    return PopScope(
      canPop: !_busy,
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.title, style: VsText.heading.copyWith(color: c.label)),
            const SizedBox(height: 8),
            Text(
              widget.message,
              key: const Key('confirm-delete-message'),
              style: VsText.body.copyWith(color: c.label),
            ),
            if (error != null) ...[
              const SizedBox(height: 8),
              Text(
                error,
                key: const Key('confirm-delete-error'),
                style: VsText.secondary.copyWith(color: c.criticalText),
              ),
            ],
            const SizedBox(height: 16),
            Wrap(
              alignment: WrapAlignment.end,
              spacing: 8,
              runSpacing: 8,
              children: [
                TextButton(
                  key: const Key('confirm-delete-cancel'),
                  style: TextButton.styleFrom(minimumSize: size),
                  onPressed: _busy ? null : () => Navigator.of(context).pop(),
                  child: const Text('Cancel'),
                ),
                // Destructive: the label is red, never the fill (contrast).
                TextButton(
                  key: const Key('confirm-delete-ok'),
                  style: TextButton.styleFrom(
                    minimumSize: size,
                    foregroundColor: c.criticalText,
                    textStyle: VsText.body.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  onPressed: _busy ? null : _confirm,
                  child: Text(widget.confirmLabel),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

/// The trailing "more" menu of a scan row: Delete scan.
class ScanRowMenu extends ConsumerWidget {
  const ScanRowMenu({super.key, required this.scan, this.onDeleted});

  final ScanSummary scan;

  /// Runs after a successful delete (e.g. leave the deleted scan's page).
  final VoidCallback? onDeleted;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final c = VsColors.of(context);
    return PopupMenuButton<String>(
      key: Key('scan-menu-${scan.id}'),
      tooltip: 'More',
      icon: Icon(Icons.more_horiz, color: c.secondaryLabel),
      onSelected: (_) async {
        final deleted = await confirmDeleteScan(context, ref, scan);
        if (deleted) onDeleted?.call();
      },
      itemBuilder: (_) => [
        PopupMenuItem<String>(
          key: Key('scan-delete-${scan.id}'),
          value: 'delete',
          child: Row(
            children: [
              Icon(Icons.delete_outline, color: c.criticalText),
              const SizedBox(width: 12),
              Text('Delete scan', style: TextStyle(color: c.criticalText)),
            ],
          ),
        ),
      ],
    );
  }
}
