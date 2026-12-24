import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

import '../../core/ai_copy.dart';
import '../../core/ai_models.dart';
import '../../core/explainers.dart';
import '../../core/families.dart';
import '../../core/format.dart';
import '../../core/models.dart';
import '../../core/remediation.dart';
import '../../core/theme.dart' show kCodeStyle;
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import '../../core/theme/vs_text.dart';
import '../../core/titles.dart';
import '../ai/ai_chip.dart';
import '../ai/ai_note.dart';
import 'code_view.dart';
import 'segments.dart' show isDoneStatus;

String _fileName(String? file) {
  if (file == null || file.isEmpty) return 'no file';
  return escapeControlChars(file);
}

String _loweredMessage(AiSeverityChange change) {
  final from = severityLabel(change.from);
  return 'Lowered from $from by the local AI: '
      '${escapeControlChars(change.reason)}';
}

/// The first route of an analyzer finding (`evidence.route_ids`), if any.
String? _firstRouteId(Finding f) {
  final ids = f.evidence['route_ids'];
  if (ids is! List || ids.isEmpty) return null;
  final first = ids.first;
  return first is String && first.isNotEmpty ? first : null;
}

/// `/scans/<id>/routes?route=<route>`: the Routes view with [route] expanded.
String _routeLink(Finding f, String route) {
  final scan = Uri.encodeComponent(f.scanId);
  return '/scans/$scan/routes?route=${Uri.encodeQueryComponent(route)}';
}

String _metaLine(Finding f) {
  final line = f.lineStart;
  final parts = <String>[
    _fileName(f.file),
    if (line != null) 'line $line',
    categoryLabel(f.category),
  ];
  return parts.join(' · ');
}

/// One finding in the results list. Collapsed it is a single tappable row;
/// expanded it shows why it matters, the code, the fix and the triage actions
/// in place. A 5,000-character title or a 300-character file name stays
/// inside the row: the collapsed title ellipsises at two lines, the meta line
/// at one.
class FindingRow extends StatelessWidget {
  const FindingRow({
    super.key,
    required this.finding,
    required this.expanded,
    required this.onToggle,
    required this.onTriage,
    this.busy = false,
    this.launcher,
  });

  final Finding finding;
  final bool expanded;
  final VoidCallback onToggle;
  final Future<void> Function(String status) onTriage;
  final bool busy;

  /// Tests inject a launcher; the app uses url_launcher.
  final LinkLauncher? launcher;

  @override
  Widget build(BuildContext context) {
    final f = finding;
    final severity = severityLabel(f.severity);
    final status = isDoneStatus(f.status) ? ', ${statusLabel(f.status)}' : '';
    final change = f.ai?.severityChange;
    final lowered = change == null ? '' : '. ${_loweredMessage(change)}';
    final suggestion = f.ai?.suggestion ?? false;
    final found = suggestion ? '. AI suggestion' : '';
    return Material(
      type: MaterialType.transparency,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Semantics(
            container: true,
            button: true,
            expanded: expanded,
            label: '${plainTitle(f)}. $severity$status$lowered$found',
            onTap: onToggle,
            child: InkWell(
              onTap: onToggle,
              excludeFromSemantics: true,
              borderRadius: BorderRadius.circular(VsShapes.innerRadius),
              child: _RowHeader(
                finding: f,
                expanded: expanded,
                reduceMotion: MediaQuery.disableAnimationsOf(context),
              ),
            ),
          ),
          if (expanded)
            _ExpandedBody(
              finding: f,
              onTriage: onTriage,
              busy: busy,
              launcher: launcher,
            ),
        ],
      ),
    );
  }
}

class _RowHeader extends StatelessWidget {
  const _RowHeader({
    required this.finding,
    required this.expanded,
    required this.reduceMotion,
  });

  final Finding finding;
  final bool expanded;
  final bool reduceMotion;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final f = finding;
    final ai = f.ai;
    final overflow = expanded ? TextOverflow.visible : TextOverflow.ellipsis;
    final done = isDoneStatus(f.status);
    final marks = done || (ai != null && (ai.suggestion || ai.verdict != null));
    final turnTime = reduceMotion ? Duration.zero : VsShapes.normal;
    return ConstrainedBox(
      constraints: const BoxConstraints(minHeight: VsShapes.minTarget),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 10),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            ExcludeSemantics(child: _IconTile(finding: f)),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  ExcludeSemantics(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          plainTitle(f),
                          maxLines: expanded ? null : 2,
                          overflow: overflow,
                          style: VsText.body.copyWith(
                            color: c.label,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          _metaLine(f),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: VsText.secondary.copyWith(
                            color: c.secondaryLabel,
                          ),
                        ),
                      ],
                    ),
                  ),
                  // The AI chip, the suggestion pill and the done status sit
                  // under the meta line and wrap, so a phone-width row keeps
                  // room for the title.
                  if (marks) ...[
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 8,
                      runSpacing: 4,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        if (ai != null && ai.suggestion)
                          const ExcludeSemantics(child: _AiSuggestionPill()),
                        if (ai != null && ai.verdict != null) AiChip(ai: ai),
                        if (done)
                          ExcludeSemantics(
                            child: Text(
                              statusLabel(f.status),
                              style: VsText.caption.copyWith(
                                color: c.secondaryLabel,
                              ),
                            ),
                          ),
                      ],
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(width: 8),
            ExcludeSemantics(
              child: _SeverityPill(
                severity: f.severity,
                change: ai?.severityChange,
              ),
            ),
            const SizedBox(width: 4),
            ExcludeSemantics(
              child: AnimatedRotation(
                turns: expanded ? 0.25 : 0,
                duration: turnTime,
                curve: VsShapes.ease,
                child: Icon(Icons.chevron_right, color: c.tertiaryText),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _IconTile extends StatelessWidget {
  const _IconTile({required this.finding});

  final Finding finding;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final severity = finding.severity;
    return SizedBox.square(
      dimension: 32,
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: c.pillBackground(severity),
          borderRadius: BorderRadius.circular(8),
        ),
        child: Center(
          child: Icon(
            categoryIcon(finding.category),
            size: 18,
            color: c.severityText(severity),
          ),
        ),
      ),
    );
  }
}

class _SeverityPill extends StatelessWidget {
  const _SeverityPill({required this.severity, this.change});

  final String severity;

  /// Set when the local AI lowered the severity by one step.
  final AiSeverityChange? change;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final text = c.severityText(severity);
    final lowered = change;
    final pill = DecoratedBox(
      decoration: BoxDecoration(
        color: c.pillBackground(severity),
        borderRadius: BorderRadius.circular(VsShapes.pillRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              severityLabel(severity),
              style: VsText.caption.copyWith(color: text),
            ),
            if (lowered != null) ...[
              const SizedBox(width: 2),
              Icon(Icons.arrow_downward_rounded, size: 12, color: text),
            ],
          ],
        ),
      ),
    );
    if (lowered == null) return pill;
    return Tooltip(message: _loweredMessage(lowered), child: pill);
  }
}

/// Marks a finding the local AI found itself.
class _AiSuggestionPill extends StatelessWidget {
  const _AiSuggestionPill();

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return DecoratedBox(
      key: const Key('ai-suggestion-pill'),
      decoration: BoxDecoration(
        color: c.tint.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(VsShapes.pillRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
        child: Text(
          'AI suggestion',
          style: VsText.caption.copyWith(color: c.tintText),
        ),
      ),
    );
  }
}

class _ExpandedBody extends StatelessWidget {
  const _ExpandedBody({
    required this.finding,
    required this.onTriage,
    required this.busy,
    required this.launcher,
  });

  final Finding finding;
  final Future<void> Function(String status) onTriage;
  final bool busy;
  final LinkLauncher? launcher;

  void _triage(String status) {
    unawaited(onTriage(status));
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final f = finding;
    final parts = splitRemediation(f.remediation);
    final hasContext = f.context.isNotEmpty;
    final codeLines = hasContext
        ? f.context
        : const LineSplitter().convert(f.snippet);
    final firstLine = hasContext ? contextFirstLine(f) : f.lineStart ?? 1;
    final reopen = isDoneStatus(f.status);
    final family = familyFor(f.ruleId)?.id;
    final fix = parts.fix.isNotEmpty ? parts.fix : kExplainers[family]?.avoid;
    final ai = f.ai;
    final aiWhy = ai?.explanation?.trim() ?? '';
    final aiFix = ai?.fix?.trim() ?? '';
    final pattern = Uri.encodeComponent(family ?? 'rule:${f.ruleId}');
    final route = _firstRouteId(f);
    return Padding(
      padding: const EdgeInsets.fromLTRB(52, 0, 8, 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (ai != null && ai.suggestion)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Text(
                kAiSuggestionNote,
                style: VsText.secondary.copyWith(color: c.secondaryLabel),
              ),
            ),
          if (aiWhy.isNotEmpty) ...[
            const AiCaption(kAiExplainedCaption),
            Text(
              escapeControlChars(aiWhy, keepWhitespace: true),
              style: VsText.body.copyWith(color: c.label),
            ),
          ] else if (parts.why.isNotEmpty)
            Text(parts.why, style: VsText.body.copyWith(color: c.label)),
          if (ai != null && ai.verdict != null)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(
                verdictSentence(ai),
                key: const Key('ai-verdict-line'),
                style: VsText.secondary.copyWith(color: c.secondaryLabel),
              ),
            ),
          if (codeLines.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: CodeView(
                lines: codeLines,
                firstLine: firstLine,
                language: highlightLanguageFor(f.file),
                highlightStart: f.lineStart,
                highlightEnd: f.lineEnd,
              ),
            ),
          if (aiFix.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: _FixBox(
                text: escapeControlChars(aiFix, keepWhitespace: true),
                fromAi: true,
              ),
            )
          else if (fix != null && fix.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: _FixBox(text: fix),
            ),
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                if (reopen)
                  OutlinedButton(
                    key: const Key('triage-reopen'),
                    onPressed: busy ? null : () => _triage('open'),
                    child: const Text('Reopen'),
                  )
                else ...[
                  FilledButton(
                    key: const Key('triage-fixed'),
                    onPressed: busy ? null : () => _triage('fixed'),
                    child: const Text('Mark as fixed'),
                  ),
                  OutlinedButton(
                    key: const Key('triage-false-positive'),
                    onPressed: busy ? null : () => _triage('false_positive'),
                    child: const Text('Not an issue'),
                  ),
                ],
              ],
            ),
          ),
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton(
              key: const Key('row-pattern-link'),
              onPressed: () =>
                  context.push('/patterns/$pattern?finding=${f.id}'),
              child: const Text('About this pattern'),
            ),
          ),
          if (route != null)
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton(
                key: const Key('finding-view-route'),
                onPressed: () => context.push(_routeLink(f, route)),
                child: const Text('View route'),
              ),
            ),
          _ScannerDetails(finding: f, link: parts.link, launcher: launcher),
        ],
      ),
    );
  }
}

class _FixBox extends StatelessWidget {
  const _FixBox({required this.text, this.fromAi = false});

  final String text;

  /// An AI-written fix: monospace, with a caption saying who wrote it.
  final bool fromAi;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: c.fixBackground,
        borderRadius: BorderRadius.circular(VsShapes.innerRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('FIX', style: VsText.groupLabel.copyWith(color: c.fixText)),
            const SizedBox(height: 4),
            if (fromAi) ...[
              AiCaption(kAiFixCaption, color: c.fixText),
              Text(text, style: kCodeStyle.copyWith(color: c.fixText)),
            ] else
              Text(text, style: VsText.body.copyWith(color: c.fixText)),
          ],
        ),
      ),
    );
  }
}

/// Rule id, scanner, confidence, the raw text and the evidence, folded away
/// until the reader asks for them.
class _ScannerDetails extends StatefulWidget {
  const _ScannerDetails({
    required this.finding,
    required this.link,
    required this.launcher,
  });

  final Finding finding;
  final Uri? link;
  final LinkLauncher? launcher;

  @override
  State<_ScannerDetails> createState() => _ScannerDetailsState();
}

class _ScannerDetailsState extends State<_ScannerDetails> {
  bool _open = false;

  void _toggle() => setState(() => _open = !_open);

  void _openDocs(Uri link) {
    final target = link.toString();
    unawaited(openExternalLink(context, target, launcher: widget.launcher));
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final f = widget.finding;
    final link = widget.link;
    final ai = f.ai;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Semantics(
          container: true,
          button: true,
          expanded: _open,
          label: 'Scanner details',
          onTap: _toggle,
          excludeSemantics: true,
          child: InkWell(
            onTap: _toggle,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minHeight: VsShapes.minTarget),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Transform.rotate(
                    angle: _open ? math.pi / 2 : 0,
                    child: Icon(Icons.chevron_right, color: c.tintText),
                  ),
                  const SizedBox(width: 4),
                  Text(
                    'Scanner details',
                    style: VsText.secondary.copyWith(color: c.tintText),
                  ),
                ],
              ),
            ),
          ),
        ),
        if (_open) ...[
          _DetailLine(label: 'Rule', value: escapeControlChars(f.ruleId)),
          _DetailLine(label: 'Scanner', value: detectorLabel(f.sourceTool)),
          _DetailLine(
            label: 'Confidence',
            value: escapeControlChars(f.confidence),
          ),
          _DetailLine(label: 'Title', value: escapeControlChars(f.title)),
          if (f.remediation.isNotEmpty)
            _DetailLine(
              label: 'Remediation',
              value: escapeControlChars(f.remediation, keepWhitespace: true),
            ),
          const SizedBox(height: 8),
          EvidenceTable(evidence: f.evidence),
          if (ai != null) AiDetails(ai: ai, findingId: f.id),
          if (link != null)
            TextButton(
              onPressed: () => _openDocs(link),
              child: const Text('Open scanner documentation'),
            ),
        ],
      ],
    );
  }
}

class _DetailLine extends StatelessWidget {
  const _DetailLine({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 104,
            child: Text(
              label,
              style: VsText.caption.copyWith(color: c.secondaryLabel),
            ),
          ),
          Expanded(
            child: Text(
              value,
              style: VsText.secondary.copyWith(color: c.label),
            ),
          ),
        ],
      ),
    );
  }
}
