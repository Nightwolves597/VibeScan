/// One status vocabulary for every scan surface (spec section 6): the state
/// of a scan, its label and reason, the coverage copy and the tile and label
/// widgets that show them.
library;

import 'package:flutter/material.dart';

import 'brand/sonar_mark.dart';
import 'format.dart';
import 'models.dart';
import 'theme/vs_colors.dart';
import 'theme/vs_text.dart';

enum ScanState { issues, clean, nothingScanned, failed, cancelled, running }

/// Open and confirmed findings; `total` for legacy summaries without
/// `by_status`.
int openCount(RiskSummary s) {
  if (s.byStatus.isEmpty) return s.total;
  return (s.byStatus['open'] ?? 0) + (s.byStatus['confirmed'] ?? 0);
}

/// Maps a scan onto its state (plan decision 2).
ScanState scanStateOf(ScanSummary scan) {
  switch (scan.status) {
    case 'queued':
    case 'running':
      return ScanState.running;
    case 'failed':
      return ScanState.failed;
    case 'cancelled':
      return ScanState.cancelled;
    case 'done':
      final summary = scan.summary;
      if (summary == null || summary.isIncomplete) {
        return ScanState.nothingScanned;
      }
      return openCount(summary) > 0 ? ScanState.issues : ScanState.clean;
    default:
      return ScanState.failed;
  }
}

/// A project's state from its latest scan (same open-vs-handled rule as
/// [scanStateOf]); null when it has none.
ScanState? projectStateOf(Project p) {
  switch (p.latestStatus) {
    case null:
      return null;
    case 'queued':
    case 'running':
      return ScanState.running;
    case 'failed':
      return ScanState.failed;
    case 'cancelled':
      return ScanState.cancelled;
    case 'done':
      if (p.latestGrade == null) return ScanState.nothingScanned;
      return p.openCount > 0 ? ScanState.issues : ScanState.clean;
    default:
      return ScanState.failed;
  }
}

/// Reason codes in tie-break order (contract addendum).
const List<String> kCoverageReasonCodes = <String>[
  'no_detector',
  'scanner_unavailable',
  'no_python_files',
  'all_files_skipped',
  'no_output',
  'not_applicable',
  'targeted_excluded',
  'semgrep_unavailable',
  'rules_missing',
  'no_supported_files',
  'no_framework_detected',
  'framework_unsupported',
];

/// Frontend copy per coverage reason code (contract addendum, verbatim).
const Map<String, String> kCoverageReasonCopy = <String, String>{
  'no_detector': 'no detector yet',
  'scanner_unavailable': 'Bandit unavailable — run setup again',
  'no_python_files': 'no Python files found',
  'all_files_skipped': 'every Python file was skipped',
  'no_output': 'the scanner produced no output',
  'not_applicable': 'not applicable to uploads',
  'targeted_excluded': 'not selected',
  'semgrep_unavailable': "Semgrep isn't available on this PC",
  'rules_missing': 'Semgrep rules not downloaded — run setup again',
  'no_supported_files': 'no files Semgrep or Bandit can read',
  'no_framework_detected': 'no web framework recognised',
  'framework_unsupported': "some web frameworks aren't analysed yet",
};

/// The copy for [code]; an unknown code is shown escaped.
String coverageReasonCopy(String code) =>
    kCoverageReasonCopy[code] ?? escapeControlChars(code);

int _codeOrder(String code) {
  final i = kCoverageReasonCodes.indexOf(code);
  return i < 0 ? kCoverageReasonCodes.length : i;
}

/// Reason codes by frequency (most common first), ties by
/// [kCoverageReasonCodes] order, unknown codes last in name order.
List<MapEntry<String, int>> _rankedCodes(Iterable<String> codes) {
  final counts = <String, int>{};
  for (final code in codes) {
    counts[code] = (counts[code] ?? 0) + 1;
  }
  final entries = counts.entries.toList();
  entries.sort((a, b) {
    final byCount = b.value.compareTo(a.value);
    if (byCount != 0) return byCount;
    final byOrder = _codeOrder(a.key).compareTo(_codeOrder(b.key));
    return byOrder != 0 ? byOrder : a.key.compareTo(b.key);
  });
  return entries;
}

/// The most common reason code among skipped categories (all reason keys
/// when [coverage] is null or has no skipped category); null without codes.
String? dominantCoverageReasonCode(
  Map<String, String> reasons,
  Map<String, String>? coverage,
) {
  if (reasons.isEmpty) return null;
  var keys = reasons.keys;
  if (coverage != null) {
    final skipped = reasons.keys.where((k) => coverage[k] == 'skipped');
    if (skipped.isNotEmpty) keys = skipped;
  }
  final ranked = _rankedCodes(keys.map((k) => reasons[k]!));
  return ranked.isEmpty ? null : ranked.first.key;
}

String _plural(int n, String one, String many) => n == 1 ? one : many;

/// Short verdict text for a scan (spec section 6).
String scanStateLabel(ScanSummary scan) {
  switch (scanStateOf(scan)) {
    case ScanState.issues:
      final s = scan.summary!;
      final open = openCount(s);
      final issues = '$open ${_plural(open, 'issue', 'issues')}';
      if (open == s.total) {
        final parts = [
          for (final sev in kSeverityOrder)
            if ((s.bySeverity[sev] ?? 0) > 0) '${s.bySeverity[sev]} $sev',
        ];
        return parts.isEmpty ? issues : '$issues · ${parts.join(', ')}';
      }
      return '$issues · ${s.total - open} handled';
    case ScanState.clean:
      final total = scan.summary!.total;
      return total == 0 ? 'Clean' : 'Clean · $total handled';
    case ScanState.nothingScanned:
      return 'Nothing scanned';
    case ScanState.failed:
      return 'Failed';
    case ScanState.cancelled:
      return 'Cancelled';
    case ScanState.running:
      return 'Scanning · ${scan.progressPct} %';
  }
}

/// Why a scan is "Nothing scanned" or "Failed"; null for every other state.
String? scanStateReason(ScanSummary scan) {
  switch (scanStateOf(scan)) {
    case ScanState.nothingScanned:
      return scan.incompleteReason ??
          'No category could run, so nothing was checked.';
    case ScanState.failed:
      final error = scan.error;
      if (error == null || error.isEmpty) {
        return 'The scan stopped with an error.';
      }
      return escapeControlChars(error);
    case ScanState.issues:
    case ScanState.clean:
    case ScanState.cancelled:
    case ScanState.running:
      return null;
  }
}

/// What to do next after a failed or cancelled scan.
String failureHint(ScanSummary scan) {
  if (scan.status == 'cancelled') {
    return 'You cancelled this scan. Nothing from the upload was kept '
        'except this record - start a new scan whenever you are ready.';
  }
  final error = (scan.error ?? '').toLowerCase();
  const archiveMarkers = <String>[
    'archive',
    'too_many_files',
    'too_large',
    'encrypted',
  ];
  if (archiveMarkers.any(error.contains)) {
    return 'The archive was rejected. Zip only your source folder (no '
        'node_modules, build output, .git or nested archives) and try again.';
  }
  return 'Check the backend terminal or data/logs/ for details, then start '
      'a new scan. If it keeps failing, run setup.cmd / setup.sh again.';
}

/// "Coverage: 1 ran, 2 skipped" from `ScanSummary.coverage`
/// (`{category: ran | partial | skipped | n/a}`); null when there is none.
/// The legacy footer for scans without `coverage_reasons`.
String? coverageText(Map<String, String>? coverage) {
  if (coverage == null || coverage.isEmpty) return null;
  final counts = <String, int>{};
  for (final status in coverage.values) {
    counts[status] = (counts[status] ?? 0) + 1;
  }
  const known = <String>['ran', 'partial', 'skipped', 'n/a'];
  final order = <String>[
    for (final k in known)
      if (counts.containsKey(k)) k,
    ...(counts.keys.where((k) => !known.contains(k)).toList()..sort()),
  ];
  final parts = [
    for (final k in order) '${counts[k]} ${escapeControlChars(k)}',
  ];
  return 'Coverage: ${parts.join(', ')}';
}

String _checksLine(MapEntry<String, int> e, String outcome) {
  final noun = _plural(e.value, 'check', 'checks');
  final copy = coverageReasonCopy(e.key);
  return '${e.value} $noun $outcome ($copy)';
}

/// The checks footer (plan decision 6), e.g. `3 checks skipped (no detector
/// yet) · 1 check skipped (not applicable to uploads)`; reasons of `partial`
/// categories follow as `3 checks partly ran (copy)`. The legacy
/// [coverageText] without reason codes; null when there is nothing to say.
String? coverageFooter(ScanSummary scan) {
  final reasons = scan.summary?.coverageReasons ?? const <String, String>{};
  if (reasons.isEmpty) return coverageText(scan.coverage);
  final coverage = scan.coverage ?? const <String, String>{};
  final skipped = <String>[];
  final partial = <String>[];
  for (final MapEntry(:key, :value) in reasons.entries) {
    if (coverage[key] == 'partial') {
      partial.add(value);
    } else {
      skipped.add(value);
    }
  }
  final parts = <String>[
    for (final e in _rankedCodes(skipped)) _checksLine(e, 'skipped'),
    for (final e in _rankedCodes(partial)) _checksLine(e, 'partly ran'),
  ];
  return parts.join(' · ');
}

/// `8 of 12 checks ran`; null when the scan has no coverage map.
String? checksRanText(ScanSummary scan) {
  final cov = scan.coverage;
  if (cov == null || cov.isEmpty) return null;
  final ran = cov.values.where((v) => v == 'ran' || v == 'partial').length;
  return '$ran of ${cov.length} checks ran';
}

/// Fill colour of a grade (A ok, B low, C medium, D high, else critical).
Color gradeColor(VsColors c, String grade) => switch (grade) {
  'A' => c.ok,
  'B' => c.low,
  'C' => c.medium,
  'D' => c.high,
  _ => c.critical,
};

/// Grade colour that passes AA as text.
Color gradeTextColor(VsColors c, String grade) => switch (grade) {
  'A' => c.fixText,
  'B' => c.lowText,
  'C' => c.mediumText,
  'D' => c.highText,
  _ => c.criticalText,
};

/// The square glyph tile of a scan state: grade letter, tick, `!`, cross,
/// stop or the Sonar mark while scanning. Colour is never the only signal.
class StatusTile extends StatelessWidget {
  const StatusTile({
    super.key,
    required this.state,
    this.grade,
    this.progressPct = 0,
    this.size = 40,
  });

  factory StatusTile.forScan(ScanSummary scan, {Key? key, double size = 40}) {
    return StatusTile(
      key: key,
      state: scanStateOf(scan),
      grade: scan.summary?.grade,
      progressPct: scan.progressPct,
      size: size,
    );
  }

  final ScanState state;
  final String? grade;
  final int progressPct;
  final double size;

  String get _semanticLabel => switch (state) {
    ScanState.issues => grade == null ? 'Issues' : 'Grade $grade',
    ScanState.clean => 'Clean',
    ScanState.nothingScanned => 'Nothing scanned',
    ScanState.failed => 'Failed',
    ScanState.cancelled => 'Cancelled',
    ScanState.running => 'Scanning $progressPct percent',
  };

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final glyphStyle = VsText.heading.copyWith(
      fontSize: size * 0.45,
      fontWeight: FontWeight.w700,
      height: 1,
    );
    final iconSize = size * 0.55;
    final Color? fill;
    final Widget glyph;
    switch (state) {
      case ScanState.issues:
        final letter = grade ?? '!';
        final tone = gradeColor(c, letter).withValues(alpha: 0.12);
        fill = Color.alphaBlend(tone, c.surface);
        glyph = Text(
          letter,
          style: glyphStyle.copyWith(color: gradeTextColor(c, letter)),
        );
      case ScanState.clean:
        fill = c.fixBackground;
        glyph = Icon(Icons.check_rounded, color: c.ok, size: iconSize);
      case ScanState.nothingScanned:
        fill = c.amberBackground;
        glyph = Text('!', style: glyphStyle.copyWith(color: c.amberText));
      case ScanState.failed:
        fill = c.failedBackground;
        glyph = Icon(Icons.close_rounded, color: c.critical, size: iconSize);
      case ScanState.cancelled:
        fill = Color.alphaBlend(c.separator, c.surface);
        glyph = Icon(
          Icons.stop_rounded,
          color: c.secondaryLabel,
          size: iconSize,
        );
      case ScanState.running:
        fill = null;
        glyph = SonarMark(size: size * 0.7, progress: progressPct / 100);
    }
    return Semantics(
      label: _semanticLabel,
      excludeSemantics: true,
      child: Container(
        width: size,
        height: size,
        alignment: Alignment.center,
        decoration: BoxDecoration(
          color: fill,
          borderRadius: BorderRadius.circular(10),
        ),
        child: glyph,
      ),
    );
  }
}

/// The scan's verdict text and, for "Nothing scanned" and "Failed", its
/// reason on a second line.
class StatusLabel extends StatelessWidget {
  const StatusLabel({super.key, required this.scan, this.showReason = true});

  final ScanSummary scan;
  final bool showReason;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final state = scanStateOf(scan);
    final reason = showReason ? scanStateReason(scan) : null;
    final reasonColor = state == ScanState.failed
        ? c.criticalText
        : c.amberText;
    return MergeSemantics(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            scanStateLabel(scan),
            style: VsText.body.copyWith(color: c.label),
          ),
          if (reason != null)
            Text(reason, style: VsText.secondary.copyWith(color: reasonColor)),
        ],
      ),
    );
  }
}

/// A is 4 ... F is 0; null for no grade (or anything that is not a grade).
int? gradeRank(String? g) => switch (g) {
  'A' => 4,
  'B' => 3,
  'C' => 2,
  'D' => 1,
  'F' => 0,
  _ => null,
};

/// Rank of the last graded entry minus rank of the first one; null with
/// fewer than two graded entries. For the sparkline shape only: the capped
/// `Project.grades` list does not start at the first scan.
int? gradeDelta(List<String?> grades) {
  final ranks = <int>[];
  for (final grade in grades) {
    final rank = gradeRank(grade);
    if (rank != null) ranks.add(rank);
  }
  if (ranks.length < 2) return null;
  return ranks.last - ranks.first;
}

/// How far a project moved since its first scan, from the server's
/// `first_grade` and `latest_grade`; null when either is missing.
int? projectGradeDelta(Project p) {
  final first = gradeRank(p.firstGrade);
  final latest = gradeRank(p.latestGrade);
  if (first == null || latest == null) return null;
  return latest - first;
}
