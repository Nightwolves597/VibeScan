/// Hand-written models mirroring the backend JSON shapes (interface contract,
/// "API JSON shapes"). Parsing is lenient: missing or mistyped fields fall back
/// to safe defaults so one odd row never blanks a whole screen.
library;

import 'package:flutter/foundation.dart' show immutable;

import 'ai_models.dart';
import 'status.dart' show coverageReasonCopy, dominantCoverageReasonCode;

/// Shown with an incomplete scan that found no source files to scan.
const String kNoSourceFilesReason =
    'No supported source files were found (this milestone scans Python .py '
    'files only)';

/// Shown with an incomplete targeted scan whose categories have no detector.
const String kNoDetectorReason =
    'None of the selected categories has a detector in this milestone (it '
    'scans Python .py files with Bandit only)';

final RegExp _zoneSuffix = RegExp(r'(Z|[+-]\d{2}:?\d{2})$');

/// Parses an ISO-8601 timestamp. Pydantic serialises naive datetimes without a
/// zone; the backend always works in UTC, so zone-less strings are read as UTC.
DateTime? parseUtc(Object? value) {
  if (value is! String || value.isEmpty) return null;
  final text = _zoneSuffix.hasMatch(value) ? value : '${value}Z';
  return DateTime.tryParse(text)?.toUtc();
}

const String _c1 = r'\u007F-\u009F';
const String _bidi =
    r'\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\u206A-\u206F\uFEFF';
final RegExp _unsafeChars = RegExp('[\\u0000-\\u001F$_c1$_bidi]');

/// Unicode tag characters (U+E0000-E007F) are invisible and live outside the
/// BMP, so they need their own code-point-aware pattern.
final RegExp _tagChars = RegExp(r'[\u{E0000}-\u{E007F}]', unicode: true);

/// Replaces control characters (C0, DEL, C1), zero-width characters, bidi
/// overrides/isolates, deprecated format characters and Unicode tag characters
/// with a visible `\uXXXX` escape (`\u{XXXXX}` outside the BMP). File names and
/// snippets come from uploaded archives, so a name hiding behind a
/// right-to-left override must never be rendered raw. With [keepWhitespace]
/// tab, line feed and carriage return are kept (for multi-line snippets); file
/// names should leave it off.
String escapeControlChars(String text, {bool keepWhitespace = false}) {
  final basic = text.replaceAllMapped(_unsafeChars, (m) {
    final unit = m[0]!.codeUnitAt(0);
    if (keepWhitespace && (unit == 0x09 || unit == 0x0A || unit == 0x0D)) {
      return m[0]!;
    }
    return '\\u${unit.toRadixString(16).toUpperCase().padLeft(4, '0')}';
  });
  return basic.replaceAllMapped(_tagChars, (m) {
    final point = m[0]!.runes.first;
    return '\\u{${point.toRadixString(16).toUpperCase()}}';
  });
}

/// True when [text] holds a character the contract forbids in names: C0, DEL,
/// C1, U+061C, zero-width and direction marks and isolates, U+FEFF and the
/// Unicode tag block. The same rule as [escapeControlChars] escapes.
bool hasForbiddenControls(String text) {
  return _unsafeChars.hasMatch(text) || _tagChars.hasMatch(text);
}

int _int(Object? v, [int fallback = 0]) {
  if (v is num) return v.toInt();
  if (v is String) return int.tryParse(v) ?? fallback;
  return fallback;
}

int? _intOrNull(Object? v) => v is num ? v.toInt() : null;

double _double(Object? v, [double fallback = 0]) {
  return v is num ? v.toDouble() : fallback;
}

double? _doubleOrNull(Object? v) => v is num ? v.toDouble() : null;

bool _bool(Object? v, [bool fallback = false]) => v is bool ? v : fallback;

bool? _boolOrNull(Object? v) => v is bool ? v : null;

String _str(Object? v, [String fallback = '']) {
  if (v is String) return v;
  return v == null ? fallback : v.toString();
}

String? _strOrNull(Object? v) => v is String ? v : null;

List<String> _strList(Object? v) {
  if (v is! List) return const <String>[];
  return v.map((e) => e.toString()).toList(growable: false);
}

Map<String, Object?> _map(Object? v) {
  if (v is! Map) return <String, Object?>{};
  return Map<String, Object?>.from(v);
}

/// A copy of [v] when it is a JSON object, else null.
Map<String, Object?>? _mapOrNull(Object? v) {
  return v is Map ? Map<String, Object?>.from(v) : null;
}

Map<String, int> _intMap(Object? v) {
  if (v is! Map) return <String, int>{};
  return v.map((k, val) => MapEntry(k.toString(), _int(val)));
}

Map<String, String> _strMap(Object? v) {
  if (v is! Map) return <String, String>{};
  return v.map((k, val) => MapEntry(k.toString(), _str(val)));
}

/// A map of parsed objects; entries whose value is not a map are skipped.
Map<String, T> _entryMap<T>(Object? v, T Function(Map<String, Object?>) parse) {
  if (v is! Map) return <String, T>{};
  final out = <String, T>{};
  for (final e in v.entries) {
    final value = e.value;
    if (value is Map) out[e.key.toString()] = parse(_map(value));
  }
  return out;
}

List<T> _list<T>(Object? v, T Function(Map<String, Object?>) parse) {
  if (v is! List) return <T>[];
  return v
      .whereType<Map<Object?, Object?>>()
      .map((e) => parse(_map(e)))
      .toList(growable: false);
}

@immutable
class OllamaHealth {
  const OllamaHealth({
    required this.reachable,
    this.version,
    this.model,
    this.tokS,
    required this.cpuOnly,
    this.ai = const OllamaAi(),
  });

  final bool reachable;
  final String? version;
  final String? model;
  final double? tokS;
  final bool cpuOnly;

  /// The AI readiness fields (installed models, version gate, reason code).
  final OllamaAi ai;

  factory OllamaHealth.fromJson(Map<String, Object?> json) {
    return OllamaHealth(
      reachable: _bool(json['reachable']),
      version: _strOrNull(json['version']),
      model: _strOrNull(json['model']),
      tokS: _doubleOrNull(json['tok_s']),
      cpuOnly: _bool(json['cpu_only'], true),
      ai: OllamaAi.fromJson(json),
    );
  }
}

@immutable
class ToolHealth {
  const ToolHealth({
    required this.available,
    this.version,
    this.reason,
    this.rulesAvailable,
    this.ruleCount,
    this.rulesFetchedAt,
  });

  final bool available;
  final String? version;
  final String? reason;

  /// Semgrep only: whether the vendored rules are usable; null when absent.
  final bool? rulesAvailable;

  /// Semgrep only: number of vendored rules; null when unknown.
  final int? ruleCount;

  /// Semgrep only: when the rules were fetched (ISO-8601 UTC); null when unknown.
  final String? rulesFetchedAt;

  factory ToolHealth.fromJson(Map<String, Object?> json) {
    return ToolHealth(
      available: _bool(json['available']),
      version: _strOrNull(json['version']),
      reason: _strOrNull(json['reason']),
      rulesAvailable: _boolOrNull(json['rules_available']),
      ruleCount: _intOrNull(json['rule_count']),
      rulesFetchedAt: _strOrNull(json['rules_fetched_at']),
    );
  }
}

@immutable
class Health {
  const Health({
    required this.status,
    required this.db,
    required this.schemaOk,
    required this.dataDir,
    required this.ollama,
    required this.semgrep,
    required this.bandit,
  });

  final String status;
  final bool db;
  final bool schemaOk;
  final String dataDir;
  final OllamaHealth ollama;
  final ToolHealth semgrep;
  final ToolHealth bandit;

  factory Health.fromJson(Map<String, Object?> json) {
    return Health(
      status: _str(json['status'], 'unknown'),
      db: _bool(json['db']),
      schemaOk: _bool(json['schema_ok']),
      dataDir: _str(json['data_dir']),
      ollama: OllamaHealth.fromJson(_map(json['ollama'])),
      semgrep: ToolHealth.fromJson(_map(json['semgrep'])),
      bandit: ToolHealth.fromJson(_map(json['bandit'])),
    );
  }

  /// Everything a Full scan with AI needs (Semgrep is optional by design).
  bool get healthy => db && schemaOk && bandit.available && ollama.reachable;
}

@immutable
class CategoryInfo {
  const CategoryInfo({
    required this.id,
    required this.label,
    required this.owasp,
    required this.description,
    required this.available,
    required this.detectors,
  });

  final String id;
  final String label;
  final String owasp;
  final String description;
  final bool available;
  final List<String> detectors;

  factory CategoryInfo.fromJson(Map<String, Object?> json) {
    return CategoryInfo(
      id: _str(json['id']),
      label: _str(json['label']),
      owasp: _str(json['owasp']),
      description: _str(json['description']),
      available: _bool(json['available']),
      detectors: _strList(json['detectors']),
    );
  }
}

@immutable
class UploadSkipped {
  const UploadSkipped({required this.name, required this.reason});

  final String name;
  final String reason;

  factory UploadSkipped.fromJson(Map<String, Object?> json) {
    return UploadSkipped(
      name: _str(json['name']),
      reason: _str(json['reason']),
    );
  }
}

@immutable
class UploadResult {
  const UploadResult({
    required this.uploadId,
    required this.displayName,
    required this.sizeBytes,
    required this.sha256,
    required this.kind,
    required this.entryCount,
    required this.declaredBytes,
    required this.skipped,
    required this.nestedArchives,
  });

  final String uploadId;
  final String displayName;
  final int sizeBytes;
  final String sha256;
  final String kind;
  final int entryCount;
  final int declaredBytes;
  final List<UploadSkipped> skipped;
  final List<String> nestedArchives;

  factory UploadResult.fromJson(Map<String, Object?> json) {
    return UploadResult(
      uploadId: _str(json['upload_id']),
      displayName: _str(json['display_name']),
      sizeBytes: _int(json['size_bytes']),
      sha256: _str(json['sha256']),
      kind: _str(json['kind']),
      entryCount: _int(json['entry_count']),
      declaredBytes: _int(json['declared_bytes']),
      skipped: _list(json['skipped'], UploadSkipped.fromJson),
      nestedArchives: _strList(json['nested_archives']),
    );
  }
}

@immutable
class ScanEvent {
  const ScanEvent({
    this.ts,
    required this.phase,
    required this.level,
    required this.message,
    this.progressPct,
    this.type,
    this.findingId,
    this.title,
    this.severity,
    this.file,
    this.line,
  });

  final DateTime? ts;
  final String phase;
  final String level;
  final String message;
  final int? progressPct;

  /// `'finding'` for a finding event, `'egress'` for an outbound connection
  /// of a network or email scan (R72), `null` for a plain log event.
  final String? type;
  final int? findingId;
  final String? title;
  final String? severity;
  final String? file;
  final int? line;

  factory ScanEvent.fromJson(Map<String, Object?> json) {
    return ScanEvent(
      ts: parseUtc(json['ts']),
      phase: _str(json['phase']),
      level: _str(json['level'], 'info'),
      message: _str(json['message']),
      progressPct: _intOrNull(json['progress_pct']),
      type: _strOrNull(json['type']),
      findingId: _intOrNull(json['finding_id']),
      title: _strOrNull(json['title']),
      severity: _strOrNull(json['severity']),
      file: _strOrNull(json['file']),
      line: _intOrNull(json['line']),
    );
  }

  /// True for an `egress` event; [file] then holds the address.
  bool get isEgress => type == 'egress';

  /// Non-null iff this is a `finding` event that names a finding id.
  FindingEvent? get findingEvent {
    final id = findingId;
    if (type != 'finding' || id == null) return null;
    return FindingEvent(
      findingId: id,
      title: title ?? message,
      severity: severity ?? 'info',
      file: file,
      line: line,
    );
  }
}

/// A finding announced live while its scan is still running.
@immutable
class FindingEvent {
  const FindingEvent({
    required this.findingId,
    required this.title,
    required this.severity,
    this.file,
    this.line,
  });

  final int findingId;
  final String title;
  final String severity;
  final String? file;
  final int? line;
}

@immutable
class TopFinding {
  const TopFinding({
    required this.title,
    required this.severity,
    required this.category,
    this.file,
    this.lineStart,
  });

  final String title;
  final String severity;
  final String category;
  final String? file;
  final int? lineStart;

  factory TopFinding.fromJson(Map<String, Object?> json) {
    return TopFinding(
      title: _str(json['title']),
      severity: _str(json['severity'], 'info'),
      category: _str(json['category'], 'uncategorised'),
      file: _strOrNull(json['file']),
      lineStart: _intOrNull(json['line_start']),
    );
  }
}

/// One language's row in `summary.languages` (the results footer).
@immutable
class LanguageCoverage {
  const LanguageCoverage({
    required this.files,
    required this.skipped,
    required this.scanned,
    this.scanners = const <String>[],
    required this.status,
    this.reason,
  });

  final int files;
  final int skipped;
  final int scanned;
  final List<String> scanners;

  /// `ran`, `partial` or `not_scanned`.
  final String status;

  /// A coverage reason code; null when nothing explains the status.
  final String? reason;

  factory LanguageCoverage.fromJson(Map<String, Object?> json) {
    return LanguageCoverage(
      files: _int(json['files']),
      skipped: _int(json['skipped']),
      scanned: _int(json['scanned']),
      scanners: _strList(json['scanners']),
      status: _str(json['status'], 'not_scanned'),
      reason: _strOrNull(json['reason']),
    );
  }
}

@immutable
class ScannerRun {
  const ScannerRun({this.status, this.skipCode});

  /// `ran`, `partial` or `skipped`.
  final String? status;
  final String? skipCode;

  factory ScannerRun.fromJson(Map<String, Object?> json) {
    return ScannerRun(
      status: _strOrNull(json['status']),
      skipCode: _strOrNull(json['skip_code']),
    );
  }
}

/// `compute_summary()` output stored in `Scan.summary_json`.
///
/// [grade] is `null` and [incomplete] is `true` when no category actually ran
/// (nothing was scanned). Such a scan must be shown as "Incomplete scan",
/// never as an A; use [isIncomplete] rather than testing either field alone.
@immutable
class RiskSummary {
  const RiskSummary({
    required this.risk,
    this.grade,
    this.incomplete = false,
    required this.bySeverity,
    required this.byCategory,
    required this.total,
    required this.top,
    required this.scannerErrors,
    this.byStatus = const <String, int>{},
    this.coverageReasons = const <String, String>{},
    this.filesScanned,
    this.languages = const <String, LanguageCoverage>{},
    this.byTool = const <String, int>{},
    this.corroborated = 0,
    this.scanners = const <String, ScannerRun>{},
    this.raw = const <String, Object?>{},
  });

  final double risk;
  final String? grade;
  final bool incomplete;
  final Map<String, int> bySeverity;
  final Map<String, int> byCategory;
  final int total;
  final List<TopFinding> top;
  final List<String> scannerErrors;

  /// Findings per triage status (`open`, `confirmed`, `fixed`, ...); empty for
  /// summaries that predate `by_status`.
  final Map<String, int> byStatus;

  /// Reason code per skipped or n/a category; empty for older summaries.
  final Map<String, String> coverageReasons;

  /// Files the scanner stage was given; null when the backend does not say.
  final int? filesScanned;

  /// Coverage per language (M2); empty for scans that predate it.
  final Map<String, LanguageCoverage> languages;

  /// Findings per detector (`bandit`, `semgrep`, `analyzer`); empty for old scans.
  final Map<String, int> byTool;

  /// Findings reported by more than one detector.
  final int corroborated;

  /// How each scanner ran, from `scanner`; empty for old scans.
  final Map<String, ScannerRun> scanners;

  /// The whole summary map, for the keys a scan kind adds (`network`,
  /// `email`, `routes`); empty when built without JSON.
  final Map<String, Object?> raw;

  factory RiskSummary.fromJson(Map<String, Object?> json) {
    return RiskSummary(
      risk: _double(json['risk']),
      grade: _strOrNull(json['grade']),
      incomplete: _bool(json['incomplete']),
      bySeverity: _intMap(json['by_severity']),
      byCategory: _intMap(json['by_category']),
      total: _int(json['total']),
      top: _list(json['top'], TopFinding.fromJson),
      scannerErrors: _strList(json['scanner_errors']),
      byStatus: _intMap(json['by_status']),
      coverageReasons: _strMap(json['coverage_reasons']),
      filesScanned: _intOrNull(json['files_scanned']),
      languages: _entryMap(json['languages'], LanguageCoverage.fromJson),
      byTool: _intMap(json['by_tool']),
      corroborated: _int(json['corroborated']),
      scanners: _entryMap(json['scanner'], ScannerRun.fromJson),
      raw: Map<String, Object?>.unmodifiable(json),
    );
  }

  /// True when there is no grade to show (flagged incomplete or grade absent).
  bool get isIncomplete => incomplete || grade == null;
}

@immutable
class ScanSummary {
  const ScanSummary({
    required this.id,
    this.uploadId,
    this.displayName,
    required this.mode,
    required this.categories,
    required this.status,
    required this.phase,
    required this.progressPct,
    this.createdAt,
    this.startedAt,
    this.finishedAt,
    this.error,
    this.summary,
    this.coverage,
    required this.events,
    this.projectId,
    this.projectName,
    this.ai,
    this.waitingFor,
    this.codeAvailable = true,
    this.kind = 'code',
    this.target,
    this.network,
    this.email,
  });

  final String id;
  final String? uploadId;
  final String? displayName;
  final String mode;
  final List<String> categories;
  final String status;
  final String phase;
  final int progressPct;
  final DateTime? createdAt;
  final DateTime? startedAt;
  final DateTime? finishedAt;
  final String? error;
  final RiskSummary? summary;
  final Map<String, String>? coverage;
  final List<ScanEvent> events;
  final String? projectId;
  final String? projectName;

  /// The local AI follow-up job; null when the scan never asked for AI.
  final ScanAi? ai;

  /// What a queued scan waits behind; null when nothing.
  final WaitingFor? waitingFor;

  /// False once the extracted code is gone (the retention clean-up removed
  /// it): Re-run AI then has nothing to read. Older backends omit it (true).
  final bool codeAvailable;

  /// `code`, `network` or `email`; scans from older backends are `code`.
  final String kind;

  /// What a non-code scan checks (`ScanOut.target`); null for code scans.
  final Map<String, Object?>? target;

  /// The network result block (`ScanOut.network`); null unless kind network.
  final Map<String, Object?>? network;

  /// The email result block (`ScanOut.email`); null unless kind email.
  final Map<String, Object?>? email;

  factory ScanSummary.fromJson(Map<String, Object?> json) {
    final summary = json['summary'];
    final coverage = json['coverage'];
    return ScanSummary(
      id: _str(json['id']),
      uploadId: _strOrNull(json['upload_id']),
      displayName: _strOrNull(json['display_name']),
      mode: _str(json['mode'], 'full'),
      categories: _strList(json['categories']),
      status: _str(json['status'], 'queued'),
      phase: _str(json['phase'], 'queued'),
      progressPct: _int(json['progress_pct']).clamp(0, 100).toInt(),
      createdAt: parseUtc(json['created_at']),
      startedAt: parseUtc(json['started_at']),
      finishedAt: parseUtc(json['finished_at']),
      error: _strOrNull(json['error']),
      summary: summary is Map ? RiskSummary.fromJson(_map(summary)) : null,
      coverage: coverage is Map ? _strMap(coverage) : null,
      events: _list(json['events'], ScanEvent.fromJson),
      projectId: _strOrNull(json['project_id']),
      projectName: _strOrNull(json['project_name']),
      ai: ScanAi.tryParse(json['ai']),
      waitingFor: WaitingFor.tryParse(json['waiting_for']),
      codeAvailable: _bool(json['code_available'], true),
      kind: _str(json['kind'], 'code'),
      target: _mapOrNull(json['target']),
      network: _mapOrNull(json['network']),
      email: _mapOrNull(json['email']),
    );
  }

  /// True for an uploaded-code scan (every scan before the M3/M5/M6 kinds).
  bool get isCode => kind == 'code';

  bool get isActive => status == 'queued' || status == 'running';

  /// True when nothing ran and nothing was found: no category has a "ran" or
  /// "partial" coverage, at least one was skipped and the total is 0. The
  /// usual cause is an upload without any supported source file.
  bool get noSupportedSourceFiles {
    final cov = coverage;
    final total = summary?.total;
    if (cov == null || total != 0) return false;
    final idle = cov.values.every((v) => v == 'skipped' || v == 'n/a');
    return idle && cov.containsValue('skipped');
  }

  /// Why an incomplete scan has no grade, or `null` (complete scan, or no
  /// specific reason known). The reason codes of the skipped categories come
  /// first (most common code, ties by code order); the first scanner error
  /// (escaped) is shown only when there is no code. Older summaries without
  /// codes fall back to the no-detector / no-source-files wording.
  String? get incompleteReason {
    final s = summary;
    if (s == null || !s.isIncomplete) return null;
    final code = dominantCoverageReasonCode(s.coverageReasons, coverage);
    if (code != null) return coverageReasonCopy(code);
    if (s.scannerErrors.isNotEmpty) {
      return escapeControlChars(s.scannerErrors.first);
    }
    if (!noSupportedSourceFiles) return null;
    return mode == 'targeted' ? kNoDetectorReason : kNoSourceFilesReason;
  }

  /// Upload name (control and bidi characters escaped) or "Scan" plus the short id.
  String get title {
    final name = displayName;
    if (name != null && name.isNotEmpty) return escapeControlChars(name);
    return 'Scan ${id.length > 8 ? id.substring(0, 8) : id}';
  }
}

@immutable
class Finding {
  const Finding({
    required this.id,
    required this.scanId,
    required this.category,
    required this.title,
    required this.severity,
    this.severityStatic,
    this.severityAi,
    required this.confidence,
    this.cwe,
    this.owasp,
    this.file,
    this.lineStart,
    this.lineEnd,
    required this.snippet,
    required this.context,
    required this.evidence,
    required this.remediation,
    required this.sourceTool,
    required this.ruleId,
    this.aiVerdict,
    this.grounded,
    required this.status,
    this.note,
    this.statusChangedAt,
    this.resolvedAt,
    this.ai,
  });

  final int id;
  final String scanId;
  final String category;
  final String title;
  final String severity;
  final String? severityStatic;
  final String? severityAi;
  final String confidence;
  final String? cwe;
  final String? owasp;
  final String? file;
  final int? lineStart;
  final int? lineEnd;
  final String snippet;
  final List<String> context;
  final Map<String, Object?> evidence;
  final String remediation;
  final String sourceTool;
  final String ruleId;
  final String? aiVerdict;
  final bool? grounded;
  final String status;
  final String? note;

  /// When the status last changed (`status_changed_at`), null if never.
  final DateTime? statusChangedAt;

  /// When a rescan no longer found it (`resolved_at`), null while present.
  final DateTime? resolvedAt;

  /// What the local AI said about this finding; null when nothing.
  final FindingAi? ai;

  factory Finding.fromJson(Map<String, Object?> json) {
    return Finding(
      id: _int(json['id']),
      scanId: _str(json['scan_id']),
      category: _str(json['category'], 'uncategorised'),
      title: _str(json['title'], '(untitled finding)'),
      severity: _str(json['severity'], 'info'),
      severityStatic: _strOrNull(json['severity_static']),
      severityAi: _strOrNull(json['severity_ai']),
      confidence: _str(json['confidence'], 'low'),
      cwe: _strOrNull(json['cwe']),
      owasp: _strOrNull(json['owasp']),
      file: _strOrNull(json['file']),
      lineStart: _intOrNull(json['line_start']),
      lineEnd: _intOrNull(json['line_end']),
      snippet: _str(json['snippet']),
      context: _strList(json['context']),
      evidence: _map(json['evidence']),
      remediation: _str(json['remediation']),
      sourceTool: _str(json['source_tool'], 'analyzer'),
      ruleId: _str(json['rule_id']),
      aiVerdict: _strOrNull(json['ai_verdict']),
      grounded: _boolOrNull(json['grounded']),
      status: _str(json['status'], 'open'),
      note: _strOrNull(json['note']),
      statusChangedAt: parseUtc(json['status_changed_at']),
      resolvedAt: parseUtc(json['resolved_at']),
      ai: FindingAi.tryParse(json['ai']),
    );
  }

  /// "app.py:12", "docker-compose.yml" or "no file" (network/email findings).
  /// The file name is escaped (see [escapeControlChars]); [file] stays raw.
  String get location {
    final f = file;
    if (f == null || f.isEmpty) return 'no file';
    final shown = escapeControlChars(f);
    final l = lineStart;
    return l == null ? shown : '$shown:$l';
  }
}

/// Where [f] is: `file:line` (or the file alone) for a code finding, else the
/// `evidence.location` of a network or email finding, else "no file". Both
/// are escaped (see [escapeControlChars]).
String findingLocation(Finding f) {
  final file = f.file;
  if (file != null && file.isNotEmpty) return f.location;
  final where = f.evidence['location'];
  if (where is String && where.isNotEmpty) return escapeControlChars(where);
  return 'no file';
}

@immutable
class FindingsPage {
  const FindingsPage({required this.total, required this.items});

  final int total;
  final List<Finding> items;

  factory FindingsPage.fromJson(Map<String, Object?> json) {
    return FindingsPage(
      total: _int(json['total']),
      items: _list(json['items'], Finding.fromJson),
    );
  }
}

@immutable
class AppSettings {
  const AppSettings({
    this.modelTag,
    required this.aiForceCpu,
    required this.allowDnsLive,
    required this.aiTimeBudgetMin,
    required this.retentionHours,
    this.theme = 'system',
    this.glass = 'floating',
    this.displayName = '',
    this.networkEnabled = true,
  });

  final String? modelTag;
  final bool aiForceCpu;
  final bool allowDnsLive;
  final int aiTimeBudgetMin;
  final int retentionHours;

  /// `system | light | dark`.
  final String theme;

  /// `off | floating | everywhere`.
  final String glass;
  final String displayName;

  /// Whether network checks may run (`network_enabled`, on by default).
  final bool networkEnabled;

  factory AppSettings.fromJson(Map<String, Object?> json) {
    return AppSettings(
      modelTag: _strOrNull(json['model_tag']),
      aiForceCpu: _bool(json['ai_force_cpu'], true),
      allowDnsLive: _bool(json['allow_dns_live']),
      aiTimeBudgetMin: _int(json['ai_time_budget_min'], 10),
      retentionHours: _int(json['retention_hours'], 24),
      theme: _str(json['theme'], 'system'),
      glass: _str(json['glass'], 'floating'),
      displayName: _str(json['display_name']),
      networkEnabled: _bool(json['network_enabled'], true),
    );
  }

  Map<String, Object?> toJson() {
    return <String, Object?>{
      'model_tag': modelTag,
      'ai_force_cpu': aiForceCpu,
      'allow_dns_live': allowDnsLive,
      'ai_time_budget_min': aiTimeBudgetMin,
      'retention_hours': retentionHours,
      'theme': theme,
      'glass': glass,
      'display_name': displayName,
      'network_enabled': networkEnabled,
    };
  }
}

/// One project: a named series of scans of the same code (contract addendum).
@immutable
class Project {
  const Project({
    required this.id,
    required this.name,
    this.createdAt,
    this.scanCount = 0,
    this.latestScanId,
    this.latestStatus,
    this.latestGrade,
    this.grades = const <String?>[],
    this.firstGrade,
    this.lastScannedAt,
    this.openCount = 0,
  });

  final String id;
  final String name;
  final DateTime? createdAt;
  final int scanCount;
  final String? latestScanId;
  final String? latestStatus;
  final String? latestGrade;

  /// Oldest to newest, at most 8 kept; null is a scan without a grade.
  final List<String?> grades;
  final String? firstGrade;
  final DateTime? lastScannedAt;
  final int openCount;

  factory Project.fromJson(Map<String, Object?> json) {
    final raw = json['grades'];
    final grades = <String?>[
      if (raw is List)
        for (final g in raw) g is String ? g : null,
    ];
    return Project(
      id: _str(json['id']),
      name: _str(json['name']),
      createdAt: parseUtc(json['created_at']),
      scanCount: _int(json['scan_count']),
      latestScanId: _strOrNull(json['latest_scan_id']),
      latestStatus: _strOrNull(json['latest_status']),
      latestGrade: _strOrNull(json['latest_grade']),
      grades: List<String?>.unmodifiable(
        grades.length > 8 ? grades.sublist(grades.length - 8) : grades,
      ),
      firstGrade: _strOrNull(json['first_grade']),
      lastScannedAt: parseUtc(json['last_scanned_at']),
      openCount: _int(json['open_count']),
    );
  }

  /// Project name with control and bidi characters escaped.
  String get title => escapeControlChars(name);
}

/// One row of `top_rules` in `GET /api/stats/overview`.
@immutable
class TopRule {
  const TopRule({
    required this.ruleId,
    required this.scanner,
    required this.count,
    required this.title,
    this.sampleFindingId,
  });

  final String ruleId;
  final String scanner;
  final int count;
  final String title;

  /// A finding of this rule in the latest scan, for the pattern explainer.
  final int? sampleFindingId;

  factory TopRule.fromJson(Map<String, Object?> json) {
    return TopRule(
      ruleId: _str(json['rule_id']),
      scanner: _str(json['scanner']),
      count: _int(json['count']),
      title: _str(json['title']),
      sampleFindingId: _intOrNull(json['sample_finding_id']),
    );
  }
}

/// `GET /api/stats/overview`: the numbers behind Home's "At a glance".
@immutable
class StatsOverview {
  const StatsOverview({
    this.hasScans = false,
    this.openBySeverity = const <String, int>{},
    this.fixedLast7Days = 0,
    this.topRules = const <TopRule>[],
    this.projectCount = 0,
    this.bestGrade,
    this.worstGrade,
  });

  final bool hasScans;
  final Map<String, int> openBySeverity;
  final int fixedLast7Days;
  final List<TopRule> topRules;
  final int projectCount;
  final String? bestGrade;
  final String? worstGrade;

  factory StatsOverview.fromJson(Map<String, Object?> json) {
    final projects = _map(json['projects']);
    return StatsOverview(
      hasScans: _bool(json['has_scans']),
      openBySeverity: _intMap(json['open_by_severity']),
      fixedLast7Days: _int(json['fixed_last_7_days']),
      topRules: _list(json['top_rules'], TopRule.fromJson),
      projectCount: _int(projects['count']),
      bestGrade: _strOrNull(projects['best_grade']),
      worstGrade: _strOrNull(projects['worst_grade']),
    );
  }
}

/// `GET /api/projects/{id}`: the project plus its scans, newest first.
@immutable
class ProjectDetail {
  const ProjectDetail({required this.project, required this.scans});

  final Project project;
  final List<ScanSummary> scans;

  factory ProjectDetail.fromJson(Map<String, Object?> json) {
    return ProjectDetail(
      project: Project.fromJson(json),
      scans: _list(json['scans'], ScanSummary.fromJson),
    );
  }
}
