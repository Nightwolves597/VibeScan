/// Models for the local AI layer (M4), mirroring the contract's
/// `FindingAiOut`, `ScanAiOut`, `WaitingForOut`, `AiStatusOut` and
/// `AiCallsOut`. Parsing is lenient: missing or mistyped fields fall back to
/// safe defaults. This file does not import `models.dart` (which imports it).
library;

import 'package:flutter/foundation.dart' show immutable;

final RegExp _zoneSuffix = RegExp(r'(Z|[+-]\d{2}:?\d{2})$');

DateTime? _utc(Object? value) {
  if (value is! String || value.isEmpty) return null;
  final text = _zoneSuffix.hasMatch(value) ? value : '${value}Z';
  return DateTime.tryParse(text)?.toUtc();
}

int _int(Object? v, [int fallback = 0]) {
  if (v is num) return v.toInt();
  if (v is String) return int.tryParse(v) ?? fallback;
  return fallback;
}

int? _intOrNull(Object? v) => v is num ? v.toInt() : null;

double? _doubleOrNull(Object? v) => v is num ? v.toDouble() : null;

double _double(Object? v, [double fallback = 0]) {
  return v is num ? v.toDouble() : fallback;
}

bool _bool(Object? v, [bool fallback = false]) => v is bool ? v : fallback;

bool? _boolOrNull(Object? v) => v is bool ? v : null;

String _str(Object? v, [String fallback = '']) {
  if (v is String) return v;
  return v == null ? fallback : v.toString();
}

String? _strOrNull(Object? v) => v is String ? v : null;

Map<String, Object?> _map(Object? v) {
  if (v is! Map) return <String, Object?>{};
  return Map<String, Object?>.from(v);
}

List<String> _strList(Object? v) {
  if (v is! List) return const <String>[];
  return v.map((e) => e.toString()).toList(growable: false);
}

List<T> _list<T>(Object? v, T Function(Map<String, Object?>) parse) {
  if (v is! List) return <T>[];
  return v
      .whereType<Map<Object?, Object?>>()
      .map((e) => parse(_map(e)))
      .toList(growable: false);
}

/// What the local AI thinks of a finding.
enum AiVerdict { likelyReal, likelyFalsePositive, unsure }

/// Wire value to [AiVerdict]; anything unknown is `null`.
AiVerdict? parseAiVerdict(Object? v) {
  return switch (v) {
    'likely_real' => AiVerdict.likelyReal,
    'likely_false_positive' => AiVerdict.likelyFalsePositive,
    'unsure' => AiVerdict.unsure,
    _ => null,
  };
}

/// A one-step severity drop proposed by the AI (`severity_change`).
@immutable
class AiSeverityChange {
  const AiSeverityChange({
    required this.from,
    required this.to,
    required this.reason,
  });

  final String from;
  final String to;
  final String reason;

  static AiSeverityChange? tryParse(Object? json) {
    if (json is! Map) return null;
    final m = _map(json);
    return AiSeverityChange(
      from: _str(m['from']),
      to: _str(m['to']),
      reason: _str(m['reason']),
    );
  }
}

/// `finding.ai`: what the local AI said about one finding.
@immutable
class FindingAi {
  const FindingAi({
    this.verdict,
    this.confidence,
    this.reason,
    this.explanation,
    this.fix,
    this.severityChange,
    this.grounding = 'grounded',
    this.model = '',
    this.modelDigest = '',
    this.triagePromptVersion,
    this.reviewPromptVersion,
    this.generatedAt,
    this.carriedFromScanId,
    this.stale = false,
    this.suggestion = false,
  });

  final AiVerdict? verdict;
  final String? confidence;
  final String? reason;
  final String? explanation;
  final String? fix;
  final AiSeverityChange? severityChange;
  final String grounding;
  final String model;
  final String modelDigest;
  final String? triagePromptVersion;
  final String? reviewPromptVersion;
  final DateTime? generatedAt;
  final String? carriedFromScanId;
  final bool stale;
  final bool suggestion;

  /// A non-map [json] gives `null`.
  static FindingAi? tryParse(Object? json) {
    if (json is! Map) return null;
    final m = _map(json);
    return FindingAi(
      verdict: parseAiVerdict(m['verdict']),
      confidence: _strOrNull(m['confidence']),
      reason: _strOrNull(m['reason']),
      explanation: _strOrNull(m['explanation']),
      fix: _strOrNull(m['fix']),
      severityChange: AiSeverityChange.tryParse(m['severity_change']),
      grounding: _str(m['grounding'], 'grounded'),
      model: _str(m['model']),
      modelDigest: _str(m['model_digest']),
      triagePromptVersion: _strOrNull(m['triage_prompt_version']),
      reviewPromptVersion: _strOrNull(m['review_prompt_version']),
      generatedAt: _utc(m['generated_at']),
      carriedFromScanId: _strOrNull(m['carried_from_scan_id']),
      stale: _bool(m['stale']),
      suggestion: _bool(m['suggestion']),
    );
  }
}

/// Per-pass counters of one AI run.
@immutable
class AiCounts {
  const AiCounts({
    this.planned = 0,
    this.done = 0,
    this.carried = 0,
    this.ungrounded = 0,
    this.failed = 0,
    this.notReached = 0,
    this.suggestions = 0,
  });

  const AiCounts.zero() : this();

  final int planned;
  final int done;
  final int carried;
  final int ungrounded;
  final int failed;
  final int notReached;
  final int suggestions;

  factory AiCounts.fromJson(Map<String, Object?> json) {
    return AiCounts(
      planned: _int(json['planned']),
      done: _int(json['done']),
      carried: _int(json['carried']),
      ungrounded: _int(json['ungrounded']),
      failed: _int(json['failed']),
      notReached: _int(json['not_reached']),
      suggestions: _int(json['suggestions']),
    );
  }
}

/// `scan.ai`: the AI follow-up job of a scan.
@immutable
class ScanAi {
  const ScanAi({
    required this.state,
    this.doneCount = 0,
    this.total = 0,
    this.etaS,
    this.reason,
    this.runId,
    this.trigger,
    this.phase,
    this.model,
    this.requestedTriage = false,
    this.requestedReview = false,
    this.triage = const AiCounts.zero(),
    this.review = const AiCounts.zero(),
    this.budgetS = 0,
    this.usedS = 0,
    this.genTokS,
    this.startedAt,
    this.finishedAt,
  });

  final String state;
  final int doneCount;
  final int total;
  final int? etaS;
  final String? reason;
  final int? runId;
  final String? trigger;
  final String? phase;
  final String? model;
  final bool requestedTriage;
  final bool requestedReview;
  final AiCounts triage;
  final AiCounts review;
  final int budgetS;
  final int usedS;
  final double? genTokS;
  final DateTime? startedAt;
  final DateTime? finishedAt;

  /// The job is waiting for its turn or working.
  bool get isActive => state == 'queued' || state == 'running';

  /// Findings the budget or a stop left unchecked, over both passes.
  int get notReached => triage.notReached + review.notReached;

  static ScanAi? tryParse(Object? json) {
    if (json is! Map) return null;
    final m = _map(json);
    final requested = _map(m['requested']);
    return ScanAi(
      state: _str(m['state'], 'queued'),
      doneCount: _int(m['done_count']),
      total: _int(m['total']),
      etaS: _intOrNull(m['eta_s']),
      reason: _strOrNull(m['reason']),
      runId: _intOrNull(m['run_id']),
      trigger: _strOrNull(m['trigger']),
      phase: _strOrNull(m['phase']),
      model: _strOrNull(m['model']),
      requestedTriage: _bool(requested['triage']),
      requestedReview: _bool(requested['review']),
      triage: AiCounts.fromJson(_map(m['triage'])),
      review: AiCounts.fromJson(_map(m['review'])),
      budgetS: _int(m['budget_s']),
      usedS: _int(m['used_s']),
      genTokS: _doubleOrNull(m['gen_tok_s']),
      startedAt: _utc(m['started_at']),
      finishedAt: _utc(m['finished_at']),
    );
  }
}

/// What a queued scan waits behind (`scan.waiting_for`).
@immutable
class WaitingFor {
  const WaitingFor({required this.kind, this.scanId, this.displayName});

  final String kind;
  final String? scanId;
  final String? displayName;

  static WaitingFor? tryParse(Object? json) {
    if (json is! Map) return null;
    final m = _map(json);
    return WaitingFor(
      kind: _str(m['kind']),
      scanId: _strOrNull(m['scan_id']),
      displayName: _strOrNull(m['display_name']),
    );
  }
}

/// The AI fields of `health.ollama`.
@immutable
class OllamaAi {
  const OllamaAi({
    this.models = const <String>[],
    this.versionOk,
    this.aiReady = false,
    this.aiReason,
  });

  final List<String> models;
  final bool? versionOk;
  final bool aiReady;
  final String? aiReason;

  factory OllamaAi.fromJson(Map<String, Object?> ollama) {
    return OllamaAi(
      models: _strList(ollama['models']),
      versionOk: _boolOrNull(ollama['version_ok']),
      aiReady: _bool(ollama['ai_ready']),
      aiReason: _strOrNull(ollama['ai_reason']),
    );
  }
}

/// Measured speeds of one model.
@immutable
class AiCalibration {
  const AiCalibration({
    required this.genTokS,
    required this.prefillTokS,
    this.calibratedAt,
  });

  final double genTokS;
  final double prefillTokS;
  final DateTime? calibratedAt;

  static AiCalibration? tryParse(Object? json) {
    if (json is! Map) return null;
    final m = _map(json);
    return AiCalibration(
      genTokS: _double(m['gen_tok_s']),
      prefillTokS: _double(m['prefill_tok_s']),
      calibratedAt: _utc(m['calibrated_at']),
    );
  }
}

/// One allow-listed model in `GET /api/ai/status`.
@immutable
class AiModelOption {
  const AiModelOption({
    required this.tag,
    this.installed = false,
    this.recommended = false,
    this.ramOk = false,
    this.sizeBytes,
    this.digest,
    this.calibration,
  });

  final String tag;
  final bool installed;
  final bool recommended;
  final bool ramOk;
  final int? sizeBytes;
  final String? digest;
  final AiCalibration? calibration;

  factory AiModelOption.fromJson(Map<String, Object?> json) {
    return AiModelOption(
      tag: _str(json['tag']),
      installed: _bool(json['installed']),
      recommended: _bool(json['recommended']),
      ramOk: _bool(json['ram_ok']),
      sizeBytes: _intOrNull(json['size_bytes']),
      digest: _strOrNull(json['digest']),
      calibration: AiCalibration.tryParse(json['calibration']),
    );
  }
}

/// `GET /api/ai/status`.
@immutable
class AiStatus {
  const AiStatus({
    this.ready = false,
    this.reason,
    this.reachable = false,
    this.version,
    this.versionOk = false,
    this.models = const <AiModelOption>[],
    this.selected,
    this.forceCpu = true,
    this.busyKind,
    this.busyScanId,
    this.calibrationJob = 'idle',
    this.calibrationError,
  });

  final bool ready;
  final String? reason;
  final bool reachable;
  final String? version;
  final bool versionOk;
  final List<AiModelOption> models;
  final String? selected;
  final bool forceCpu;
  final String? busyKind;
  final String? busyScanId;

  /// `idle | queued | running | failed`.
  final String calibrationJob;
  final String? calibrationError;

  factory AiStatus.fromJson(Map<String, Object?> json) {
    final ollama = _map(json['ollama']);
    final busy = _map(json['busy']);
    return AiStatus(
      ready: _bool(json['ready']),
      reason: _strOrNull(json['reason']),
      reachable: _bool(ollama['reachable']),
      version: _strOrNull(ollama['version']),
      versionOk: _bool(ollama['version_ok']),
      models: _list(json['models'], AiModelOption.fromJson),
      selected: _strOrNull(json['selected']),
      forceCpu: _bool(json['force_cpu'], true),
      busyKind: _strOrNull(busy['kind']),
      busyScanId: _strOrNull(busy['scan_id']),
      calibrationJob: _str(json['calibration_job'], 'idle'),
      calibrationError: _strOrNull(json['calibration_error']),
    );
  }

  /// The model option whose tag is [selected], or `null`.
  AiModelOption? get selectedOption {
    final tag = selected;
    if (tag == null) return null;
    for (final option in models) {
      if (option.tag == tag) return option;
    }
    return null;
  }
}

/// One stored model call of a finding (`GET /api/findings/{id}/ai/calls`).
@immutable
class AiCall {
  const AiCall({
    required this.kind,
    this.at,
    this.model = '',
    this.prompt = '',
    this.response = '',
    this.promptTokens,
    this.evalTokens,
    this.durationMs,
    this.doneReason,
    this.outcome = '',
  });

  final String kind;
  final DateTime? at;
  final String model;
  final String prompt;
  final String response;
  final int? promptTokens;
  final int? evalTokens;
  final int? durationMs;
  final String? doneReason;
  final String outcome;

  factory AiCall.fromJson(Map<String, Object?> json) {
    return AiCall(
      kind: _str(json['kind']),
      at: _utc(json['at']),
      model: _str(json['model']),
      prompt: _str(json['prompt']),
      response: _str(json['response']),
      promptTokens: _intOrNull(json['prompt_tokens']),
      evalTokens: _intOrNull(json['eval_tokens']),
      durationMs: _intOrNull(json['duration_ms']),
      doneReason: _strOrNull(json['done_reason']),
      outcome: _str(json['outcome']),
    );
  }
}
