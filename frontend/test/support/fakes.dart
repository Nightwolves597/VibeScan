import 'package:vibescan_frontend/core/ai_models.dart';
import 'package:vibescan_frontend/core/format.dart';
import 'package:vibescan_frontend/core/models.dart';

Health fakeHealth({
  bool ollamaReachable = true,
  bool banditAvailable = true,
  bool semgrepAvailable = false,
  bool? semgrepRulesAvailable,
  String? semgrepReason,
  bool db = true,
  bool? aiReady,
  String? aiReason,
  List<String>? models,
}) {
  return Health(
    status: 'ok',
    db: db,
    schemaOk: db,
    dataDir: '/repo/data',
    ollama: OllamaHealth(
      reachable: ollamaReachable,
      version: ollamaReachable ? '0.40.5' : null,
      model: ollamaReachable ? 'qwen2.5-coder:7b' : null,
      tokS: ollamaReachable ? 9.5 : null,
      cpuOnly: true,
      ai: OllamaAi(
        models: models ?? (ollamaReachable ? const ['qwen2.5-coder:7b'] : []),
        versionOk: ollamaReachable ? true : null,
        aiReady: aiReady ?? ollamaReachable,
        aiReason: aiReason,
      ),
    ),
    semgrep: ToolHealth(
      available: semgrepAvailable,
      version: semgrepAvailable ? '1.181.0' : null,
      reason: semgrepReason ?? (semgrepAvailable ? null : 'not installed'),
      rulesAvailable: semgrepRulesAvailable,
    ),
    bandit: ToolHealth(
      available: banditAvailable,
      version: banditAvailable ? '1.9.4' : null,
    ),
  );
}

const Set<String> _banditCovered = {
  'injection',
  'xss_csrf_ssrf',
  'payload_svg',
  'jwt',
  'session',
  'dos',
  'exposure',
  'protocols',
};

CategoryInfo _category(String id) {
  final covered = _banditCovered.contains(id);
  return CategoryInfo(
    id: id,
    label: categoryLabel(id),
    owasp: 'A00:2021',
    description: 'Description of $id',
    available: covered,
    detectors: covered ? const ['bandit'] : const <String>[],
  );
}

final List<CategoryInfo> fakeCategories = <CategoryInfo>[
  for (final id in kCategoryIds) _category(id),
];

/// [grade] `null` (with [incomplete] `true`) is the "no category ran" summary.
RiskSummary fakeSummary({
  double risk = 12.5,
  String? grade = 'B',
  bool incomplete = false,
  Map<String, int> bySeverity = const {'high': 1, 'medium': 2},
  int total = 3,
  List<String> scannerErrors = const <String>[],
  Map<String, String> coverageReasons = const {},
  Map<String, int> byStatus = const {},
  int? filesScanned,
  Map<String, LanguageCoverage> languages = const {},
  Map<String, int> byTool = const {},
  Map<String, ScannerRun> scanners = const {},
}) {
  return RiskSummary(
    risk: risk,
    grade: grade,
    incomplete: incomplete,
    bySeverity: bySeverity,
    byCategory: const {'injection': 3},
    total: total,
    top: const <TopFinding>[],
    scannerErrors: scannerErrors,
    byStatus: byStatus,
    coverageReasons: coverageReasons,
    filesScanned: filesScanned,
    languages: languages,
    byTool: byTool,
    scanners: scanners,
  );
}

const Map<String, String> _coverage = {
  'injection': 'ran',
  'mfa': 'skipped',
  'email_auth': 'n/a',
};

ScanSummary fakeScan({
  String id = 'abc',
  String mode = 'full',
  String status = 'running',
  String phase = 'bandit',
  int progress = 55,
  String? error,
  RiskSummary? summary,
  Map<String, String> coverage = _coverage,
  List<ScanEvent> events = const <ScanEvent>[],
  String? projectId = 'p1',
  String? projectName = 'app',
  ScanAi? ai,
  WaitingFor? waitingFor,
  bool codeAvailable = true,
  String kind = 'code',
  Map<String, Object?>? target,
  Map<String, Object?>? network,
  Map<String, Object?>? email,
}) {
  final code = kind == 'code';
  return ScanSummary(
    id: id,
    uploadId: code ? 'upl1' : null,
    displayName: code ? 'app.zip' : target?['label'] as String?,
    mode: mode,
    categories: const <String>[],
    status: status,
    phase: phase,
    progressPct: progress,
    createdAt: DateTime.utc(2026, 10, 16, 12),
    startedAt: DateTime.utc(2026, 10, 16, 12, 0, 1),
    finishedAt: status == 'done' ? DateTime.utc(2026, 10, 16, 12, 1) : null,
    error: error,
    summary: summary,
    coverage: coverage,
    events: events,
    projectId: projectId,
    projectName: projectName,
    ai: ai,
    waitingFor: waitingFor,
    codeAvailable: codeAvailable,
    kind: kind,
    target: target,
    network: network,
    email: email,
  );
}

/// A live `finding` scan event (contract: `phase: scan`, `level: info`).
ScanEvent findingEvent(
  int id, {
  String severity = 'high',
  String title = 'Finding',
}) {
  return ScanEvent(
    ts: DateTime.utc(2026, 10, 16, 12, 0, 3),
    phase: 'scan',
    level: 'info',
    message: title,
    type: 'finding',
    findingId: id,
    title: title,
    severity: severity,
    file: 'app.py',
    line: id,
  );
}

const String _defaultRemediation =
    'Use query parameters instead of f-strings.\n\n'
    'See: https://bandit.readthedocs.io/en/latest/plugins/'
    'b608_hardcoded_sql_expressions.html';

const String _sqlSnippet =
    'cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")';

List<String> _defaultContext() {
  return <String>[for (var i = 2; i <= 23; i++) 'line $i of app.py'];
}

Finding fakeFinding({
  int id = 7,
  String scanId = 'abc',
  String severity = 'high',
  String title = 'Possible SQL injection',
  String category = 'injection',
  String? file = 'app.py',
  int? lineStart = 12,
  int? lineEnd = 13,
  String status = 'open',
  List<String>? context,
  String remediation = _defaultRemediation,
  String ruleId = 'B608',
  String sourceTool = 'bandit',
  FindingAi? ai,
}) {
  return Finding(
    id: id,
    scanId: scanId,
    category: category,
    title: title,
    severity: severity,
    severityStatic: severity,
    confidence: 'medium',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    file: file,
    lineStart: lineStart,
    lineEnd: lineEnd,
    snippet: _sqlSnippet,
    context: context ?? _defaultContext(),
    evidence: const {
      'tool': 'bandit',
      'test_id': 'B608',
      'more_info': 'https://bandit.readthedocs.io/',
    },
    remediation: remediation,
    sourceTool: sourceTool,
    ruleId: ruleId,
    status: status,
    ai: ai,
  );
}

AppSettings fakeSettings({
  String? modelTag = 'qwen2.5-coder:7b',
  bool aiForceCpu = true,
  bool allowDnsLive = false,
  int aiTimeBudgetMin = 10,
  int retentionHours = 24,
  String theme = 'system',
  String glass = 'floating',
  String displayName = '',
}) {
  return AppSettings(
    modelTag: modelTag,
    aiForceCpu: aiForceCpu,
    allowDnsLive: allowDnsLive,
    aiTimeBudgetMin: aiTimeBudgetMin,
    retentionHours: retentionHours,
    theme: theme,
    glass: glass,
    displayName: displayName,
  );
}

/// Raw ScanOut JSON for MockClient-backed tests.
Map<String, Object?> scanJson({
  String id = 'abc',
  String status = 'running',
  Map<String, Object?>? ai,
  Map<String, Object?>? waitingFor,
}) {
  final done = status == 'done';
  return <String, Object?>{
    'id': id,
    'upload_id': 'upl1',
    'display_name': 'app.zip',
    'mode': 'full',
    'categories': <Object>[],
    'status': status,
    'phase': done ? 'done' : 'bandit',
    'progress_pct': done ? 100 : 50,
    'created_at': '2026-10-16T12:00:00Z',
    'started_at': null,
    'finished_at': null,
    'error': null,
    'summary': null,
    'coverage': null,
    'events': <Object>[],
    'ai': ?ai,
    'waiting_for': ?waitingFor,
  };
}

Project fakeProject({
  String id = 'p1',
  String name = 'flask-vibe',
  String? latestStatus = 'done',
  String? latestGrade = 'B',
  List<String?> grades = const ['D', 'C', 'B'],
  String? firstGrade = 'D',
  int openCount = 3,
  int scanCount = 3,
}) {
  return Project(
    id: id,
    name: name,
    createdAt: DateTime.utc(2026, 10, 1, 9),
    scanCount: scanCount,
    latestScanId: latestStatus == null ? null : 'scan-$id',
    latestStatus: latestStatus,
    latestGrade: latestGrade,
    grades: grades,
    firstGrade: firstGrade,
    lastScannedAt: latestStatus == null ? null : DateTime.utc(2026, 10, 16, 12),
    openCount: openCount,
  );
}

/// Raw ProjectOut JSON for MockClient-backed tests.
Map<String, Object?> projectJson({
  String id = 'p1',
  String name = 'flask-vibe',
  List<String?> grades = const ['D', 'C', 'B'],
}) {
  return <String, Object?>{
    'id': id,
    'name': name,
    'created_at': '2026-10-01T09:00:00',
    'scan_count': grades.length,
    'latest_scan_id': 'scan-$id',
    'latest_status': 'done',
    'latest_grade': grades.isEmpty ? null : grades.last,
    'grades': grades,
    'first_grade': grades.isEmpty ? null : grades.first,
    'last_scanned_at': '2026-10-16T12:00:00',
    'open_count': 3,
  };
}

/// Raw FindingOut JSON with the same shape and values as [fakeFinding]
/// (default context lines 2..23), for MockClient-backed tests.
Map<String, Object?> findingJson({
  int id = 7,
  String status = 'open',
  Map<String, Object?>? ai,
}) {
  return <String, Object?>{
    'id': id,
    'scan_id': 'abc',
    'category': 'injection',
    'title': 'Possible SQL injection',
    'severity': 'high',
    'severity_static': 'high',
    'severity_ai': null,
    'confidence': 'medium',
    'cwe': 'CWE-89',
    'owasp': 'A03:2021',
    'file': 'app.py',
    'line_start': 12,
    'line_end': 13,
    'snippet': _sqlSnippet,
    'context': _defaultContext(),
    'evidence': <String, Object?>{
      'tool': 'bandit',
      'test_id': 'B608',
      'more_info': 'https://bandit.readthedocs.io/',
    },
    'remediation': _defaultRemediation,
    'source_tool': 'bandit',
    'rule_id': 'B608',
    'ai_verdict': null,
    'grounded': null,
    'status': status,
    'note': null,
    'status_changed_at': null,
    'resolved_at': null,
    'ai': ?ai,
  };
}

/// A `GET /api/stats/overview` payload; [open] maps severity to open count.
StatsOverview fakeStats({
  bool hasScans = true,
  Map<String, int> open = const {'high': 1},
  int fixed = 0,
  List<TopRule> top = const [],
  int projectCount = 1,
  String? best = 'B',
  String? worst = 'B',
}) {
  return StatsOverview(
    hasScans: hasScans,
    openBySeverity: open,
    fixedLast7Days: fixed,
    topRules: top,
    projectCount: projectCount,
    bestGrade: best,
    worstGrade: worst,
  );
}

/// What the local AI said about one finding (defaults: a false alarm).
FindingAi fakeFindingAi({
  AiVerdict? verdict = AiVerdict.likelyFalsePositive,
  String? confidence = 'medium',
  String? reason = 'The password is a placeholder in a test fixture.',
  String? explanation =
      'This file only builds test data, so the value never reaches users.',
  String? fix = 'Read it from an environment variable in tests too.',
  AiSeverityChange? severityChange,
  bool stale = false,
  bool suggestion = false,
}) {
  return FindingAi(
    verdict: verdict,
    confidence: confidence,
    reason: reason,
    explanation: explanation,
    fix: fix,
    severityChange: severityChange,
    model: 'qwen2.5-coder:1.5b',
    modelDigest: 'sha256:ab',
    triagePromptVersion: 'triage-v1',
    reviewPromptVersion: 'review-v1',
    generatedAt: DateTime.utc(2026, 10, 30, 12),
    stale: stale,
    suggestion: suggestion,
  );
}

/// The AI follow-up job of a scan (defaults: running, 6 of 14, about 4 min).
ScanAi fakeScanAi({
  String state = 'running',
  int doneCount = 6,
  int total = 14,
  int? etaS = 240,
  String? reason,
  String? phase = 'ai_triage',
  int notReached = 0,
}) {
  return ScanAi(
    state: state,
    doneCount: doneCount,
    total: total,
    etaS: etaS,
    reason: reason,
    runId: 1,
    trigger: 'scan',
    phase: phase,
    model: 'qwen2.5-coder:1.5b',
    requestedTriage: true,
    requestedReview: true,
    triage: AiCounts(planned: total, done: doneCount, notReached: notReached),
    budgetS: 600,
    usedS: 110,
    genTokS: 12.5,
    startedAt: DateTime.utc(2026, 10, 30, 12),
    finishedAt: state == 'queued' || state == 'running'
        ? null
        : DateTime.utc(2026, 10, 30, 12, 8),
  );
}

/// `GET /api/ai/status` (defaults: ready, both models installed, 1.5b picked).
AiStatus fakeAiStatus({
  bool ready = true,
  String? reason,
  String calibrationJob = 'idle',
  List<AiModelOption>? models,
}) {
  return AiStatus(
    ready: ready,
    reason: reason,
    reachable: true,
    version: '0.40.5',
    versionOk: true,
    models:
        models ??
        const <AiModelOption>[
          AiModelOption(
            tag: 'qwen2.5-coder:7b',
            installed: true,
            ramOk: false,
            sizeBytes: 4700000000,
            digest: 'sha256:7b',
          ),
          AiModelOption(
            tag: 'qwen2.5-coder:1.5b',
            installed: true,
            recommended: true,
            ramOk: true,
            sizeBytes: 986000000,
            digest: 'sha256:15',
            calibration: AiCalibration(genTokS: 12.0, prefillTokS: 120.0),
          ),
        ],
    selected: 'qwen2.5-coder:1.5b',
    calibrationJob: calibrationJob,
  );
}
