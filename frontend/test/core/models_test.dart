import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/models.dart';

import '../support/fakes.dart';

Map<String, Object?> decode(String s) => jsonDecode(s) as Map<String, Object?>;

void main() {
  incompleteReasonTests();
  scanEventTests();

  test('Health parses the contract HealthOut shape', () {
    const src = '''
{"status":"ok","db":true,"schema_ok":true,"data_dir":"/repo/data",
 "ollama":{"reachable":false,"version":null,"model":null,"tok_s":null,"cpu_only":true},
 "semgrep":{"available":false,"version":null,"reason":"not installed"},
 "bandit":{"available":true,"version":"1.9.4"}}''';
    final h = Health.fromJson(decode(src));
    expect(h.status, 'ok');
    expect(h.db, isTrue);
    expect(h.schemaOk, isTrue);
    expect(h.dataDir, '/repo/data');
    expect(h.ollama.reachable, isFalse);
    expect(h.ollama.tokS, isNull);
    expect(h.ollama.cpuOnly, isTrue);
    expect(h.semgrep.available, isFalse);
    expect(h.semgrep.reason, 'not installed');
    expect(h.bandit.available, isTrue);
    expect(h.bandit.version, '1.9.4');
    expect(h.bandit.reason, isNull);
    expect(h.healthy, isFalse); // ollama unreachable
  });

  test('CategoryInfo parses CategoryOut', () {
    const src = '''
{"id":"injection","label":"Injection / SQL injection","owasp":"A03:2021",
 "description":"d","available":true,"detectors":["bandit"]}''';
    final c = CategoryInfo.fromJson(decode(src));
    expect(c.id, 'injection');
    expect(c.owasp, 'A03:2021');
    expect(c.available, isTrue);
    expect(c.detectors, ['bandit']);
  });

  test('UploadResult parses UploadOut', () {
    const src = '''
{"upload_id":"0192f0a1b2c3d4e5f60718293a4b","display_name":"app.zip","size_bytes":1234,"sha256":"ab","kind":"zip",
 "entry_count":12,"declared_bytes":40000,"skipped":[{"name":"node_modules/x.js","reason":"skipped_dir:node_modules"}],
 "nested_archives":["vendor/lib.jar"]}''';
    final u = UploadResult.fromJson(decode(src));
    expect(u.uploadId, '0192f0a1b2c3d4e5f60718293a4b');
    expect(u.kind, 'zip');
    expect(u.entryCount, 12);
    expect(u.skipped.single.reason, 'skipped_dir:node_modules');
    expect(u.nestedArchives, ['vendor/lib.jar']);
  });

  test('ScanSummary parses ScanOut including summary, coverage and events', () {
    const src = '''
{"id":"0192f0a1b2c3d4e5f60718293a4c","upload_id":"0192f0a1b2c3d4e5f60718293a4b","display_name":"app.zip","mode":"full",
 "categories":["injection","jwt"],"status":"running","phase":"bandit","progress_pct":55,
 "created_at":"2026-10-16T12:00:00Z","started_at":"2026-10-16T12:00:01+00:00","finished_at":null,"error":null,
 "summary":{"risk":12.5,"grade":"B","incomplete":false,"by_severity":{"high":1,"low":2},"by_category":{"injection":3},"total":3,
            "top":[{"title":"SQL built with f-string","severity":"high","category":"injection","file":"app.py","line_start":12}],
            "coverage":{"injection":"ran"},"scanner_errors":["x.py: syntax error"],"ai":{}},
 "coverage":{"injection":"ran","mfa":"skipped","email_auth":"n/a"},
 "events":[{"ts":"2026-10-16T12:00:02","phase":"bandit","level":"info","message":"Running Bandit","progress_pct":30}]}''';
    final s = ScanSummary.fromJson(decode(src));
    expect(s.id, '0192f0a1b2c3d4e5f60718293a4c');
    expect(s.isActive, isTrue);
    expect(s.progressPct, 55);
    expect(s.categories, ['injection', 'jwt']);
    expect(s.createdAt, DateTime.utc(2026, 10, 16, 12));
    expect(s.startedAt, DateTime.utc(2026, 10, 16, 12, 0, 1));
    expect(s.finishedAt, isNull);
    expect(s.summary!.risk, 12.5);
    expect(s.summary!.grade, 'B');
    expect(s.summary!.incomplete, isFalse);
    expect(s.summary!.isIncomplete, isFalse);
    expect(s.summary!.bySeverity['high'], 1);
    expect(s.summary!.total, 3);
    expect(s.summary!.top.single.file, 'app.py');
    expect(s.summary!.scannerErrors, ['x.py: syntax error']);
    expect(s.coverage!['mfa'], 'skipped');
    expect(s.events.single.message, 'Running Bandit');
    // A zone-less timestamp is UTC.
    expect(s.events.single.ts, DateTime.utc(2026, 10, 16, 12, 0, 2));
    expect(s.title, 'app.zip');
  });

  test('ScanSummary tolerates nulls and an integer risk', () {
    const src = '''
{"id":"abc","upload_id":null,"display_name":null,"mode":"full","categories":[],"status":"done","phase":"done","progress_pct":100,"created_at":"2026-10-16T12:00:00Z","started_at":null,"finished_at":null,"error":null,"summary":{"risk":7,"grade":"B","by_severity":{},"by_category":{},"total":0,"top":[],"coverage":{},"scanner_errors":[],"ai":{}},"coverage":null,"events":[]}''';
    final s = ScanSummary.fromJson(decode(src));
    expect(s.isActive, isFalse);
    expect(s.summary!.risk, 7.0);
    expect(s.summary!.grade, 'B');
    expect(s.summary!.isIncomplete, isFalse); // no flag, graded: complete
    expect(s.coverage, isNull);
    expect(s.title, 'Scan abc');
  });

  test('a null grade with incomplete=true is never graded', () {
    const src = '''
{"id":"abc","upload_id":null,"display_name":null,"mode":"full","categories":[],"status":"done","phase":"done","progress_pct":100,"created_at":"2026-10-16T12:00:00Z","started_at":null,"finished_at":null,"error":null,"summary":{"risk":0,"grade":null,"incomplete":true,"by_severity":{},"by_category":{},"total":0,"top":[],"coverage":{"injection":"skipped"},"scanner_errors":[],"ai":{}},"coverage":{"injection":"skipped"},"events":[]}''';
    final summary = ScanSummary.fromJson(decode(src)).summary!;
    expect(summary.grade, isNull);
    expect(summary.incomplete, isTrue);
    expect(summary.isIncomplete, isTrue);
    expect(summary.risk, 0.0);
    // A missing grade alone must also read as incomplete, never as an A.
    final bare = RiskSummary.fromJson(decode('{"risk":0,"total":0}'));
    expect(bare.grade, isNull);
    expect(bare.incomplete, isFalse);
    expect(bare.isIncomplete, isTrue);
  });

  test('FindingsPage and Finding parse FindingOut', () {
    const src = '''
{"total":1,"items":[{"id":7,"scan_id":"abc","category":"injection","title":"Possible SQL injection","severity":"high",
 "severity_static":"high","severity_ai":null,"confidence":"medium","cwe":"CWE-89","owasp":"A03:2021","file":"app.py",
 "line_start":12,"line_end":13,"snippet":"cur.execute(f\\"...{x}\\")","context":["a","b"],"evidence":{"tool":"bandit","test_id":"B608"},
 "remediation":"Use parameters.\\n\\nSee: https://bandit.readthedocs.io/","source_tool":"bandit","rule_id":"B608",
 "ai_verdict":null,"grounded":null,"status":"open","note":null}]}''';
    final page = FindingsPage.fromJson(decode(src));
    expect(page.total, 1);
    final f = page.items.single;
    expect(f.id, 7);
    expect(f.scanId, 'abc');
    expect(f.cwe, 'CWE-89');
    expect(f.lineStart, 12);
    expect(f.lineEnd, 13);
    expect(f.context, ['a', 'b']);
    expect(f.evidence['test_id'], 'B608');
    expect(f.grounded, isNull);
    expect(f.location, 'app.py:12');
  });

  test('Finding.location without file or line', () {
    const noFileSrc = '''
{"id":1,"scan_id":"a","category":"exposure","title":"t","severity":"info","confidence":"low","snippet":"","context":[],"evidence":{},"remediation":"","source_tool":"network","rule_id":"r","status":"open"}''';
    final noFile = Finding.fromJson(decode(noFileSrc));
    expect(noFile.location, 'no file');
    const noLineSrc = '''
{"id":1,"scan_id":"a","category":"exposure","title":"t","severity":"info","confidence":"low","file":"docker-compose.yml","snippet":"","context":[],"evidence":{},"remediation":"","source_tool":"analyzer","rule_id":"r","status":"open"}''';
    final noLine = Finding.fromJson(decode(noLineSrc));
    expect(noLine.location, 'docker-compose.yml');
  });

  test('AppSettings round-trips SettingsOut', () {
    const src = '''
{"model_tag":"qwen2.5-coder:7b","ai_force_cpu":true,"allow_dns_live":false,"ai_time_budget_min":10,"retention_hours":24}''';
    final s = AppSettings.fromJson(decode(src));
    expect(s.modelTag, 'qwen2.5-coder:7b');
    expect(s.aiForceCpu, isTrue);
    expect(s.allowDnsLive, isFalse);
    expect(s.aiTimeBudgetMin, 10);
    expect(s.retentionHours, 24);
    expect(s.toJson()['model_tag'], 'qwen2.5-coder:7b');
    const noneSrc = '''
{"model_tag":null,"ai_force_cpu":true,"allow_dns_live":false,"ai_time_budget_min":10,"retention_hours":24}''';
    final none = AppSettings.fromJson(decode(noneSrc));
    expect(none.modelTag, isNull);
  });

  test('parseUtc treats zone-less ISO strings as UTC and tolerates junk', () {
    expect(parseUtc('2026-10-16T12:00:00'), DateTime.utc(2026, 10, 16, 12));
    expect(
      parseUtc('2026-10-16T12:00:00.123456'),
      DateTime.utc(2026, 10, 16, 12, 0, 0, 123, 456),
    );
    expect(
      parseUtc('2026-10-16T14:00:00+02:00'),
      DateTime.utc(2026, 10, 16, 12),
    );
    expect(parseUtc('2026-10-16T12:00:00Z'), DateTime.utc(2026, 10, 16, 12));
    expect(parseUtc(null), isNull);
    expect(parseUtc(''), isNull);
    expect(parseUtc('not a date'), isNull);
    expect(parseUtc(42), isNull);
  });

  test('escapeControlChars makes bidi and control characters visible', () {
    // Right-to-left override disguising "exe.txt" as "txt.exe".
    expect(escapeControlChars('a\u202Etxt.exe'), r'a\u202Etxt.exe');
    expect(escapeControlChars('x\u2066y\u2069'), r'x\u2066y\u2069');
    expect(escapeControlChars('c1\u0085\u009Bend'), r'c1\u0085\u009Bend');
    expect(escapeControlChars('nul\u0000esc\u001B'), r'nul\u0000esc\u001B');
    expect(escapeControlChars('del\u007F'), r'del\u007F');
    expect(escapeControlChars('zw\u200B\uFEFF'), r'zw\u200B\uFEFF');
    expect(escapeControlChars('plain ünïcode.py'), 'plain ünïcode.py');
    // Whitespace in names is escaped; snippets may keep their line breaks.
    expect(escapeControlChars('a\nb\tc'), r'a\u000Ab\u0009c');
    expect(escapeControlChars('a\nb\tc', keepWhitespace: true), 'a\nb\tc');
    expect(
      escapeControlChars('a\u202Eb\n', keepWhitespace: true),
      'a\\u202Eb\n',
    );
  });

  test('escapeControlChars covers U+206A-206F and tag characters', () {
    expect(escapeControlChars('a\u206Ab\u206Fc'), r'a\u206Ab\u206Fc');
    // U+E0041 (tag letter A) is a surrogate pair; it must not slip through.
    final tagged = 'x${String.fromCharCode(0xE0041)}y';
    expect(escapeControlChars(tagged), r'x\u{E0041}y');
    final cancel = String.fromCharCode(0xE007F);
    expect(escapeControlChars('p${cancel}q'), r'p\u{E007F}q');
    expect(escapeControlChars('a\u{1F600}b'), 'a\u{1F600}b');
    expect(escapeControlChars('plain'), 'plain');
  });

  test('titles and locations never show raw bidi characters', () {
    const src = '''
{"id":1,"scan_id":"a","category":"exposure","title":"t","severity":"info","confidence":"low","file":"cod\\u202Egnp.py","line_start":3,"snippet":"","context":[],"evidence":{},"remediation":"","source_tool":"analyzer","rule_id":"r","status":"open"}''';
    final f = Finding.fromJson(decode(src));
    expect(f.file, 'cod\u202Egnp.py'); // the raw value is kept for the API
    expect(f.location, r'cod\u202Egnp.py:3');
    const scanSrc = '''
{"id":"abc","display_name":"my\\u202Eapp.zip","mode":"full","categories":[],"status":"done","phase":"done","progress_pct":100,"events":[]}''';
    final s = ScanSummary.fromJson(decode(scanSrc));
    expect(s.title, r'my\u202Eapp.zip');
  });

  test('AppSettings reads and writes the appearance fields', () {
    final s = AppSettings.fromJson({
      'theme': 'dark',
      'glass': 'everywhere',
      'display_name': 'Ali',
    });
    expect([s.theme, s.glass, s.displayName], ['dark', 'everywhere', 'Ali']);
    final d = AppSettings.fromJson(const {});
    expect([d.theme, d.glass, d.displayName], ['system', 'floating', '']);
    expect(s.toJson(), containsPair('display_name', 'Ali'));
  });

  test('RiskSummary parses the M2 fields and defaults them for old scans', () {
    Map<String, Object?> base() => {
      'risk': 1.0,
      'by_severity': {},
      'by_category': {},
      'total': 0,
      'top': [],
      'scanner_errors': [],
    };
    final s = RiskSummary.fromJson({
      ...base(),
      'by_tool': {'bandit': 3, 'semgrep': 9, 'analyzer': 1},
      'corroborated': 2,
      'scanner': {
        'bandit': {'status': 'ran', 'skip_code': null, 'jobs': 2},
        'semgrep': {'status': 'skipped', 'skip_code': 'rules_missing'},
      },
      'languages': {
        'javascript': {
          'files': 34,
          'skipped': 1,
          'scanned': 30,
          'scanners': ['semgrep'],
          'status': 'partial',
          'reason': 'no_output',
        },
      },
    });
    expect(s.byTool, {'bandit': 3, 'semgrep': 9, 'analyzer': 1});
    expect(s.corroborated, 2);
    expect(s.scanners['bandit']!.status, 'ran');
    expect(s.scanners['semgrep']!.skipCode, 'rules_missing');
    final js = s.languages['javascript']!;
    expect(
      [js.files, js.skipped, js.scanned, js.status, js.reason],
      [34, 1, 30, 'partial', 'no_output'],
    );
    expect(js.scanners, ['semgrep']);
    final old = RiskSummary.fromJson(base());
    expect(
      [
        old.languages.isEmpty,
        old.byTool.isEmpty,
        old.scanners.isEmpty,
        old.corroborated,
      ],
      [true, true, true, 0],
    );
  });

  test('RiskSummary skips non-map languages and scanner entries', () {
    final s = RiskSummary.fromJson({
      'risk': 1.0,
      'by_severity': {},
      'by_category': {},
      'total': 0,
      'top': [],
      'scanner_errors': [],
      'languages': {
        'python': 'oops',
        'php': {'files': 2, 'status': 'not_scanned'},
      },
      'scanner': {'bandit': 5, 'semgrep': {}},
    });
    expect(s.languages.keys, ['php']);
    expect(s.languages['php']!.scanned, 0);
    expect(s.languages['php']!.scanners, isEmpty);
    expect(s.languages['php']!.reason, isNull);
    expect(s.scanners.keys, ['semgrep']);
    expect(s.scanners['semgrep']!.status, isNull);
    expect(s.scanners['semgrep']!.skipCode, isNull);
  });

  test('ToolHealth reads the rules fields leniently', () {
    final h = ToolHealth.fromJson({
      'available': true,
      'rules_available': false,
      'rule_count': null,
      'rules_fetched_at': '2026-10-29T10:00:00Z',
    });
    expect(
      [h.rulesAvailable, h.ruleCount, h.rulesFetchedAt],
      [false, null, '2026-10-29T10:00:00Z'],
    );
    expect(ToolHealth.fromJson({'available': true}).rulesAvailable, isNull);
    expect(
      ToolHealth.fromJson({'available': true, 'rule_count': 412}).ruleCount,
      412,
    );
  });

  test('RiskSummary reads by_status, coverage_reasons and files_scanned', () {
    final s = RiskSummary.fromJson({
      'by_status': {'open': 2, 'fixed': 1},
      'coverage_reasons': {'mfa': 'no_detector'},
      'files_scanned': 23,
    });
    expect(s.byStatus, {'open': 2, 'fixed': 1});
    expect(s.coverageReasons, {'mfa': 'no_detector'});
    expect(s.filesScanned, 23);
    final bare = RiskSummary.fromJson(const {});
    expect(bare.byStatus, isEmpty);
    expect(bare.coverageReasons, isEmpty);
    expect(bare.filesScanned, isNull);
  });

  test('ScanSummary reads project_id and project_name', () {
    final s = ScanSummary.fromJson({
      ...scanJson(),
      'project_id': 'p1',
      'project_name': 'flask-vibe',
    });
    expect([s.projectId, s.projectName], ['p1', 'flask-vibe']);
    final old = ScanSummary.fromJson(scanJson());
    expect([old.projectId, old.projectName], [null, null]);
  });
}

void incompleteReasonTests() {
  const idle = {'injection': 'skipped', 'email_auth': 'n/a'};

  group('ScanSummary.incompleteReason', () {
    test('Bandit unavailable shows the backend text, escaped', () {
      final scan = fakeScan(
        status: 'done',
        summary: fakeSummary(
          grade: null,
          incomplete: true,
          total: 0,
          scannerErrors: const ['bandit: unavailable on this machine\u202e'],
        ),
        coverage: idle,
      );
      final reason = scan.incompleteReason!;
      expect(reason, startsWith('bandit: unavailable on this machine'));
      expect(reason, isNot(contains('\u202e')));
      expect(reason, isNot(contains('No supported source files')));
    });

    test('a targeted scan without detectors says so', () {
      final scan = fakeScan(
        mode: 'targeted',
        status: 'done',
        summary: fakeSummary(grade: null, incomplete: true, total: 0),
        coverage: idle,
      );
      expect(scan.incompleteReason, kNoDetectorReason);
    });

    test('a full scan without Python files says so', () {
      final scan = fakeScan(
        status: 'done',
        summary: fakeSummary(grade: null, incomplete: true, total: 0),
        coverage: idle,
      );
      expect(scan.incompleteReason, kNoSourceFilesReason);
    });

    test('a graded scan or a scan that ran something has no reason', () {
      expect(
        fakeScan(status: 'done', summary: fakeSummary()).incompleteReason,
        isNull,
      );
      final ran = fakeScan(
        status: 'done',
        summary: fakeSummary(grade: null, incomplete: true, total: 0),
        coverage: const {'injection': 'ran', 'mfa': 'skipped'},
      );
      expect(ran.incompleteReason, isNull);
    });
  });

  group('Project', () {
    test('keeps only the last 8 grades', () {
      final grades = [for (var i = 0; i < 10; i++) i.isEven ? 'A' : 'B'];
      grades[2] = 'F';
      final p = Project.fromJson(projectJson(grades: grades));
      expect(p.grades, hasLength(8));
      expect(p.grades, grades.sublist(2));
      expect(p.latestGrade, 'B');
      expect(p.openCount, 3);
      expect(p.createdAt, DateTime.utc(2026, 10, 1, 9));
    });

    test('keeps null grades and defaults missing fields', () {
      final p = Project.fromJson(<String, Object?>{'id': 'p9', 'name': 'x'});
      expect(p.scanCount, 0);
      expect(p.grades, isEmpty);
      expect(p.openCount, 0);
      expect(p.latestStatus, isNull);
      expect(p.lastScannedAt, isNull);
      final q = Project.fromJson(<String, Object?>{
        'id': 'p9',
        'name': 'x',
        'grades': [null, 'C'],
      });
      expect(q.grades, [null, 'C']);
    });

    test('title escapes control and bidi characters', () {
      final p = Project.fromJson(projectJson(name: 'a\u202Eb'));
      expect(p.name, 'a\u202Eb');
      expect(p.title, r'a\u202Eb');
    });
  });
}

void scanEventTests() {
  group('ScanEvent finding fields', () {
    test('a finding event exposes its FindingEvent', () {
      final e = ScanEvent.fromJson(const {
        'ts': '2026-10-29T10:00:00Z',
        'phase': 'scan',
        'level': 'info',
        'message': 'T',
        'type': 'finding',
        'finding_id': 9,
        'title': 'T',
        'severity': 'low',
        'file': 'a.py',
        'line': 3,
      });
      expect(e.type, 'finding');
      final f = e.findingEvent!;
      expect(f.findingId, 9);
      expect(f.line, 3);
      expect(f.title, 'T');
      expect(f.severity, 'low');
      expect(f.file, 'a.py');
    });

    test('a finding event without finding_id is not a FindingEvent', () {
      final e = ScanEvent.fromJson(const {'type': 'finding', 'message': 'x'});
      expect(e.findingEvent, isNull);
    });

    test('title falls back to message and severity to info', () {
      final e = ScanEvent.fromJson(const {
        'type': 'finding',
        'finding_id': 4,
        'message': 'from message',
      });
      expect(e.findingEvent!.title, 'from message');
      expect(e.findingEvent!.severity, 'info');
    });

    test('a plain log event has no type and no FindingEvent', () {
      final e = ScanEvent.fromJson(const {
        'phase': 'bandit',
        'level': 'info',
        'message': 'Running Bandit',
      });
      expect(e.type, isNull);
      expect(e.findingEvent, isNull);
    });
  });
}
