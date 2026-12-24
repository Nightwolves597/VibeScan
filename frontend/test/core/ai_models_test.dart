import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/ai_models.dart';
import 'package:vibescan_frontend/core/models.dart';

const Map<String, Object?> kFindingAi = {
  'verdict': 'likely_false_positive',
  'confidence': 'high',
  'reason': 'The password is a placeholder in a test fixture.',
  'explanation': 'This file only builds test data.',
  'fix': 'Keep it.',
  'severity_change': {
    'from': 'high',
    'to': 'medium',
    'reason': 'Only used in a test fixture',
  },
  'grounding': 'grounded',
  'model': 'qwen2.5-coder:1.5b',
  'model_digest': 'sha256:ab',
  'triage_prompt_version': 'triage-v1',
  'review_prompt_version': 'review-v1',
  'generated_at': '2026-10-30T12:00:00Z',
  'carried_from_scan_id': null,
  'stale': false,
  'suggestion': false,
};
const Map<String, Object?> kCounts = {
  'planned': 4,
  'done': 3,
  'carried': 0,
  'ungrounded': 1,
  'failed': 0,
  'not_reached': 2,
};
const Map<String, Object?> kScanAi = {
  'state': 'running',
  'done_count': 3,
  'total': 12,
  'eta_s': 240,
  'reason': null,
  'run_id': 1,
  'trigger': 'scan',
  'phase': 'ai_triage',
  'model': 'qwen2.5-coder:1.5b',
  'requested': {'triage': true, 'review': true},
  'triage': kCounts,
  'review': {...kCounts, 'suggestions': 1},
  'budget_s': 600,
  'used_s': 110,
  'gen_tok_s': 12.5,
  'started_at': '2026-10-30T12:00:00Z',
  'finished_at': null,
};

void main() {
  test('FindingAi parses the contract example', () {
    final ai = FindingAi.tryParse(kFindingAi)!;
    expect(ai.verdict, AiVerdict.likelyFalsePositive);
    expect(ai.severityChange!.from, 'high');
    expect(ai.severityChange!.to, 'medium');
    expect(ai.generatedAt, DateTime.utc(2026, 10, 30, 12));
    expect(
      FindingAi.tryParse({...kFindingAi, 'verdict': 'likely'})!.verdict,
      isNull,
    );
    expect(FindingAi.tryParse(null), isNull);
    expect(FindingAi.tryParse('junk'), isNull);
  });

  test('ScanAi parses counts and knows when it is active', () {
    final ai = ScanAi.tryParse(kScanAi)!;
    expect(ai.state, 'running');
    expect(ai.doneCount, 3);
    expect(ai.total, 12);
    expect(ai.etaS, 240);
    expect(ai.isActive, isTrue);
    expect(ai.review.suggestions, 1);
    expect(ai.notReached, 4);
    expect(ScanAi.tryParse({...kScanAi, 'state': 'done'})!.isActive, isFalse);
  });

  test('shared models carry the AI fields and stay lenient', () {
    final scan = ScanSummary.fromJson({
      'id': 'abc',
      'status': 'queued',
      'events': <Object>[],
      'ai': kScanAi,
      'waiting_for': {
        'kind': 'ai_run',
        'scan_id': 'x',
        'display_name': 'app.zip',
      },
    });
    expect(scan.ai!.total, 12);
    expect(scan.waitingFor!.displayName, 'app.zip');
    final bare = ScanSummary.fromJson({'id': 'abc', 'events': <Object>[]});
    expect(bare.ai, isNull);
    expect(
      Finding.fromJson({'id': 7, 'ai': kFindingAi}).ai!.model,
      'qwen2.5-coder:1.5b',
    );
    final o = OllamaHealth.fromJson({
      'reachable': true,
      'models': ['qwen2.5-coder:1.5b'],
      'version_ok': true,
      'ai_ready': true,
      'ai_reason': null,
    });
    expect(o.ai.models, ['qwen2.5-coder:1.5b']);
    expect(o.ai.aiReady, isTrue);
    expect(o.ai.versionOk, isTrue);
    final down = OllamaHealth.fromJson({'reachable': false});
    expect(down.ai.aiReady, isFalse);
    final rule = TopRule.fromJson({
      'rule_id': 'B608',
      'sample_finding_id': 151,
    });
    expect(rule.sampleFindingId, 151);
  });

  test('AiStatus and AiCall parse', () {
    final s = AiStatus.fromJson({
      'ready': false,
      'reason': 'ollama_outdated',
      'ollama': {
        'reachable': true,
        'version': '0.34.3',
        'version_ok': false,
        'min_version': '0.40.4',
      },
      'models': [
        {
          'tag': 'qwen2.5-coder:1.5b',
          'installed': true,
          'recommended': false,
          'ram_ok': true,
          'size_bytes': 1,
          'digest': 'd',
          'calibration': {
            'gen_tok_s': 12.3,
            'prefill_tok_s': 120.0,
            'calibrated_at': '2026-10-30T12:00:00Z',
          },
        },
      ],
      'selected': 'qwen2.5-coder:1.5b',
      'force_cpu': true,
      'ram': {'total_bytes': 1, 'available_bytes': 1},
      'busy': {'kind': 'scan', 'key': 's1', 'scan_id': 's1'},
      'calibration_job': 'idle',
      'calibration_error': null,
    });
    expect(s.ready, isFalse);
    expect(s.version, '0.34.3');
    expect(s.versionOk, isFalse);
    expect(s.busyKind, 'scan');
    expect(s.selectedOption!.calibration!.genTokS, 12.3);
    final c = AiCall.fromJson({
      'kind': 'triage',
      'at': '2026-10-30T12:00:00Z',
      'model': 'm',
      'prompt': 'P',
      'response': 'R',
      'outcome': 'ok',
    });
    expect(c.kind, 'triage');
    expect(c.prompt, 'P');
    expect(c.outcome, 'ok');
  });
}
