import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/ai_copy.dart';

import '../support/fakes.dart';

void main() {
  test('every reason code has copy', () {
    const codes = [
      'ollama_unreachable',
      'ollama_outdated',
      'model_missing',
      'model_not_allowed',
      'model_not_chat',
      'server_unreachable',
      'server_needs_key',
      'server_no_model',
      'low_memory',
      'no_eligible_findings',
      'warmup_failed',
      'repeated_failures',
      'budget_exhausted',
      'workspace_missing',
      'cancelled_by_user',
      'server_stopped',
      'internal_error',
      'not_started',
      'unsupported_mode',
    ];
    for (final code in codes) {
      expect(aiReasonCopy(code), isNotEmpty, reason: code);
    }
    expect(aiReasonCopy(null), '');
    expect(aiReasonCopy('not_requested'), '');
  });

  test('exact copy with values', () {
    expect(
      aiReasonCopy('ollama_unreachable'),
      'The local AI (Ollama) is not running. '
      'Start VibeScan with run.cmd, then press Re-run AI.',
    );
    expect(
      aiReasonCopy('ollama_outdated', version: '0.34.3'),
      'Ollama 0.34.3 is too old for AI explanations '
      '(needs 0.40.4 or newer). Run setup again to update it.',
    );
    expect(
      aiReasonCopy('ollama_outdated', version: '0.3\u202E'),
      contains(r'0.3\u202E'),
    );
    expect(
      aiReasonCopy('budget_exhausted', notReached: 4),
      'The AI time budget ran out; 4 findings were not checked. '
      'Raise it in Settings and press Re-run AI.',
    );
    expect(
      aiReasonCopy('budget_exhausted', notReached: 1),
      contains('1 finding was not checked'),
    );
    expect(aiReasonCopy('repeated_failures'), aiReasonCopy('warmup_failed'));
    expect(
      aiReasonCopy('brand_new\u202E'),
      r'The local AI stopped (brand_new\u202E). Press Re-run AI.',
    );
  });

  test('verdict words, sentence, estimate and eta', () {
    final ai = fakeFindingAi();
    expect(
      verdictSentence(ai),
      'The local AI thinks this is likely a false alarm (fairly sure): '
      'The password is a placeholder in a test fixture.',
    );
    expect(
      findingsEstimate(
        budgetMin: 10,
        genTokS: 12,
        prefillTokS: 120,
        model: 'qwen2.5-coder:1.5b',
      ),
      40,
    );
    expect(
      findingsEstimate(
        budgetMin: 10,
        genTokS: 4,
        prefillTokS: 40,
        model: 'qwen2.5-coder:7b',
      ),
      12,
    );
    expect(etaText(240), 'about 4 min left');
    expect(etaText(30), 'under a minute left');
    expect(etaText(null), '');
  });
}
