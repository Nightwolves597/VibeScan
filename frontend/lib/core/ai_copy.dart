/// Plain-language copy for the local AI layer (spec section 10.3 plus plan
/// decision 14), and the small formulas the UI needs. Every string is exact.
library;

import 'ai_models.dart';
import 'models.dart' show OllamaHealth, escapeControlChars;

/// Caption above an AI explanation.
const String kAiExplainedCaption = 'Explained by the local AI';

/// Caption above an AI-suggested fix.
const String kAiFixCaption =
    'Suggested by the local AI — check it before you change your code';

/// Note on a finding the AI found itself.
const String kAiSuggestionNote =
    'Found by the local AI, not by a scanner. Check it yourself.';

const String _stoppedProperly =
    'The local AI stopped answering properly, so it was switched off for '
    'this scan. Press Re-run AI to try again.';

/// The reason code that explains why the local AI is not ready, from
/// `health.ollama`: the backend's `ai_reason`, else `ollama_unreachable` when
/// Ollama did not answer; `null` when there is nothing to explain.
String? healthAiReason(OllamaHealth ollama) {
  final reason = ollama.ai.aiReason;
  if (reason != null) return reason;
  return ollama.reachable ? null : 'ollama_unreachable';
}

/// The sentence for an AI reason [code]; empty for none or `not_requested`.
/// [version] fills `ollama_outdated`, [notReached] fills `budget_exhausted`.
String aiReasonCopy(String? code, {String? version, int notReached = 0}) {
  switch (code) {
    case null:
    case 'not_requested':
      return '';
    case 'ollama_unreachable':
      return 'The local AI (Ollama) is not running. Start VibeScan with '
          'run.cmd, then press Re-run AI.';
    case 'ollama_outdated':
      final v = escapeControlChars(version ?? 'unknown');
      return 'Ollama $v is too old for AI explanations (needs 0.40.4 or '
          'newer). Run setup again to update it.';
    case 'model_missing':
      return 'No AI model is installed. Pick or download one in My PC.';
    case 'model_not_allowed':
      return 'This model runs in the cloud, so VibeScan will not send it your '
          'code. Pick a local one in My PC.';
    case 'model_not_chat':
      return 'This model cannot write answers. Pick another one in My PC.';
    case 'server_unreachable':
      return 'The AI app you picked is not answering. Open it and start its '
          'local server, or pick another AI in My PC.';
    case 'server_needs_key':
      return 'The AI app you picked asks for an API key. Turn the key off in '
          'its server settings.';
    case 'server_no_model':
      return 'The AI app you picked does not have that model any more. Pick '
          'one in My PC.';
    case 'low_memory':
      return 'Not enough free memory for the AI model. Close other apps, '
          'then press Re-run AI.';
    case 'budget_exhausted':
      final what = notReached == 1
          ? '1 finding was not checked'
          : '$notReached findings were not checked';
      return 'The AI time budget ran out; $what. Raise it in Settings and '
          'press Re-run AI.';
    case 'repeated_failures':
    case 'warmup_failed':
      return _stoppedProperly;
    case 'workspace_missing':
      return 'The project files are no longer on disk, so the AI could only '
          'check findings, not review code.';
    case 'cancelled_by_user':
      return 'You stopped the AI. Results so far are kept.';
    case 'server_stopped':
      return 'VibeScan was closed while the AI was working. Press Re-run AI.';
    case 'no_eligible_findings':
      return 'Nothing for the AI to check.';
    case 'not_started':
      return 'The local AI did not start for this scan. Press Re-run AI.';
    case 'internal_error':
      return 'The local AI hit an unexpected problem. Press Re-run AI to try '
          'again.';
    case 'unsupported_mode':
      return 'The local AI does not check this kind of scan.';
    default:
      return 'The local AI stopped (${escapeControlChars(code)}). Press '
          'Re-run AI.';
  }
}

/// The chip text for a verdict.
String verdictLabel(AiVerdict v) {
  return switch (v) {
    AiVerdict.likelyReal => 'Likely real',
    AiVerdict.likelyFalsePositive => 'Likely false alarm',
    AiVerdict.unsure => 'Unsure',
  };
}

/// `high` / `medium` / `low` in plain words; empty for anything else.
String confidenceWords(String? c) {
  return switch (c) {
    'high' => 'very sure',
    'medium' => 'fairly sure',
    'low' => 'not very sure',
    _ => '',
  };
}

/// The one-sentence verdict shown on an expanded finding; empty without one.
String verdictSentence(FindingAi ai) {
  final verdict = ai.verdict;
  if (verdict == null) return '';
  final tail = ': ${escapeControlChars(ai.reason ?? '')}';
  final words = confidenceWords(ai.confidence);
  final sure = words.isEmpty ? '' : ' ($words)';
  if (verdict == AiVerdict.unsure) {
    return 'The local AI is not sure about this one$tail';
  }
  if (verdict == AiVerdict.likelyReal) {
    return 'The local AI thinks this is likely real$sure$tail';
  }
  return 'The local AI thinks this is likely a false alarm$sure$tail';
}

const Map<String, int> _triageBatch = <String, int>{
  'qwen2.5-coder:7b': 4,
  'qwen2.5-coder:1.5b': 5,
};

/// About how many findings a triage pass checks in [budgetMin] minutes. The
/// same formula as the backend's `budget.findings_estimate`: one batch costs
/// `20 + 1200 / prefill + (60 + 90 * b) / gen` seconds.
int findingsEstimate({
  required int budgetMin,
  required double genTokS,
  required double prefillTokS,
  required String model,
}) {
  if (genTokS <= 0 || prefillTokS <= 0) return 0;
  final b = _triageBatch[model] ?? 4;
  final perBatch = 20 + 1200 / prefillTokS + (60 + 90 * b) / genTokS;
  return (budgetMin * 60 / perBatch).floor() * b;
}

/// "about 4 min left", "under a minute left" or nothing.
String etaText(int? etaS) {
  if (etaS == null) return '';
  if (etaS < 60) return 'under a minute left';
  return 'about ${(etaS / 60).ceil()} min left';
}
