import 'package:flutter/foundation.dart' show immutable;

import 'models.dart';

@immutable
class RuleFamily {
  const RuleFamily(this.id, this.title);

  final String id;
  final String title;
}

/// Rule id to family id.
const Map<String, String> kRuleFamilyOf = <String, String>{
  'B608': 'sql_injection',
  'B610': 'sql_injection',
  'B611': 'sql_injection',
  'B601': 'shell_injection',
  'B602': 'shell_injection',
  'B603': 'shell_injection',
  'B604': 'shell_injection',
  'B605': 'shell_injection',
  'B606': 'shell_injection',
  'B607': 'shell_injection',
  'B609': 'shell_injection',
  'B102': 'code_eval',
  'B307': 'code_eval',
  'B301': 'unsafe_deserialization',
  'B302': 'unsafe_deserialization',
  'B403': 'unsafe_deserialization',
  'B506': 'unsafe_deserialization',
  'B313': 'xml_parsing',
  'B314': 'xml_parsing',
  'B315': 'xml_parsing',
  'B316': 'xml_parsing',
  'B317': 'xml_parsing',
  'B318': 'xml_parsing',
  'B319': 'xml_parsing',
  'B320': 'xml_parsing',
  'B405': 'xml_parsing',
  'B406': 'xml_parsing',
  'B407': 'xml_parsing',
  'B408': 'xml_parsing',
  'B409': 'xml_parsing',
  'B410': 'xml_parsing',
  'B411': 'xml_parsing',
  'B202': 'archive_extraction',
  'B701': 'unescaped_html',
  'B702': 'unescaped_html',
  'B703': 'unescaped_html',
  'B704': 'unescaped_html',
  'B311': 'weak_random',
  'B113': 'missing_timeout',
  'B201': 'debug_mode',
  'B104': 'open_binding',
  'B108': 'temp_files',
  'B105': 'hardcoded_secrets',
  'B106': 'hardcoded_secrets',
  'B107': 'hardcoded_secrets',
  'B323': 'tls_verification',
  'B501': 'tls_verification',
  'B502': 'tls_verification',
  'B503': 'tls_verification',
  'B504': 'tls_verification',
  'B507': 'tls_verification',
  'B312': 'plaintext_protocols',
  'B321': 'plaintext_protocols',
  'B401': 'plaintext_protocols',
  'B402': 'plaintext_protocols',
  'B310': 'url_schemes',
  'B303': 'weak_crypto',
  'B304': 'weak_crypto',
  'B305': 'weak_crypto',
  'B324': 'weak_crypto',
  'B505': 'weak_crypto',
  'B101': 'assert_checks',
  'B110': 'swallowed_errors',
  'B112': 'swallowed_errors',
  'B103': 'file_permissions',
  // VibeScan route checks (source tool `analyzer`).
  'vibescan.exposure.debug_mode': 'debug_mode',
  'vibescan.exposure.bind_all_interfaces': 'open_binding',
  'vibescan.rate_limit.login_unlimited': 'missing_rate_limit',
  'vibescan.rate_limit.reset_unlimited': 'missing_rate_limit',
  'vibescan.rate_limit.otp_unlimited': 'missing_rate_limit',
  'vibescan.rate_limit.signup_unlimited': 'missing_rate_limit',
  'vibescan.rate_limit.payment_unlimited': 'missing_rate_limit',
  'vibescan.rate_limit.auth_global_only': 'missing_rate_limit',
  'vibescan.rate_limit.disabled_by_config': 'missing_rate_limit',
  'vibescan.mfa.otp_bypass_constant': 'mfa_gaps',
  'vibescan.mfa.bypass_flag': 'mfa_gaps',
  'vibescan.mfa.disabled_by_config': 'mfa_gaps',
  'vibescan.mfa.otp_compare_timing': 'mfa_gaps',
  'vibescan.mfa.password_login_without_mfa': 'mfa_gaps',
  'vibescan.api_auth.no_auth_layer': 'missing_auth',
  'vibescan.api_auth.mutating_route_unauthenticated': 'missing_auth',
  'vibescan.api_auth.admin_route_unauthenticated': 'missing_auth',
  'vibescan.api_auth.sensitive_get_unauthenticated': 'missing_auth',
  'vibescan.api_auth.webhook_unverified': 'missing_auth',
  'vibescan.session.cookie_insecure_config': 'cookie_flags',
  'vibescan.session.token_cookie_flags': 'cookie_flags',
  'vibescan.exposure.cors_wildcard': 'cors_wildcard',
};

/// Family id to family (20 Bandit families, then 5 for the route checks).
const Map<String, RuleFamily> kRuleFamilies = <String, RuleFamily>{
  'sql_injection': RuleFamily('sql_injection', 'SQL built from strings'),
  'shell_injection': RuleFamily(
    'shell_injection',
    'Shell commands built from input',
  ),
  'code_eval': RuleFamily('code_eval', 'Running code from strings'),
  'unsafe_deserialization': RuleFamily(
    'unsafe_deserialization',
    'Loading untrusted data formats',
  ),
  'xml_parsing': RuleFamily('xml_parsing', 'Unsafe XML parsing'),
  'archive_extraction': RuleFamily(
    'archive_extraction',
    'Unpacking archives without checks',
  ),
  'unescaped_html': RuleFamily(
    'unescaped_html',
    'HTML output without escaping',
  ),
  'weak_random': RuleFamily('weak_random', 'Guessable random values'),
  'missing_timeout': RuleFamily(
    'missing_timeout',
    'Network calls without a timeout',
  ),
  'debug_mode': RuleFamily('debug_mode', 'Debug mode left on'),
  'open_binding': RuleFamily(
    'open_binding',
    'Listening on every network interface',
  ),
  'temp_files': RuleFamily('temp_files', 'Predictable temporary files'),
  'hardcoded_secrets': RuleFamily(
    'hardcoded_secrets',
    'Passwords and keys in code',
  ),
  'tls_verification': RuleFamily(
    'tls_verification',
    'Turned-off certificate checks',
  ),
  'plaintext_protocols': RuleFamily(
    'plaintext_protocols',
    'Unencrypted protocols',
  ),
  'url_schemes': RuleFamily(
    'url_schemes',
    'Opening URLs without checking the scheme',
  ),
  'weak_crypto': RuleFamily('weak_crypto', 'Weak hashing or encryption'),
  'assert_checks': RuleFamily(
    'assert_checks',
    'Security checks done with assert',
  ),
  'swallowed_errors': RuleFamily('swallowed_errors', 'Errors silently ignored'),
  'file_permissions': RuleFamily('file_permissions', 'Files open to everyone'),
  'missing_rate_limit': RuleFamily(
    'missing_rate_limit',
    'No rate limit on sign-in and reset routes',
  ),
  'mfa_gaps': RuleFamily('mfa_gaps', 'Second factor missing or bypassable'),
  'missing_auth': RuleFamily('missing_auth', 'Routes without a sign-in check'),
  'cookie_flags': RuleFamily(
    'cookie_flags',
    'Session cookies without safe flags',
  ),
  'cors_wildcard': RuleFamily('cors_wildcard', 'CORS open to every site'),
};

/// The family a rule id belongs to, or null for an unknown rule.
RuleFamily? familyFor(String ruleId) {
  final id = kRuleFamilyOf[ruleId];
  return id == null ? null : kRuleFamilies[id];
}

/// One family (or unknown rule) in "What you run into most".
@immutable
class FamilyCount {
  const FamilyCount({
    required this.id,
    required this.title,
    required this.count,
    this.sampleFindingId,
  });

  final String id;
  final String title;
  final int count;

  /// The newest open finding of the family, for the pattern explainer.
  final int? sampleFindingId;
}

/// Groups [rules] by family (an unknown rule is its own `rule:<id>` group),
/// sums the counts, keeps the newest (largest) sample finding id and returns
/// the [max] biggest: count descending, then title.
List<FamilyCount> topFamilies(List<TopRule> rules, {int max = 3}) {
  final counts = <String, int>{};
  final titles = <String, String>{};
  final samples = <String, int>{};
  for (final rule in rules) {
    final family = familyFor(rule.ruleId);
    final id = family?.id ?? 'rule:${rule.ruleId}';
    counts[id] = (counts[id] ?? 0) + rule.count;
    final title = family?.title ?? escapeControlChars(rule.title);
    titles.putIfAbsent(id, () => title);
    final sample = rule.sampleFindingId;
    final kept = samples[id];
    if (sample != null && (kept == null || sample > kept)) {
      samples[id] = sample;
    }
  }
  final result = <FamilyCount>[];
  for (final entry in counts.entries) {
    final group = FamilyCount(
      id: entry.key,
      title: titles[entry.key] ?? '',
      count: entry.value,
      sampleFindingId: samples[entry.key],
    );
    result.add(group);
  }
  result.sort((a, b) {
    final byCount = b.count.compareTo(a.count);
    return byCount != 0 ? byCount : a.title.compareTo(b.title);
  });
  return result.take(max).toList(growable: false);
}
