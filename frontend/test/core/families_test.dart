import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/families.dart';
import 'package:vibescan_frontend/core/models.dart';

void main() {
  test('every mapped rule points at a defined family', () {
    for (final e in kRuleFamilyOf.entries) {
      expect(kRuleFamilies.containsKey(e.value), isTrue, reason: e.key);
    }
    expect(familyFor('B608')!.title, 'SQL built from strings');
    expect(familyFor('B602')!.id, 'shell_injection');
    expect(familyFor('B105')!.id, 'hardcoded_secrets');
    expect(familyFor('B999'), isNull);
    // Every Bandit id the backend maps to a category has a family
    // (backend/app/findings/categories.py).
    const ids =
        'B608 B602 B603 B604 B605 B606 B607 B307 B102 B609 B610 B611 B301 '
        'B302 B403 B506 B202 B313 B320 B405 B411 B701 B704 B311 B113 B201 '
        'B104 B108 B105 B106 B107 B501 B502 B503 B504 B505 B507 B323 B310 '
        'B312 B321 B401 B402 B303 B324 B304 B305';
    for (final id in ids.split(' ')) {
      expect(familyFor(id), isNotNull, reason: id);
    }
  });

  test('family table has the 25 families and 6 title spot checks', () {
    expect(kRuleFamilies, hasLength(25));
    expect(kRuleFamilies['xml_parsing']!.title, 'Unsafe XML parsing');
    expect(familyFor('B318')!.id, 'xml_parsing');
    expect(familyFor('B409')!.id, 'xml_parsing');
    expect(familyFor('B323')!.id, 'tls_verification');
    expect(familyFor('B505')!.id, 'weak_crypto');
    expect(familyFor('B112')!.id, 'swallowed_errors');
    expect(familyFor('B103')!.id, 'file_permissions');
  });

  test('topFamilies aggregates rule ids into families', () {
    const rules = [
      TopRule(ruleId: 'B608', scanner: 'bandit', count: 3, title: 'x'),
      TopRule(ruleId: 'B611', scanner: 'bandit', count: 2, title: 'x'),
      TopRule(ruleId: 'B602', scanner: 'bandit', count: 4, title: 'x'),
      TopRule(ruleId: 'B105', scanner: 'bandit', count: 1, title: 'x'),
      TopRule(ruleId: 'Z1', scanner: 'other', count: 5, title: 'Weird\u202E'),
    ];
    final top = topFamilies(rules);
    expect(top.map((f) => (f.id, f.title, f.count)).toList(), [
      ('sql_injection', 'SQL built from strings', 5),
      ('rule:Z1', 'Weird\\u202E', 5),
      ('shell_injection', 'Shell commands built from input', 4),
    ]);
  });

  test('topFamilies honours max and an empty list', () {
    expect(topFamilies(const <TopRule>[]), isEmpty);
    const rules = [
      TopRule(ruleId: 'B602', scanner: 'bandit', count: 4, title: 'x'),
      TopRule(ruleId: 'B105', scanner: 'bandit', count: 1, title: 'x'),
    ];
    expect(topFamilies(rules, max: 1).single.id, 'shell_injection');
  });

  test('topFamilies keeps the newest sample finding of each family', () {
    const rules = [
      TopRule(
        ruleId: 'B608',
        scanner: 'bandit',
        count: 2,
        title: 'SQL',
        sampleFindingId: 151,
      ),
      TopRule(
        ruleId: 'B611',
        scanner: 'bandit',
        count: 1,
        title: 'SQL',
        sampleFindingId: 99,
      ),
    ];
    expect(topFamilies(rules).single.sampleFindingId, 151);
  });

  test('topFamilies leaves the sample empty when no rule has one', () {
    const rules = [
      TopRule(ruleId: 'B608', scanner: 'bandit', count: 2, title: 'SQL'),
      TopRule(
        ruleId: 'B611',
        scanner: 'bandit',
        count: 1,
        title: 'SQL',
        sampleFindingId: 99,
      ),
      TopRule(ruleId: 'B602', scanner: 'bandit', count: 1, title: 'Shell'),
    ];
    final top = topFamilies(rules);
    expect(top.map((f) => (f.id, f.sampleFindingId)).toList(), [
      ('sql_injection', 99),
      ('shell_injection', null),
    ]);
  });

  test('analyzer rule ids map to their families', () {
    expect(
      kRuleFamilyOf['vibescan.rate_limit.otp_unlimited'],
      'missing_rate_limit',
    );
    expect(
      kRuleFamilyOf['vibescan.exposure.bind_all_interfaces'],
      'open_binding',
    );
    expect(kRuleFamilyOf['vibescan.exposure.debug_mode'], 'debug_mode');
    expect(
      kRuleFamilies['missing_auth']!.title,
      'Routes without a sign-in check',
    );
    final ids = kRuleFamilyOf.keys.where((k) => k.startsWith('vibescan.'));
    expect(ids, hasLength(22));
    final counts = <String, int>{};
    for (final id in ids) {
      final family = kRuleFamilyOf[id]!;
      counts[family] = (counts[family] ?? 0) + 1;
    }
    expect(counts, {
      'debug_mode': 1,
      'open_binding': 1,
      'missing_rate_limit': 7,
      'mfa_gaps': 5,
      'missing_auth': 5,
      'cookie_flags': 2,
      'cors_wildcard': 1,
    });
  });
}
