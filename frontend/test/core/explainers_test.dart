import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/explainers.dart';
import 'package:vibescan_frontend/core/families.dart';

void main() {
  test('every family has an explainer within the copy rules', () {
    expect(kExplainers.keys.toSet(), kRuleFamilies.keys.toSet());
    for (final MapEntry(:key, :value) in kExplainers.entries) {
      for (final text in [value.what, value.spot, value.avoid]) {
        expect(text.trim(), isNotEmpty, reason: key);
        expect(text.length, lessThanOrEqualTo(240), reason: key);
        expect(text, isNot(matches(RegExp(r'CWE-|OWASP|A0\d:'))), reason: key);
      }
    }
    expect(
      kExplainers['sql_injection']!.what,
      'Your code builds a database query by gluing text together, so a '
      'visitor can slip their own SQL into it.',
    );
    expect(
      kExplainers['sql_injection']!.spot,
      'Look for f-strings, + or % inside execute(), raw() or extra() calls.',
    );
    expect(
      kExplainers['sql_injection']!.avoid,
      'Pass values as query parameters (cursor.execute(sql, params)) or use '
      "the ORM's filters instead of building the string.",
    );
  });
}
