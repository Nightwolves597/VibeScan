import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/remediation.dart';

void main() {
  test('Bandit remediation: why + link, empty fix (decision 4)', () {
    final p = splitRemediation(
      'Possible SQL injection vector through string-based query construction.'
      '\n\n'
      'See: https://bandit.readthedocs.io/en/1.9.4/plugins/'
      'b608_hardcoded_sql_expressions.html',
    );
    expect(
      p.why,
      'Possible SQL injection vector through string-based query construction.',
    );
    expect(p.fix, '');
    expect(
      p.link.toString(),
      'https://bandit.readthedocs.io/en/1.9.4/plugins/'
      'b608_hardcoded_sql_expressions.html',
    );
  });

  test('first paragraph is why, the rest is fix', () {
    final p = splitRemediation(
      'Line one\r\nline two.\r\n\r\nUse parameters.\n\nAlso validate.\n\n'
      'See: https://x.test/a',
    );
    expect(p.why, 'Line one line two.');
    expect(p.fix, 'Use parameters.\n\nAlso validate.');
    expect(p.link, Uri.parse('https://x.test/a'));
  });

  test('unsafe See: links are dropped, text is escaped', () {
    final p = splitRemediation('Bad\u202E thing.\n\nSee: javascript:alert(1)');
    expect(p.why, 'Bad\\u202E thing.');
    expect(p.link, isNull);
    expect(p.fix, '');
    expect(splitRemediation('').why, '');
    expect(splitRemediation('Only why.').link, isNull);
  });
}
