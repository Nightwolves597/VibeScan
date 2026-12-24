import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/titles.dart';

import '../support/fakes.dart';

void main() {
  test('plain titles by rule id, unknown titles pass through escaped', () {
    expect(
      plainTitle(fakeFinding(title: 'hardcoded_sql_expressions')),
      'Database query built from text (SQL injection)',
    );
    expect(
      plainTitle(fakeFinding(title: 'x', ruleId: 'B113')),
      'Web request without a timeout',
    );
    expect(
      plainTitle(fakeFinding(title: 'Odd\u202Etitle', ruleId: 'Z999')),
      'Odd\\u202Etitle',
    );
    for (final id in ['B313', 'B320']) {
      expect(kPlainTitles[id], 'XML parsed unsafely');
    }
    for (final id in ['B405', 'B411']) {
      expect(kPlainTitles[id], 'Unsafe XML library imported');
    }
  });

  test('analyzer findings show the route checks label', () {
    expect(detectorLabel('analyzer'), 'VibeScan route checks');
    expect(detectorLabel('bandit'), 'bandit');
    expect(detectorLabel('odd\u202E'), 'odd\\u202E');
    expect(kDetectorLabels, hasLength(1));
  });
}
