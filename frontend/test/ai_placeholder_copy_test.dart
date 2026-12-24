import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('no M1 placeholder copy for the AI remains', () {
    const bannedPhrases = <String>[
      'AI explanations are optional and arrive',
      'coming later',
      'installedModelOptions',
    ];
    final files = Directory('lib').listSync(recursive: true).whereType<File>();
    for (final f in files) {
      final src = f.readAsStringSync();
      for (final banned in bannedPhrases) {
        expect(
          src.contains(banned),
          isFalse,
          reason: '${f.path} still says $banned',
        );
      }
    }
  });
}
