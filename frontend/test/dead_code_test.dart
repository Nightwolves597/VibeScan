import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('old findings feature, Lottie assets, SeverityColors are gone', () {
    expect(Directory('lib/features/findings').existsSync(), isFalse);
    expect(Directory('assets/lottie').existsSync(), isFalse);
    final pubspec = File('pubspec.yaml').readAsStringSync();
    expect(pubspec, isNot(contains('assets/lottie/')));
    final entries = Directory('lib').listSync(recursive: true);
    const bannedTokens = <String>[
      'SeverityColors',
      'package:lottie',
      'features/findings/',
      'Icons.radar',
      'kSeedColor',
    ];
    for (final f in entries.whereType<File>()) {
      if (!f.path.endsWith('.dart')) continue;
      final src = f.readAsStringSync();
      for (final banned in bannedTokens) {
        expect(
          src.contains(banned),
          isFalse,
          reason: '${f.path} still references $banned',
        );
      }
    }
  });
}
