import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  const files = <String>[
    'Inter-Regular.ttf',
    'Inter-Medium.ttf',
    'Inter-SemiBold.ttf',
    'Inter-Bold.ttf',
    'JetBrainsMono-Regular.ttf',
    'JetBrainsMono-Bold.ttf',
  ];

  for (final name in files) {
    test('$name is a vendored TrueType font', () {
      final file = File('assets/fonts/$name');
      expect(
        file.existsSync(),
        isTrue,
        reason: 'assets/fonts/$name is missing',
      );
      final bytes = file.readAsBytesSync();
      // TrueType sfnt version 1.0 magic.
      expect(bytes.sublist(0, 4), equals(<int>[0x00, 0x01, 0x00, 0x00]));
      expect(bytes.length, greaterThan(100 * 1024));
    });
  }

  test('LICENSE-OFL.txt carries both copyright notices and the OFL text', () {
    final text = File('assets/fonts/LICENSE-OFL.txt').readAsStringSync();
    expect(text, contains('The Inter Project Authors'));
    expect(text, contains('The JetBrains Mono Project Authors'));
    expect(text, contains('SIL OPEN FONT LICENSE Version 1.1'));
  });

  test('pubspec declares both font families', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    expect(pubspec, contains('family: Inter'));
    expect(pubspec, contains('family: JetBrainsMono'));
    expect(pubspec, contains('assets/fonts/Inter-SemiBold.ttf'));
    expect(pubspec, contains('assets/fonts/JetBrainsMono-Bold.ttf'));
  });
}
