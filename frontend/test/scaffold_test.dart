import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  final pubspec = File('pubspec.yaml').readAsStringSync();

  test('pubspec pins every contract dependency', () {
    const required = <String>[
      'go_router: ^18.1.0',
      'flutter_riverpod: ^3.4.3',
      'http: ^1.6.0',
      'file_picker: ^13.1.0',
      'desktop_drop: ^0.8.4',
      'lottie: ^3.6.1',
      'flutter_animate: ^4.5.2',
      'responsive_framework: ^1.5.1',
      'flutter_markdown_plus: ^1.0.12',
      're_highlight: ^0.0.3',
      'web: ^1.1.1',
      'url_launcher: ^6.3.3',
      'flutter_web_plugins:',
    ];
    for (final line in required) {
      expect(
        pubspec,
        contains(line),
        reason: 'pubspec.yaml is missing "$line"',
      );
    }
  });

  test('pubspec has no forbidden packages', () {
    expect(pubspec, isNot(contains('google_fonts')));
    expect(pubspec, isNot(contains('\n  dio:')));
    expect(pubspec, isNot(contains('material_ui')));
    expect(pubspec, contains('name: vibescan_frontend'));
  });

  test('analysis options forbid dart:html and enable single quotes', () {
    final options = File('analysis_options.yaml').readAsStringSync();
    expect(options, contains('include: package:flutter_lints/flutter.yaml'));
    expect(options, contains('avoid_web_libraries_in_flutter'));
    expect(options, contains('prefer_single_quotes'));
  });
}
