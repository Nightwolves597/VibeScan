import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('index.html: SVG + PNG favicons, inline Sonar splash, no inline script, '
      'no outbound host', () {
    final html = File('web/index.html').readAsStringSync();
    const expected = [
      '<link rel="icon" type="image/svg+xml" href="favicon.svg">',
      '<link rel="icon" type="image/png" sizes="32x32" href="favicon.png">',
      '<link rel="icon" type="image/png" sizes="16x16" href="icons/favicon-16.png">',
      '<meta name="color-scheme" content="light dark">',
      'M32 6 C40 10 46 11 53 11 V30',
      'prefers-reduced-motion',
      '<script src="flutter_bootstrap.js" async></script>',
    ];
    for (final fragment in expected) {
      expect(html, contains(fragment));
    }
    expect('<script'.allMatches(html).length, 1);
    final hostRe = RegExp(r'https?://[^"\s)]+');
    final hosts = <String?>{};
    for (final m in hostRe.allMatches(html)) {
      hosts.add(m[0]);
    }
    expect(hosts, everyElement('http://www.w3.org/2000/svg'));
    final fav = File('web/favicon.svg').readAsStringSync();
    expect(fav, contains('#0C9A86'));
    expect(fav, contains('@media (prefers-color-scheme: dark)'));
  });

  test('manifest.json uses the design-pass colours', () {
    final text = File('web/manifest.json').readAsStringSync();
    final manifest = jsonDecode(text) as Map<String, dynamic>;
    expect(manifest['background_color'], '#F2F2F7');
    expect(manifest['theme_color'], '#0A7CFF');
  });
}
