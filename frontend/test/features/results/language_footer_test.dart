import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/features/results/language_footer.dart';

import '../../support/fakes.dart';

const js = LanguageCoverage(
  files: 34,
  skipped: 1,
  scanned: 30,
  status: 'partial',
  reason: 'no_output',
);

void main() {
  test('scanned, then not scanned, each by file count', () {
    final s = fakeSummary(
      languages: const {
        'python': LanguageCoverage(
          files: 12,
          skipped: 0,
          scanned: 12,
          scanners: ['bandit'],
          status: 'ran',
        ),
        'javascript': js,
        'php': LanguageCoverage(
          files: 3,
          skipped: 0,
          scanned: 0,
          status: 'not_scanned',
          reason: 'semgrep_unavailable',
        ),
        'dart': LanguageCoverage(
          files: 2,
          skipped: 0,
          scanned: 0,
          status: 'not_scanned',
          reason: 'no_detector',
        ),
      },
    );
    expect(
      languageFooter(s),
      'Scanned: JavaScript 30/34 · Python 12 · Not scanned: '
      "PHP 3 (Semgrep isn't available on this PC) · Dart 2 (no detector yet)",
    );
  });

  test('nothing for scans without languages; unknown names are escaped', () {
    expect(languageFooter(fakeSummary()), isNull);
    expect(languageFooter(null), isNull);
    final odd = languageFooter(
      fakeSummary(
        languages: const {
          'cob\u202Eol': LanguageCoverage(
            files: 1,
            skipped: 0,
            scanned: 0,
            status: 'not_scanned',
          ),
        },
      ),
    );
    expect(odd, r'Not scanned: cob\u202Eol 1');
  });

  test('ties on file count sort by name', () {
    final s = fakeSummary(
      languages: const {
        'ruby': LanguageCoverage(
          files: 4,
          skipped: 0,
          scanned: 4,
          status: 'ran',
        ),
        'go': LanguageCoverage(files: 4, skipped: 0, scanned: 4, status: 'ran'),
      },
    );
    expect(languageFooter(s), 'Scanned: Go 4 · Ruby 4');
  });
}
