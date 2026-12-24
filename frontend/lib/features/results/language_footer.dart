import '../../core/models.dart';
import '../../core/status.dart';

/// Display names of the language keys the backend reports.
const Map<String, String> kLanguageNames = <String, String>{
  'python': 'Python',
  'javascript': 'JavaScript',
  'typescript': 'TypeScript',
  'php': 'PHP',
  'ruby': 'Ruby',
  'go': 'Go',
  'java': 'Java',
  'kotlin': 'Kotlin',
  'dart': 'Dart',
  'shell': 'Shell',
  'html': 'HTML',
  'yaml': 'YAML',
  'json': 'JSON',
  'dockerfile': 'Dockerfile',
  'sql': 'SQL',
  'other': 'Other',
};

String _nameOf(String key) => kLanguageNames[key] ?? escapeControlChars(key);

/// Entries by file count (most first), ties by display name.
List<MapEntry<String, LanguageCoverage>> _ranked(
  Iterable<MapEntry<String, LanguageCoverage>> entries,
) {
  final list = entries.toList();
  list.sort((a, b) {
    final byFiles = b.value.files.compareTo(a.value.files);
    if (byFiles != 0) return byFiles;
    return _nameOf(a.key).compareTo(_nameOf(b.key));
  });
  return list;
}

/// The per-language coverage line of the results footer, e.g. `Scanned:
/// JavaScript 30/34 · Python 12 · Not scanned: PHP 3 (Semgrep isn't available
/// on this PC)`; null when the scan reports no languages.
String? languageFooter(RiskSummary? summary) {
  final languages = summary?.languages ?? const <String, LanguageCoverage>{};
  if (languages.isEmpty) return null;
  final scanned = _ranked(
    languages.entries.where((e) => e.value.status != 'not_scanned'),
  );
  final skipped = _ranked(
    languages.entries.where((e) => e.value.status == 'not_scanned'),
  );
  final groups = <String>[];
  if (scanned.isNotEmpty) {
    final parts = [
      for (final e in scanned)
        e.value.status == 'partial'
            ? '${_nameOf(e.key)} ${e.value.scanned}/${e.value.files}'
            : '${_nameOf(e.key)} ${e.value.files}',
    ];
    groups.add('Scanned: ${parts.join(' · ')}');
  }
  if (skipped.isNotEmpty) {
    final parts = [
      for (final e in skipped)
        e.value.reason == null
            ? '${_nameOf(e.key)} ${e.value.files}'
            : '${_nameOf(e.key)} ${e.value.files} '
                  '(${coverageReasonCopy(e.value.reason!)})',
    ];
    groups.add('Not scanned: ${parts.join(' · ')}');
  }
  return groups.join(' · ');
}
