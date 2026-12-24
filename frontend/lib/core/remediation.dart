import 'package:flutter/foundation.dart' show immutable;

import 'models.dart' show escapeControlChars;

/// Remediation text comes from Bandit/AI output. Only absolute http(s) URLs
/// with a host may ever reach url_launcher (Review Focus 3).
Uri? safeExternalUri(String? href) {
  if (href == null || href.trim().isEmpty) return null;
  final uri = Uri.tryParse(href.trim());
  if (uri == null) return null;
  if (uri.scheme != 'http' && uri.scheme != 'https') return null;
  if (uri.host.isEmpty) return null;
  return uri;
}

/// A finding's remediation text split for the Why and Fix boxes.
@immutable
class RemediationParts {
  const RemediationParts({required this.why, required this.fix, this.link});

  /// First paragraph on one line, escaped.
  final String why;

  /// The rest, escaped with line breaks kept; empty for Bandit findings.
  final String fix;

  /// The trailing `See: <url>` link when it is a safe http(s) URL.
  final Uri? link;
}

final RegExp _seeLine = RegExp(r'^See:\s*(\S+)\s*$');
final RegExp _paragraphBreak = RegExp(r'\n\s*\n');
final RegExp _lineBreak = RegExp(r'\s*\n\s*');

/// Splits remediation text: an optional last `See: <url>` line becomes
/// [RemediationParts.link]; the first paragraph is the why, the rest the fix.
RemediationParts splitRemediation(String text) {
  var body = text.replaceAll('\r\n', '\n').trim();
  Uri? link;
  final lines = body.split('\n');
  final match = _seeLine.firstMatch(lines.last);
  if (match != null) {
    link = safeExternalUri(match.group(1));
    body = lines.sublist(0, lines.length - 1).join('\n').trim();
  }
  final split = _paragraphBreak.firstMatch(body);
  final first = split == null ? body : body.substring(0, split.start);
  final rest = split == null ? '' : body.substring(split.end).trim();
  return RemediationParts(
    why: escapeControlChars(first.replaceAll(_lineBreak, ' ')),
    fix: escapeControlChars(rest, keepWhitespace: true),
    link: link,
  );
}
