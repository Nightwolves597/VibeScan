import 'package:flutter/material.dart';

import 'models.dart' show escapeControlChars;

String formatBytes(int bytes) {
  if (bytes < 1024) return '$bytes B';
  final kb = bytes / 1024;
  if (kb < 1024) return '${kb.toStringAsFixed(kb < 10 ? 1 : 0)} KB';
  final mb = kb / 1024;
  if (mb < 1024) return '${mb.toStringAsFixed(1)} MB';
  return '${(mb / 1024).toStringAsFixed(2)} GB';
}

String _two(int n) => n.toString().padLeft(2, '0');

String _isoDate(DateTime t) => '${t.year}-${_two(t.month)}-${_two(t.day)}';

/// "just now", "3 min ago", "2 h ago", "yesterday", "5 days ago", else an
/// ISO date. A time slightly in the future (clock skew) reads as "just now".
String relativeTime(DateTime? time, {DateTime? now}) {
  if (time == null) return '-';
  final reference = (now ?? DateTime.now()).toUtc();
  final diff = reference.difference(time.toUtc());
  if (diff.inSeconds < 45) return 'just now';
  if (diff.inMinutes < 60) return '${diff.inMinutes} min ago';
  if (diff.inHours < 24) return '${diff.inHours} h ago';
  if (diff.inDays < 2) return 'yesterday';
  if (diff.inDays < 30) return '${diff.inDays} days ago';
  return _isoDate(time.toLocal());
}

String formatDateTime(DateTime? time) {
  if (time == null) return '-';
  final l = time.toLocal();
  final clock = '${_two(l.hour)}:${_two(l.minute)}:${_two(l.second)}';
  return '${_isoDate(l)} $clock';
}

const List<String> kSeverityOrder = <String>[
  'critical',
  'high',
  'medium',
  'low',
  'info',
];

int severityRank(String severity) {
  final i = kSeverityOrder.indexOf(severity);
  return i < 0 ? kSeverityOrder.length : i;
}

String severityLabel(String severity) => switch (severity) {
  'critical' => 'Critical',
  'high' => 'High',
  'medium' => 'Medium',
  'low' => 'Low',
  'info' => 'Info',
  _ => escapeControlChars(severity),
};

/// Scan.phase values in pipeline order (contract db/models.py).
const List<String> kPhaseOrder = <String>[
  'queued',
  'extract',
  'inventory',
  'bandit',
  'semgrep',
  'analyzers',
  'ai_triage',
  'ai_review',
  'summary',
  'done',
];

String phaseLabel(String phase) => switch (phase) {
  'queued' => 'Queued',
  'extract' => 'Extract',
  'inventory' => 'Inventory',
  'bandit' => 'Bandit',
  'semgrep' => 'Semgrep',
  'analyzers' => 'Analyzers',
  'ai_triage' => 'AI triage',
  'ai_review' => 'AI review',
  'summary' => 'Summary',
  'done' => 'Done',
  _ => escapeControlChars(phase),
};

const List<String> kFindingStatuses = <String>[
  'open',
  'confirmed',
  'fixed',
  'false_positive',
  'accepted_risk',
  'dismissed',
];

String statusLabel(String status) => switch (status) {
  'open' => 'Open',
  'confirmed' => 'Confirmed',
  'fixed' => 'Fixed',
  'false_positive' => 'Not an issue',
  'accepted_risk' => 'Accepted risk',
  'dismissed' => 'Dismissed',
  'queued' => 'Queued',
  'running' => 'Running',
  'done' => 'Done',
  'failed' => 'Failed',
  'cancelled' => 'Cancelled',
  _ => escapeControlChars(status),
};

/// The 12 real categories in display order (contract CATEGORY_META order).
const List<String> kCategoryIds = <String>[
  'injection',
  'xss_csrf_ssrf',
  'payload_svg',
  'jwt',
  'session',
  'rate_limit',
  'dos',
  'exposure',
  'protocols',
  'mfa',
  'api_auth',
  'email_auth',
];

String categoryLabel(String id) => switch (id) {
  'injection' => 'Injection / SQLi',
  'xss_csrf_ssrf' => 'XSS / CSRF / SSRF',
  'payload_svg' => 'Payload handling / SVG',
  'jwt' => 'JWT secrets & verification',
  'session' => 'Session management',
  'rate_limit' => 'Rate limiting',
  'dos' => 'DoS exposure',
  'exposure' => 'Exposure: ports, services, consoles',
  'protocols' => 'Insecure protocols',
  'mfa' => 'MFA',
  'api_auth' => 'API misplacement / missing auth',
  'email_auth' => 'Spear-phishing exposure (SPF/DKIM/DMARC)',
  'meta' => 'Scanner meta',
  'uncategorised' => 'Uncategorised',
  _ => escapeControlChars(id),
};

/// Static switch so Flutter's icon tree-shaking keeps only these glyphs.
IconData categoryIcon(String id) => switch (id) {
  'injection' => Icons.storage_outlined,
  'xss_csrf_ssrf' => Icons.code_off_outlined,
  'payload_svg' => Icons.upload_file_outlined,
  'jwt' => Icons.key_outlined,
  'session' => Icons.cookie_outlined,
  'rate_limit' => Icons.speed_outlined,
  'dos' => Icons.waves_outlined,
  'exposure' => Icons.public_outlined,
  'protocols' => Icons.lock_open_outlined,
  'mfa' => Icons.phonelink_lock_outlined,
  'api_auth' => Icons.api_outlined,
  'email_auth' => Icons.alternate_email_outlined,
  'meta' => Icons.info_outline,
  _ => Icons.bug_report_outlined,
};

/// Grade thresholds (spec section 14): A < 5, B < 15, C < 35, D < 70, else F.
String gradeFor(double risk) {
  if (risk < 5) return 'A';
  if (risk < 15) return 'B';
  if (risk < 35) return 'C';
  if (risk < 70) return 'D';
  return 'F';
}

/// "Good morning" (05-11), "Good afternoon" (12-17) or "Good evening", plus
/// the trimmed, escaped [displayName] when there is one. [local] is the
/// browser's clock.
String greetingFor(DateTime local, String displayName) {
  final hour = local.hour;
  final String hello;
  if (hour >= 5 && hour < 12) {
    hello = 'Good morning';
  } else if (hour >= 12 && hour < 18) {
    hello = 'Good afternoon';
  } else {
    hello = 'Good evening';
  }
  final name = displayName.trim();
  if (name.isEmpty) return hello;
  return '$hello, ${escapeControlChars(name)}';
}
