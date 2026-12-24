/// Copy of the network module (M5): step labels, coverage reasons, scope
/// names, notes and rule titles, plus the client-side host syntax hint.
library;

import '../../core/models.dart' show hasForbiddenControls;

/// Waiting-screen step labels by phase (spec §11.2).
const Map<String, String> kNetworkStepLabels = {
  'queued': 'Queued',
  'net_resolve': 'Finding the device',
  'net_listeners': 'Listening programs',
  'net_ports': 'Ports',
  'net_services': 'Services',
  'net_http': 'Web pages',
  'net_tls': 'Encryption',
  'net_ratelimit': 'Login rate limit',
  'summary': 'Summary',
  'done': 'Done',
};

const Map<String, String> _coverageCopy = {
  'probe_off': 'turned off for this check',
  'no_http_service': 'no web service answered',
  'no_login_page': 'no login page found',
  'target_unreachable': 'the device did not answer',
  'cap_reached': 'connection limit reached',
  'time_limit': 'time limit reached',
  'tls_probe_limited': 'old TLS versions could not be tested on this computer',
  'server_errors': 'stopped because the server returned errors',
  'not_applicable': 'VibeScan never load-tests a device',
};

/// The coverage reason line of a network scan (spec §11.4); null for a code
/// this module does not word (the shared copy then applies).
String? networkCoverageCopy(String code) => _coverageCopy[code];

/// The scope chip: `loopback`, `private` or `public` in plain words.
String scopeLabel(String scope) {
  return switch (scope) {
    'loopback' => 'This computer',
    'private' => 'Local network',
    'public' => 'Internet',
    _ => scope,
  };
}

/// Tooltip of a TLS grade with a `?` suffix.
const kTlsLimitedTooltip =
    'old TLS versions could not be tested on this computer';

/// Footnote under the ownership panel.
const kAntivirusNote =
    'Your antivirus may mention a port scan — that is this check.';

/// Explains the opt-in rate-limit switch.
const kRateLimitExplain =
    'Sends up to 20 page requests to one login page, half a second apart, '
    'and stops at the first sign of a limit.';

/// Shown on a custom port chip that is only ever connected to.
const kNeverSendNote = 'connect only';

/// A short title per network rule (`vibescan.net.<name>`), for the pattern
/// explainer; the 40 rules of spec §8.2.
const Map<String, String> kNetworkRuleTitles = {
  'db_port_exposed': 'Database port reachable',
  'datastore_no_auth': 'Database answers without a password',
  'container_api_exposed': 'Container control API reachable',
  'remote_debugger_exposed': 'Remote debugger reachable',
  'admin_console_exposed': 'Admin tool reachable',
  'debug_endpoint_exposed': 'Debug page reachable',
  'secret_file_exposed': 'Secrets file served to anyone',
  'source_repo_exposed': 'Source code folder served',
  'backup_file_exposed': 'Backup file served',
  'metrics_exposed': 'Metrics readable without a password',
  'directory_listing': 'Folder listing turned on',
  'remote_access_exposed': 'Remote desktop or file sharing reachable',
  'local_ai_exposed': 'Local AI server reachable',
  'infra_port_exposed': 'Infrastructure service reachable',
  'listener_all_interfaces': 'Program listens on every network',
  'listeners_loopback': 'Programs only this computer can reach',
  'version_disclosed': 'Software version shown to visitors',
  'telnet_exposed': 'Telnet answers',
  'ftp_plaintext': 'FTP without encryption',
  'smtp_no_starttls': 'Mail server without encryption',
  'mail_plaintext': 'Mailbox access without encryption',
  'db_no_tls': 'Database connection without encryption',
  'http_login_plaintext': 'Login page without HTTPS',
  'http_no_https_redirect': 'HTTP does not redirect to HTTPS',
  'hsts_missing': 'HTTPS without HSTS',
  'tls_legacy_protocol': 'Old TLS versions accepted',
  'tls_weak_cipher': 'Weak encryption accepted',
  'tls_no_forward_secrecy': 'No forward secrecy',
  'tls_cert_expired': 'Certificate expired',
  'tls_cert_expiring': 'Certificate expires soon',
  'tls_cert_self_signed': 'Self-signed certificate',
  'tls_cert_untrusted': 'Certificate chain not trusted',
  'tls_hostname_mismatch': 'Certificate is for another name',
  'tls_weak_key': 'Weak certificate key',
  'tls_sha1_signature': 'Certificate signed with SHA-1',
  'api_docs_public': 'API documentation public',
  'graphql_explorer_public': 'GraphQL explorer public',
  'admin_api_unauth': 'Admin API answers without login',
  'no_rate_limit_observed': 'No login rate limit seen',
  'rate_limit_present': 'Login rate limit present',
};

// Host syntax hints: the server's `gate.py` copy (M5-B02), word for word.
const _hintUrl = 'Type only the device name or IP, without http:// or a path';
const _hintPort = 'Leave the port out; add extra ports below';
const _hintOne = 'VibeScan checks one device at a time';
const _hintSpelling = 'Check the spelling';

final RegExp _cidr = RegExp(r'^(.+)/\d{1,3}$');
final RegExp _range = RegExp(r'^\d+(\.\d+){3}-\d+$');
final RegExp _oneOf = RegExp(r'[*,\s]');
final RegExp _urlish = RegExp(r'://|[/?#@]');
final RegExp _namePort = RegExp(r'^[^:\[\]]+:\d+$');
final RegExp _v6Port = RegExp(r'^\[[^\]]*\]:\d+$');
const _octet = r'(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)';
final RegExp _ipv4 = RegExp('^$_octet(\\.$_octet){3}\$');
final RegExp _label = RegExp(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');
final RegExp _nonAscii = RegExp(r'[^\x00-\x7F]');
final RegExp _asciiBad = RegExp(r'[\x00-\x2C\x2E\x2F\x3A-\x60\x7B-\x7F]');

/// [text] with one pair of IPv6 brackets removed.
String _unbracket(String text) {
  if (text.length >= 2 && text.startsWith('[') && text.endsWith(']')) {
    return text.substring(1, text.length - 1);
  }
  return text;
}

bool _isIpLiteral(String text) {
  final bare = _unbracket(text);
  if (_ipv4.hasMatch(bare)) return true;
  if (!bare.contains(':')) return false;
  try {
    Uri.parseIPv6Address(bare);
    return true;
  } on FormatException {
    return false;
  }
}

bool _labelOk(String label) {
  if (!_nonAscii.hasMatch(label)) return _label.hasMatch(label);
  // Non-ASCII labels are IDNA-encoded by the server, which stays the judge;
  // here they only need the ASCII rules for what is ASCII in them.
  if (label.runes.length > 63) return false;
  if (label.startsWith('-') || label.endsWith('-')) return false;
  return !_asciiBad.hasMatch(label);
}

/// The hint `POST /api/scans` would answer for [raw] as a host, in M5-B02's
/// rule order (first match wins), or null when it looks acceptable. Client
/// side only: the server stays the judge.
String? hostSyntaxHint(String raw) {
  final text = raw.trim();
  if (text.isEmpty || text.runes.length > 253) return _hintSpelling;
  if (hasForbiddenControls(text)) return _hintSpelling;
  final cidr = _cidr.firstMatch(text);
  if (cidr != null && _isIpLiteral(cidr.group(1)!)) return _hintOne;
  if (_range.hasMatch(text) || _oneOf.hasMatch(text)) return _hintOne;
  if (_urlish.hasMatch(text)) return _hintUrl;
  if (_namePort.hasMatch(text) || _v6Port.hasMatch(text)) return _hintPort;
  if (text.contains('%')) return _hintSpelling;
  if (_isIpLiteral(text)) return null;
  var name = text.toLowerCase();
  if (name.endsWith('.')) name = name.substring(0, name.length - 1);
  if (name.isEmpty || !name.split('.').every(_labelOk)) return _hintSpelling;
  return null;
}
