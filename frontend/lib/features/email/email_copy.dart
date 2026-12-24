/// Copy of the email module (M6 spec §10.4, §11), verbatim, plus the Dart
/// mirror of the server's domain rules (spec §5.8) for inline form errors.
/// The server stays the final authority on names.
library;

import '../../core/models.dart' show escapeControlChars;

const String _recordsNotProvided =
    'some records were not pasted, so they were not checked';

/// The coverage line for an email reason code; null for other codes.
String? emailCoverageCopy(String code) => switch (code) {
  'records_not_provided' => _recordsNotProvided,
  'dns_incomplete' => 'some DNS lookups did not finish',
  _ => null,
};

/// `spf` → "SPF"; an unknown type is shown escaped.
String recordTypeLabel(String type) => switch (type) {
  'spf' => 'SPF',
  'dmarc' => 'DMARC',
  'dkim' => 'DKIM',
  'mx' => 'MX',
  'mta_sts' => 'MTA-STS',
  'mta_sts_policy' => 'MTA-STS policy',
  'tls_rpt' => 'TLS-RPT',
  'bimi' => 'BIMI',
  _ => escapeControlChars(type),
};

/// The state chip of a record card.
String recordStateLabel(String state) => switch (state) {
  'found' => 'Found',
  'missing' => 'Missing',
  'not_provided' => 'Not checked',
  'lookup_failed' => 'Lookup failed',
  'unverified' => 'Unverified',
  'truncated' => 'Cut off',
  'refused' => 'Not looked up',
  _ => escapeControlChars(state),
};

/// The state of a record row in the paste preview.
String previewStateLabel(String state) => switch (state) {
  'found' => 'Found',
  'missing' => 'Missing',
  'not_provided' => 'Not pasted',
  'truncated' => 'Cut off',
  'lookup_failed' => 'Lookup failed',
  _ => escapeControlChars(state),
};

/// Where a record came from: "from nslookup", "live, 23 ms".
String sourceLabel(String source, {int? ms}) => switch (source) {
  'dig' => 'from dig',
  'nslookup' => 'from nslookup',
  'powershell' => 'from PowerShell',
  'pasted' => 'pasted',
  'header' => 'from the message headers',
  'declared_absent' => 'you said there is none',
  'live' => ms == null ? 'live' : 'live, $ms ms',
  _ => escapeControlChars(source),
};

/// "Not checked: MX, MTA-STS, TLS-RPT, BIMI were not pasted".
String notCheckedLine(List<String> types) {
  final names = types.map(recordTypeLabel).join(', ');
  final verb = types.length == 1 ? 'was' : 'were';
  return 'Not checked: $names $verb not pasted';
}

/// "Some DNS lookups did not finish (2 timed out)"; no count when 0.
String dnsIncompleteLine(int timedOut) {
  const line = 'Some DNS lookups did not finish';
  return timedOut > 0 ? '$line ($timedOut timed out)' : line;
}

const String kNoIssuesChecked = 'No issues in what was checked';

const String kDomainsHelper =
    'The domain your app sends mail from, e.g. example.com';

const String kLiveOff =
    'Live lookups are off. Turn on Allow live DNS lookups in Settings to '
    'use them.';

/// The line under "Look up live" when live lookups are allowed.
String liveOnLine(String resolver) {
  return 'Looks up SPF, DKIM and DMARC for these domains through your DNS '
      'resolver (${escapeControlChars(resolver)}). Up to 120 lookups, '
      'logged in the scan.';
}

const String kLiveIncludes =
    'Also follows the SPF includes your record names, e.g. _spf.google.com.';

const String kSelectorsHelper =
    'Find it as s= in the DKIM-Signature header of a message you sent.';

const String kNothingLookedUp =
    'Nothing was looked up. VibeScan only checks a domain when you start '
    'a check.';

const String kDomainsCardTitle = 'Sending domains found in your code';

/// The "How do I get these?" commands for [domain]: Windows first, then
/// macOS/Linux.
List<String> helpCommands(String domain) {
  return <String>[
    'nslookup -type=txt $domain',
    'nslookup -type=txt _dmarc.$domain',
    'nslookup -type=txt <selector>._domainkey.$domain',
    'nslookup -type=mx $domain',
    'dig TXT $domain +noall +answer',
    'dig TXT _dmarc.$domain +noall +answer',
  ];
}

/// The server's `REFUSAL_TEXT` (`app/email/names.py`).
const Map<String, String> _refusalText = <String, String>{
  'invalid_name': 'is not a valid domain name',
  'ip_literal': 'is an IP address, not a domain',
  'reserved_name': 'is a private name, so it cannot be looked up',
};

/// `netpolicy.RESERVED_TLDS` and `RESERVED_SUFFIXES`.
const Set<String> _reservedTlds = <String>{
  'local',
  'localhost',
  'test',
  'invalid',
  'example',
  'internal',
  'lan',
  'home',
  'corp',
  'intranet',
  'private',
  'onion',
  'alt',
};
const Set<String> _reservedSuffixes = <String>{
  'home.arpa',
  'example.com',
  'example.net',
  'example.org',
};

final RegExp _delimiters = RegExp(r'[/:@\s]');
final RegExp _digits = RegExp(r'^[0-9]+$');
final RegExp _hostLabel = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');

String _shownName(String raw) {
  final text = escapeControlChars(raw.trim());
  return text.length > 80 ? text.substring(0, 80) : text;
}

bool _octet(String part) {
  if (part.length > 3 || !_digits.hasMatch(part)) return false;
  if (part.length > 1 && part.startsWith('0')) return false;
  return int.parse(part) <= 255;
}

bool _isIpLiteral(String text) {
  if (text.contains(':')) {
    try {
      Uri.parseIPv6Address(text);
      return true;
    } on FormatException {
      return false;
    }
  }
  final parts = text.split('.');
  return parts.length == 4 && parts.every(_octet);
}

bool _validName(String name) {
  final labels = name.split('.');
  if (name.length > 253 || labels.length < 2) return false;
  if (!labels.every(_hostLabel.hasMatch)) return false;
  return !_digits.hasMatch(labels.last);
}

bool _reservedName(String name) {
  final labels = name.split('.');
  if (_reservedTlds.contains(labels.last)) return true;
  for (var i = 0; i < labels.length; i++) {
    if (_reservedSuffixes.contains(labels.sublist(i).join('.'))) return true;
  }
  return false;
}

/// Why the server would refuse [raw] as a domain (spec §5.8 steps 1–3), as
/// the server's sentence ("shop.local is a private name, so it cannot be
/// looked up"); null when it looks fine. Private names are refused only when
/// [live]. Non-ASCII names are left to the server.
String? domainProblem(String raw, {required bool live}) {
  final shown = _shownName(raw);
  var text = raw.trim();
  if (text.startsWith('@')) text = text.substring(1);
  if (text.endsWith('.')) text = text.substring(0, text.length - 1);
  if (_isIpLiteral(text)) return '$shown ${_refusalText['ip_literal']}';
  final invalid = '$shown ${_refusalText['invalid_name']}';
  if (_delimiters.hasMatch(text)) return invalid;
  if (text.codeUnits.any((unit) => unit > 0x7F)) return null;
  final name = text.toLowerCase();
  if (!_validName(name)) return invalid;
  if (live && _reservedName(name)) {
    return '$shown ${_refusalText['reserved_name']}';
  }
  return null;
}

/// The scan title of an email check: "Email · a.dev +2" (at most 120
/// characters, like the server's label).
String emailLabel(List<String> domains) {
  if (domains.isEmpty) return 'Email';
  final first = escapeControlChars(domains.first);
  final more = domains.length > 1 ? ' +${domains.length - 1}' : '';
  final label = 'Email · $first$more';
  return label.length > 120 ? '${label.substring(0, 119)}…' : label;
}
