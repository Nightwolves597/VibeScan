/// Models of the email module (M6 spec §9.3, §7.5, §10.2), mirroring
/// `summary.email`, `summary.email_domains`, the preview, status, checks and
/// `dns` diagnostics shapes. Parsing is lenient like `core/models.dart`:
/// unknown keys are ignored, wrong types fall back to defaults, and every
/// server string passes through [escapeControlChars].
library;

import 'package:flutter/foundation.dart' show immutable;

import '../../core/models.dart' show ScanSummary, escapeControlChars, parseUtc;

int _int(Object? v, [int fallback = 0]) {
  if (v is num) return v.toInt();
  if (v is String) return int.tryParse(v) ?? fallback;
  return fallback;
}

int? _intOrNull(Object? v) => v is num ? v.toInt() : null;

double _double(Object? v, [double fallback = 0]) {
  return v is num ? v.toDouble() : fallback;
}

bool _bool(Object? v, [bool fallback = false]) => v is bool ? v : fallback;

/// A server string, escaped; a missing value is [fallback].
String _str(Object? v, [String fallback = '']) {
  if (v is String) return escapeControlChars(v);
  return v == null ? fallback : escapeControlChars(v.toString());
}

String? _strOrNull(Object? v) => v is String ? escapeControlChars(v) : null;

List<String> _strList(Object? v) {
  if (v is! List) return const <String>[];
  return v.map(_str).toList(growable: false);
}

List<int> _intList(Object? v) {
  if (v is! List) return const <int>[];
  return v.whereType<num>().map((e) => e.toInt()).toList(growable: false);
}

Map<String, Object?> _map(Object? v) {
  if (v is! Map) return <String, Object?>{};
  return Map<String, Object?>.from(v);
}

List<T> _list<T>(Object? v, T Function(Map<String, Object?>) parse) {
  if (v is! List) return <T>[];
  return v
      .whereType<Map<Object?, Object?>>()
      .map((e) => parse(_map(e)))
      .toList(growable: false);
}

Map<String, int> _intMap(Object? v) {
  if (v is! Map) return <String, int>{};
  return v.map((k, val) => MapEntry(_str(k), _int(val)));
}

/// [m] with every string inside it escaped, keys included.
Map<String, Object?> _escapeMap(Map<Object?, Object?> m) {
  return m.map((k, val) => MapEntry(_str(k), _escapeDeep(val)));
}

Object? _escapeDeep(Object? v) {
  if (v is String) return escapeControlChars(v);
  if (v is List) return v.map(_escapeDeep).toList(growable: false);
  if (v is Map) return _escapeMap(v);
  return v;
}

({String method, String result}) _authResult(Map<String, Object?> m) {
  return (method: _str(m['method']), result: _str(m['result']));
}

/// One explained term of a record (spec §8.5): `+all` → "Any server".
@immutable
class EmailTerm {
  const EmailTerm({
    required this.text,
    required this.meaning,
    this.lookups,
    this.rule,
  });

  final String text;
  final String meaning;

  /// DNS lookups this term costs (SPF includes); null when not counted.
  final int? lookups;

  /// The rule id (without `vibescan.email.`) this term caused, if any.
  final String? rule;

  factory EmailTerm.fromJson(Map<String, Object?> json) {
    return EmailTerm(
      text: _str(json['text']),
      meaning: _str(json['meaning']),
      lookups: _intOrNull(json['lookups']),
      rule: _strOrNull(json['rule']),
    );
  }
}

/// One record of a domain in `summary.email.domains[].records`.
@immutable
class EmailRecord {
  const EmailRecord({
    required this.type,
    required this.name,
    required this.state,
    required this.source,
    this.selector,
    this.note,
    required this.raw,
    required this.facts,
    required this.terms,
    required this.findingIds,
  });

  final String type;
  final String name;
  final String state;
  final String source;
  final String? selector;
  final String? note;
  final String raw;
  final Map<String, Object?> facts;
  final List<EmailTerm> terms;
  final List<int> findingIds;

  factory EmailRecord.fromJson(Map<String, Object?> json) {
    return EmailRecord(
      type: _str(json['type']),
      name: _str(json['name']),
      state: _str(json['state']),
      source: _str(json['source']),
      selector: _strOrNull(json['selector']),
      note: _strOrNull(json['note']),
      raw: _str(json['raw']),
      facts: _escapeMap(_map(json['facts'])),
      terms: _list(json['terms'], EmailTerm.fromJson),
      findingIds: _intList(json['finding_ids']),
    );
  }
}

/// What a pasted message header block said (`message`).
@immutable
class EmailMessageFacts {
  const EmailMessageFacts({this.from, required this.results});

  /// The `From:` domain, when the headers named one.
  final String? from;

  /// The `Authentication-Results` verdicts, e.g. dmarc → fail.
  final List<({String method, String result})> results;

  static EmailMessageFacts? tryParse(Object? json) {
    if (json is! Map) return null;
    final m = _map(json);
    final results = _list(m['results'], _authResult);
    return EmailMessageFacts(from: _strOrNull(m['from']), results: results);
  }
}

/// One checked domain of `summary.email`.
@immutable
class EmailDomainBlock {
  const EmailDomainBlock({
    required this.domain,
    required this.orgDomain,
    required this.records,
    required this.notChecked,
    required this.selectorsTried,
    this.selectorsNote,
    this.message,
  });

  final String domain;
  final String orgDomain;
  final List<EmailRecord> records;

  /// Record types that were not checked (not pasted), e.g. `mx`.
  final List<String> notChecked;
  final int selectorsTried;
  final String? selectorsNote;
  final EmailMessageFacts? message;

  factory EmailDomainBlock.fromJson(Map<String, Object?> json) {
    return EmailDomainBlock(
      domain: _str(json['domain']),
      orgDomain: _str(json['org_domain']),
      records: _list(json['records'], EmailRecord.fromJson),
      notChecked: _strList(json['not_checked']),
      selectorsTried: _int(json['selectors_tried']),
      selectorsNote: _strOrNull(json['selectors_note']),
      message: EmailMessageFacts.tryParse(json['message']),
    );
  }
}

/// `summary.email.dns` of a live check.
@immutable
class EmailDnsFacts {
  const EmailDnsFacts({
    required this.resolvers,
    required this.queries,
    required this.capped,
    required this.wallS,
  });

  final List<String> resolvers;
  final int queries;
  final bool capped;
  final double wallS;

  static EmailDnsFacts? tryParse(Object? json) {
    if (json is! Map) return null;
    final m = _map(json);
    return EmailDnsFacts(
      resolvers: _strList(m['resolvers']),
      queries: _int(m['queries']),
      capped: _bool(m['capped']),
      wallS: _double(m['wall_s']),
    );
  }
}

/// `summary.email` of an email scan (spec §9.3).
@immutable
class EmailBlock {
  const EmailBlock({required this.mode, required this.domains, this.dns});

  /// `pasted` or `live`.
  final String mode;
  final List<EmailDomainBlock> domains;
  final EmailDnsFacts? dns;

  /// A non-map [json] gives `null`.
  static EmailBlock? tryParse(Object? json) {
    if (json is! Map) return null;
    final m = _map(json);
    return EmailBlock(
      mode: _str(m['mode'], 'pasted'),
      domains: _list(m['domains'], EmailDomainBlock.fromJson),
      dns: EmailDnsFacts.tryParse(m['dns']),
    );
  }
}

/// Where a harvested domain was seen in the code.
@immutable
class HarvestEvidence {
  const HarvestEvidence({
    required this.file,
    required this.line,
    required this.kind,
    this.key,
  });

  final String file;
  final int line;
  final String kind;

  /// The setting name, e.g. `MAIL_FROM`, when [kind] is `key`.
  final String? key;

  factory HarvestEvidence.fromJson(Map<String, Object?> json) {
    return HarvestEvidence(
      file: _str(json['file']),
      line: _int(json['line']),
      kind: _str(json['kind']),
      key: _strOrNull(json['key']),
    );
  }
}

/// One entry of a code scan's `summary.email_domains` (spec §7.5).
@immutable
class HarvestedDomain {
  const HarvestedDomain({
    required this.domain,
    required this.registrable,
    required this.confidence,
    required this.evidence,
    required this.count,
    required this.providers,
  });

  final String domain;
  final String registrable;
  final String confidence;
  final List<HarvestEvidence> evidence;
  final int count;
  final List<String> providers;

  factory HarvestedDomain.fromJson(Map<String, Object?> json) {
    return HarvestedDomain(
      domain: _str(json['domain']),
      registrable: _str(json['registrable']),
      confidence: _str(json['confidence']),
      evidence: _list(json['evidence'], HarvestEvidence.fromJson),
      count: _int(json['count']),
      providers: _strList(json['providers']),
    );
  }
}

/// The sending domains harvested from a code scan; null when the summary
/// has no `email_domains` list (harvesting did not run, e.g. an older scan).
List<HarvestedDomain>? harvestedDomains(ScanSummary scan) {
  final value = scan.summary?.raw['email_domains'];
  if (value is! List) return null;
  return _list(value, HarvestedDomain.fromJson);
}

/// One record row of `POST /api/email/preview`.
@immutable
class PreviewRecord {
  const PreviewRecord({
    required this.type,
    required this.name,
    required this.state,
    required this.source,
    this.selector,
    required this.rawPreview,
  });

  final String type;
  final String name;
  final String state;
  final String source;
  final String? selector;

  /// The first 160 characters of the record.
  final String rawPreview;

  factory PreviewRecord.fromJson(Map<String, Object?> json) {
    return PreviewRecord(
      type: _str(json['type']),
      name: _str(json['name']),
      state: _str(json['state']),
      source: _str(json['source']),
      selector: _strOrNull(json['selector']),
      rawPreview: _str(json['raw_preview']),
    );
  }
}

/// One domain of the preview.
@immutable
class PreviewDomain {
  const PreviewDomain({
    required this.domain,
    required this.records,
    required this.notProvided,
    required this.selectorsFromHeaders,
  });

  final String domain;
  final List<PreviewRecord> records;
  final List<String> notProvided;
  final List<String> selectorsFromHeaders;

  factory PreviewDomain.fromJson(Map<String, Object?> json) {
    return PreviewDomain(
      domain: _str(json['domain']),
      records: _list(json['records'], PreviewRecord.fromJson),
      notProvided: _strList(json['not_provided']),
      selectorsFromHeaders: _strList(json['selectors_from_headers']),
    );
  }
}

/// `POST /api/email/preview`: what the pasted text holds, parsed only.
@immutable
class EmailPreview {
  const EmailPreview({
    required this.domains,
    required this.unattributed,
    required this.unrecognisedLines,
    required this.warnings,
  });

  final List<PreviewDomain> domains;
  final int unattributed;
  final int unrecognisedLines;
  final List<String> warnings;

  factory EmailPreview.fromJson(Map<String, Object?> json) {
    return EmailPreview(
      domains: _list(json['domains'], PreviewDomain.fromJson),
      unattributed: _int(json['unattributed']),
      unrecognisedLines: _int(json['unrecognised_lines']),
      warnings: _strList(json['warnings']),
    );
  }
}

/// `limits` of `GET /api/email/status`; defaults are the spec's caps.
@immutable
class EmailLimits {
  const EmailLimits({
    this.maxDomains = 5,
    this.maxQueries = 120,
    this.wallS = 60,
    this.maxPasteChars = 65536,
  });

  final int maxDomains;
  final int maxQueries;
  final double wallS;
  final int maxPasteChars;

  factory EmailLimits.fromJson(Map<String, Object?> json) {
    return EmailLimits(
      maxDomains: _int(json['max_domains'], 5),
      maxQueries: _int(json['max_queries'], 120),
      wallS: _double(json['wall_s'], 60),
      maxPasteChars: _int(json['max_paste_chars'], 65536),
    );
  }
}

/// `GET /api/email/status`.
@immutable
class EmailStatus {
  const EmailStatus({
    required this.liveAllowed,
    required this.resolvers,
    this.resolverError,
    required this.limits,
  });

  final bool liveAllowed;
  final List<String> resolvers;
  final String? resolverError;
  final EmailLimits limits;

  factory EmailStatus.fromJson(Map<String, Object?> json) {
    return EmailStatus(
      liveAllowed: _bool(json['live_allowed']),
      resolvers: _strList(json['resolvers']),
      resolverError: _strOrNull(json['resolver_error']),
      limits: EmailLimits.fromJson(_map(json['limits'])),
    );
  }
}

/// One item of `GET /api/email/checks`: the newest email check of a domain.
@immutable
class EmailCheck {
  const EmailCheck({
    required this.domain,
    required this.scanId,
    required this.status,
    required this.mode,
    this.finishedAt,
    this.grade,
    this.coverage,
    required this.counts,
  });

  final String domain;
  final String scanId;
  final String status;
  final String mode;
  final DateTime? finishedAt;
  final String? grade;

  /// `ran` or `partial`; null for an unfinished check.
  final String? coverage;

  /// Findings per severity (all five keys once finished).
  final Map<String, int> counts;

  factory EmailCheck.fromJson(Map<String, Object?> json) {
    return EmailCheck(
      domain: _str(json['domain']),
      scanId: _str(json['scan_id']),
      status: _str(json['status']),
      mode: _str(json['mode']),
      finishedAt: parseUtc(json['finished_at']),
      grade: _strOrNull(json['grade']),
      coverage: _strOrNull(json['coverage']),
      counts: _intMap(json['counts']),
    );
  }
}

/// One entry of the `dns` diagnostic's `queries` (spec §6.4).
@immutable
class DnsQueryRow {
  const DnsQueryRow({
    required this.qname,
    required this.qtype,
    required this.transport,
    required this.resolver,
    required this.rcode,
    required this.answers,
    required this.ms,
    required this.outcome,
  });

  final String qname;
  final String qtype;
  final String transport;
  final String resolver;
  final String rcode;
  final int answers;
  final int ms;
  final String outcome;

  factory DnsQueryRow.fromJson(Map<String, Object?> json) {
    return DnsQueryRow(
      qname: _str(json['qname']),
      qtype: _str(json['qtype']),
      transport: _str(json['transport']),
      resolver: _str(json['resolver']),
      rcode: _str(json['rcode']),
      answers: _int(json['answers']),
      ms: _int(json['ms']),
      outcome: _str(json['outcome']),
    );
  }
}

/// The `target` of a new email check (spec §10.1), as the form built it.
@immutable
class EmailTargetDraft {
  const EmailTargetDraft({
    required this.domains,
    required this.mode,
    required this.pasted,
    required this.declaredAbsent,
    required this.selectors,
    this.sourceScanId,
  });

  final List<String> domains;

  /// `pasted` or `live`.
  final String mode;
  final String pasted;
  final Map<String, List<String>> declaredAbsent;
  final List<String> selectors;

  /// The code scan the domains came from, for the link back.
  final String? sourceScanId;

  bool get isPasted => mode == 'pasted';

  /// The request body's `target`; `pasted` and `declared_absent` are sent in
  /// pasted mode only.
  Map<String, Object?> toJson() {
    return <String, Object?>{
      'domains': domains,
      'mode': mode,
      if (isPasted) 'pasted': pasted,
      if (isPasted) 'declared_absent': declaredAbsent,
      'selectors': selectors,
      'source_scan_id': sourceScanId,
    };
  }
}
