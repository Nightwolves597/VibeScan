/// API calls of the email module, as an extension on the shared [ApiClient]
/// (the `ai_api.dart` pattern): every call goes through `requestJson` or
/// `createKindScan`, so headers and error envelopes are handled once.
library;

import '../../core/api_client.dart';
import '../scan_kinds/attestation_panel.dart' show AttestationValue;
import 'email_models.dart';

ApiException _badResponse() {
  return const ApiException(
    200,
    'bad_response',
    'The server answered with something that is not VibeScan JSON.',
    'Make sure the page was opened from run.cmd / run.sh and the backend is '
        'up to date.',
  );
}

/// One path segment, percent-encoded; an empty, "." or ".." id is refused.
String _seg(String id) {
  if (id.isEmpty || id == '.' || id == '..') {
    throw const ApiException(
      400,
      'invalid_id',
      'That id is not valid.',
      'Go back to the dashboard and open the item again.',
    );
  }
  return Uri.encodeComponent(id);
}

Map<String, Object?> _asMap(Object? value) {
  if (value is Map) return Map<String, Object?>.from(value);
  throw _badResponse();
}

Map<String, Object?> _mapOrEmpty(Object? value) {
  return value is Map ? Map<String, Object?>.from(value) : {};
}

List<T> _items<T>(Object? data, T Function(Map<String, Object?>) parse) {
  final items = _asMap(data)['items'];
  if (items is! List) throw _badResponse();
  return [for (final item in items) parse(_asMap(item))];
}

extension EmailApi on ApiClient {
  /// `GET /api/email/status`: the live opt-in, the resolver and the caps.
  Future<EmailStatus> emailStatus() async {
    final data = await requestJson('GET', '/api/email/status');
    return EmailStatus.fromJson(_asMap(data));
  }

  /// `POST /api/email/preview`: parses [pasted] for [domains]; nothing is
  /// stored and nothing is looked up.
  Future<EmailPreview> emailPreview(List<String> domains, String pasted) async {
    final body = <String, Object?>{'domains': domains, 'pasted': pasted};
    final data = await requestJson(
      'POST',
      '/api/email/preview',
      jsonBody: body,
    );
    return EmailPreview.fromJson(_asMap(data));
  }

  /// `GET /api/email/checks`: the newest email check of each of [domains],
  /// in request order; domains never checked are left out.
  ///
  /// `requestJson` takes a `Map<String, String>` query and puts the path
  /// through `Uri.replace(path:)`, which escapes a `?`, so one request with
  /// a repeated `domain` cannot be built through it. Each domain is asked
  /// for on its own (at most five) and the answers are joined.
  Future<List<EmailCheck>> emailChecks(List<String> domains) async {
    final out = <EmailCheck>[];
    final seen = <String>{};
    for (final domain in domains) {
      if (!seen.add(domain)) continue;
      final data = await requestJson(
        'GET',
        '/api/email/checks',
        query: <String, String>{'domain': domain},
      );
      for (final check in _items(data, EmailCheck.fromJson)) {
        if (out.every((c) => c.domain != check.domain)) out.add(check);
      }
    }
    return List<EmailCheck>.unmodifiable(out);
  }

  /// Starts an email check (`POST /api/scans` with `kind: email`); returns
  /// the new scan id.
  Future<String> startEmailCheck(
    EmailTargetDraft target,
    AttestationValue att,
  ) {
    return createKindScan(<String, Object?>{
      'kind': 'email',
      'target': target.toJson(),
      'attestation': att.toJson(),
    });
  }

  /// The DNS queries of a live check, from `/diagnostics` `extra.dns`; empty
  /// when the scan has none (a pasted check).
  Future<List<DnsQueryRow>> dnsQueries(String scanId) async {
    final data = _asMap(
      await requestJson('GET', '/api/scans/${_seg(scanId)}/diagnostics'),
    );
    final dns = _mapOrEmpty(_mapOrEmpty(data['extra'])['dns']);
    final queries = dns['queries'];
    if (queries is! List) return const <DnsQueryRow>[];
    return queries
        .whereType<Map<Object?, Object?>>()
        .map((row) => DnsQueryRow.fromJson(_asMap(row)))
        .toList(growable: false);
  }
}
