/// API calls of the network module (M5), as an extension on the shared
/// [ApiClient] like `ai_api.dart`; every call goes through
/// `ApiClient.requestJson` (same headers, errors and decoding).
library;

import '../../core/api_client.dart';
import 'network_models.dart';

ApiException _badResponse() {
  return const ApiException(
    200,
    'bad_response',
    'The server answered with something that is not VibeScan JSON.',
    'Make sure the page was opened from run.cmd / run.sh and the backend is '
        'up to date.',
  );
}

/// One path segment, percent-encoded. A bare "." or ".." would be collapsed by
/// URI normalisation and an empty one would hit the collection route.
String _seg(String text) {
  if (text.isEmpty || text == '.' || text == '..') {
    throw const ApiException(
      400,
      'invalid_id',
      'That name is not valid.',
      'Check the spelling and try again.',
    );
  }
  return Uri.encodeComponent(text);
}

Map<String, Object?> _asMap(Object? value) {
  if (value is Map) return Map<String, Object?>.from(value);
  throw _badResponse();
}

List<String> _allowlist(Object? data) {
  final list = _asMap(data)['allowlist'];
  if (list is! List) throw _badResponse();
  return list.whereType<String>().toList(growable: false);
}

extension NetworkApi on ApiClient {
  /// `GET /api/network/policy`.
  Future<NetworkPolicy> networkPolicy() async {
    final data = await requestJson('GET', '/api/network/policy');
    return NetworkPolicy.fromJson(_asMap(data));
  }

  /// `GET /api/network/self` (the server reads its own listeners; no egress).
  Future<NetworkSelf> networkSelf() async {
    final data = await requestJson('GET', '/api/network/self');
    return NetworkSelf.fromJson(_asMap(data));
  }

  /// Adds a public server the owner confirmed; returns the new allow-list.
  Future<List<String>> addAllowedServer(String host) async {
    final data = await requestJson(
      'POST',
      '/api/network/allowlist',
      jsonBody: <String, Object?>{'host': host, 'confirm': true},
    );
    return _allowlist(data);
  }

  /// Removes [host] from the allow-list; returns the new allow-list.
  Future<List<String>> removeAllowedServer(String host) async {
    final data = await requestJson(
      'DELETE',
      '/api/network/allowlist/${_seg(host)}',
    );
    return _allowlist(data);
  }

  /// `GET /api/scans/{id}/network`: the Targets & ports document.
  Future<NetworkResult> networkResult(String scanId) async {
    final path = '/api/scans/${_seg(scanId)}/network';
    final data = await requestJson('GET', path);
    return NetworkResult.fromJson(_asMap(data));
  }
}
