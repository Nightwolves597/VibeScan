import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'models.dart';

const _badResponseHint =
    'Make sure the page was opened from run.cmd / run.sh and the backend is '
    'up to date.';

/// Most ids one `POST /api/scans/delete` accepts.
const int kBulkDeleteMax = 500;

/// What `POST /api/scans/delete` answered.
class BulkDeleteResult {
  const BulkDeleteResult({required this.deleted, required this.notFound});

  final int deleted;
  final List<String> notFound;
}

/// `GET /api/attestations/{kind}`: the ownership wording a scan kind shows
/// above its Start button (contract "Attestation").
class AttestationText {
  const AttestationText({
    required this.kind,
    required this.textVersion,
    this.explanation,
    required this.statement,
    this.publicText,
  });

  final String kind;

  /// Sent back as `attestation.text_version`; a changed wording answers 409.
  final String textVersion;

  /// Shown above the checkbox; null when the kind has none (email).
  final String? explanation;

  /// The checkbox label.
  final String statement;

  /// Network only: the public-host dialog, with `{host}` and `{ip}`.
  final String? publicText;
}

/// Error raised for every failed API call, built from the backend's
/// `{"error": {"code", "message", "hint"}}` envelope when present.
///
/// Client-side codes: `bad_response` (non-JSON or non-object body),
/// `http_<status>` (error status without an envelope) and `network_error`
/// (transport failure, status 0).
class ApiException implements Exception {
  const ApiException(this.status, this.code, this.message, this.hint);

  final int status;
  final String code;
  final String message;
  final String hint;

  /// Message plus the plain-language next step, for banners and snackbars.
  String get display => hint.isEmpty ? message : '$message $hint';

  @override
  String toString() => 'ApiException($status $code: $message)';
}

/// Adds the headers the backend's LocalOnlyMiddleware requires on every call.
class VibeScanHttpClient extends http.BaseClient {
  VibeScanHttpClient(this._inner);

  final http.Client _inner;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    request.headers['X-VibeScan'] = '1';
    request.headers['Accept'] = 'application/json';
    return _inner.send(request);
  }

  @override
  void close() => _inner.close();
}

class ApiClient {
  /// [base] defaults to the page origin (same-origin API, no CORS). Tests pass
  /// an explicit base because `Uri.base` is a file: URI on the Dart VM.
  ApiClient({Uri? base, http.Client? inner})
    : _explicitBase = base,
      _http = VibeScanHttpClient(inner ?? http.Client());

  final Uri? _explicitBase;
  final VibeScanHttpClient _http;

  Uri get base => _explicitBase ?? Uri.parse(Uri.base.origin);

  Uri _url(String path, [Map<String, String>? query]) {
    final hasQuery = query != null && query.isNotEmpty;
    return base.replace(path: path, queryParameters: hasQuery ? query : null);
  }

  /// Percent-encodes an id for use as one path segment. A bare "." or ".."
  /// would be collapsed by URI normalisation and re-aim the request, and an
  /// empty id would hit the collection route, so those are refused outright.
  static String _seg(Object id) {
    final text = '$id';
    if (text.isEmpty || text == '.' || text == '..') {
      throw const ApiException(
        400,
        'invalid_id',
        'That id is not valid.',
        'Go back to the dashboard and open the item again.',
      );
    }
    return Uri.encodeComponent(text);
  }

  Future<Health> health() async {
    final data = await _request('GET', '/api/health');
    return Health.fromJson(_asMap(data));
  }

  Future<List<CategoryInfo>> categories() async {
    final data = await _request('GET', '/api/categories');
    return _asList(data, CategoryInfo.fromJson);
  }

  Future<UploadResult> upload(String filename, Uint8List bytes) async {
    final f = http.MultipartFile.fromBytes('file', bytes, filename: filename);
    final request = http.MultipartRequest('POST', _url('/api/uploads'));
    request.files.add(f);
    final data = await _send(request);
    return UploadResult.fromJson(_asMap(data));
  }

  Future<String> createScan({
    required String uploadId,
    required String mode,
    List<String> categories = const <String>[],
    bool aiTriage = false,
    bool aiReview = false,
    String? projectId,
  }) async {
    final body = <String, Object?>{
      'upload_id': uploadId,
      'mode': mode,
      'categories': categories,
      'ai': <String, Object?>{'triage': aiTriage, 'review': aiReview},
      // Only sent when chosen, so older backends never see the key.
      'project_id': ?projectId,
    };
    final data = _asMap(await _request('POST', '/api/scans', jsonBody: body));
    final id = data['scan_id'];
    if (id is! String || id.isEmpty) throw _badResponse(202);
    return id;
  }

  /// `POST /api/scans` for a network or email scan: [body] names its `kind`
  /// and is sent unchanged. Returns the new scan id.
  Future<String> createKindScan(Map<String, Object?> body) async {
    final data = _asMap(await _request('POST', '/api/scans', jsonBody: body));
    final id = data['scan_id'];
    if (id is! String || id.isEmpty) throw _badResponse(202);
    return id;
  }

  /// The ownership wording for [kind] (`network`, `email`).
  Future<AttestationText> attestationText(String kind) async {
    final path = '/api/attestations/${_seg(kind)}';
    final data = _asMap(await _request('GET', path));
    final version = data['text_version'];
    final statement = data['statement'];
    if (version is! String || statement is! String) throw _badResponse(200);
    final explanation = data['explanation'];
    final publicText = data['public_text'];
    return AttestationText(
      kind: kind,
      textVersion: version,
      explanation: explanation is String ? explanation : null,
      statement: statement,
      publicText: publicText is String ? publicText : null,
    );
  }

  Future<List<ScanSummary>> scans() async {
    final data = _asMap(await _request('GET', '/api/scans'));
    return _asList(data['items'], ScanSummary.fromJson);
  }

  Future<ScanSummary> scan(String id) async {
    final data = await _request('GET', '/api/scans/${_seg(id)}');
    return ScanSummary.fromJson(_asMap(data));
  }

  Future<void> cancelScan(String id) async {
    const empty = <String, Object?>{};
    await _request('POST', '/api/scans/${_seg(id)}/cancel', jsonBody: empty);
  }

  Future<void> deleteScan(String id) async {
    await _request('DELETE', '/api/scans/${_seg(id)}');
  }

  /// `POST /api/scans/delete` (R48): at most [kBulkDeleteMax] ids per call;
  /// queued and running scans are cancelled first.
  Future<BulkDeleteResult> deleteScans(List<String> ids) async {
    if (ids.length > kBulkDeleteMax) {
      throw ArgumentError.value(ids.length, 'ids', 'at most $kBulkDeleteMax');
    }
    final body = <String, Object?>{'ids': ids};
    final data = _asMap(
      await _request('POST', '/api/scans/delete', jsonBody: body),
    );
    final deleted = data['deleted'];
    final missing = data['not_found'];
    if (deleted is! int || missing is! List) throw _badResponse(200);
    return BulkDeleteResult(
      deleted: deleted,
      notFound: List<String>.unmodifiable(missing.map((e) => '$e')),
    );
  }

  Future<FindingsPage> findings(
    String scanId, {
    int offset = 0,
    int limit = 50,
    String? severity,
    String? category,
    String? status,
    String? q,
    String sort = 'severity',
  }) async {
    final query = <String, String>{
      'offset': '$offset',
      'limit': '$limit',
      'sort': sort,
      if (severity != null && severity.isNotEmpty) 'severity': severity,
      if (category != null && category.isNotEmpty) 'category': category,
      if (status != null && status.isNotEmpty) 'status': status,
      if (q != null && q.isNotEmpty) 'q': q,
    };
    final path = '/api/scans/${_seg(scanId)}/findings';
    final data = await _request('GET', path, query: query);
    return FindingsPage.fromJson(_asMap(data));
  }

  Future<Finding> finding(int id) async {
    final data = await _request('GET', '/api/findings/${_seg(id)}');
    return Finding.fromJson(_asMap(data));
  }

  /// Sends only the status: the contract says `note` is sent only when the
  /// note itself is edited, and no screen edits notes any more.
  Future<Finding> updateFinding(int id, {required String status}) async {
    final body = <String, Object?>{'status': status};
    final data = await _request(
      'PATCH',
      '/api/findings/${_seg(id)}',
      jsonBody: body,
    );
    return Finding.fromJson(_asMap(data));
  }

  Future<List<Project>> projects() async {
    final data = _asMap(await _request('GET', '/api/projects'));
    return _asList(data['items'], Project.fromJson);
  }

  Future<StatsOverview> statsOverview() async {
    final data = _asMap(await _request('GET', '/api/stats/overview'));
    return StatsOverview.fromJson(data);
  }

  Future<ProjectDetail> project(String id) async {
    final data = await _request('GET', '/api/projects/${_seg(id)}');
    return ProjectDetail.fromJson(_asMap(data));
  }

  Future<Project> renameProject(String id, String name) async {
    final body = <String, Object?>{'name': name};
    final path = '/api/projects/${_seg(id)}';
    final data = await _request('PATCH', path, jsonBody: body);
    return Project.fromJson(_asMap(data));
  }

  /// Moves the scans of [from] into [intoId]; `from` is deleted and its name
  /// becomes an alias of the target.
  Future<Project> mergeProject(String intoId, {required String from}) async {
    final body = <String, Object?>{'from': from};
    final path = '/api/projects/${_seg(intoId)}/merge';
    final data = await _request('POST', path, jsonBody: body);
    return Project.fromJson(_asMap(data));
  }

  /// Deletes the project, its aliases and every one of its scans (R48).
  Future<void> deleteProject(String id) async {
    await _request('DELETE', '/api/projects/${_seg(id)}');
  }

  Future<AppSettings> settings() async {
    final data = await _request('GET', '/api/settings');
    return AppSettings.fromJson(_asMap(data));
  }

  Future<AppSettings> patchSettings(Map<String, Object?> patch) async {
    final data = await _request('PATCH', '/api/settings', jsonBody: patch);
    return AppSettings.fromJson(_asMap(data));
  }

  /// One JSON call for the AI extension methods (see `ai_api.dart`); same
  /// headers, error handling and decoding as every other call.
  Future<Object?> requestJson(
    String method,
    String path, {
    Map<String, String>? query,
    Object? jsonBody,
  }) {
    return _request(method, path, query: query, jsonBody: jsonBody);
  }

  void close() => _http.close();

  // --- internals -----------------------------------------------------------

  Future<Object?> _request(
    String method,
    String path, {
    Map<String, String>? query,
    Object? jsonBody,
  }) {
    final request = http.Request(method, _url(path, query));
    if (jsonBody != null) {
      // Set the type before the body so http keeps application/json (+charset).
      request.headers['Content-Type'] = 'application/json';
      request.body = jsonEncode(jsonBody);
    }
    return _send(request);
  }

  Future<Object?> _send(http.BaseRequest request) async {
    try {
      final streamed = await _http.send(request);
      return _decode(await http.Response.fromStream(streamed));
    } on http.ClientException catch (e) {
      throw ApiException(
        0,
        'network_error',
        'Could not reach the VibeScan backend (${e.message}).',
        'Is run.cmd / run.sh still running? Reload the page once it is.',
      );
    }
  }

  Object? _decode(http.Response response) {
    final text = utf8.decode(response.bodyBytes, allowMalformed: true);
    final status = response.statusCode;
    if (status >= 400) throw _fromErrorBody(status, text);
    if (text.trim().isEmpty) return null;
    try {
      return jsonDecode(text);
    } on FormatException {
      throw _badResponse(status);
    }
  }

  ApiException _fromErrorBody(int status, String text) {
    try {
      final decoded = jsonDecode(text);
      if (decoded is Map && decoded['error'] is Map) {
        final err = Map<String, Object?>.from(decoded['error'] as Map);
        return ApiException(
          status,
          err['code']?.toString() ?? 'http_$status',
          err['message']?.toString() ?? 'Request failed with HTTP $status.',
          err['hint']?.toString() ?? '',
        );
      }
    } on FormatException {
      // Not JSON: fall through to the generic error.
    }
    return ApiException(
      status,
      'http_$status',
      'Request failed with HTTP $status.',
      'Check the backend terminal for details and try again.',
    );
  }

  ApiException _badResponse(int status) {
    return ApiException(
      status,
      'bad_response',
      'The server answered with something that is not VibeScan JSON.',
      _badResponseHint,
    );
  }

  Map<String, Object?> _asMap(Object? value) {
    if (value is Map) return Map<String, Object?>.from(value);
    throw _badResponse(200);
  }

  List<T> _asList<T>(Object? data, T Function(Map<String, Object?>) parse) {
    if (data is! List) throw _badResponse(200);
    return List<T>.unmodifiable([for (final e in data) parse(_asMap(e))]);
  }
}
