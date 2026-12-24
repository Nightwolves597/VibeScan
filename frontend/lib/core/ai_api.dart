/// API calls of the local AI layer, as an extension so `api_client.dart` only
/// gains one public method. Every call goes through `ApiClient.requestJson`.
library;

import 'ai_models.dart';
import 'api_client.dart';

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
/// URI normalisation and an empty id would hit the collection route.
String _seg(Object id) {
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

Map<String, Object?> _asMap(Object? value) {
  if (value is Map) return Map<String, Object?>.from(value);
  throw _badResponse();
}

extension AiApi on ApiClient {
  /// `GET /api/ai/status`.
  Future<AiStatus> aiStatus() async {
    final data = await requestJson('GET', '/api/ai/status');
    return AiStatus.fromJson(_asMap(data));
  }

  /// Queues a new AI run for a finished scan; returns its `ai_run_id`.
  Future<int> aiRerun(
    String scanId, {
    bool triage = true,
    bool review = true,
    bool force = false,
  }) async {
    final body = <String, Object?>{
      'triage': triage,
      'review': review,
      'force': force,
    };
    final data = _asMap(
      await requestJson(
        'POST',
        '/api/scans/${_seg(scanId)}/ai-rerun',
        jsonBody: body,
      ),
    );
    final id = data['ai_run_id'];
    if (id is! num) throw _badResponse();
    return id.toInt();
  }

  /// Stops the AI run of a scan; results so far are kept.
  Future<void> aiCancel(String scanId) async {
    const empty = <String, Object?>{};
    await requestJson(
      'POST',
      '/api/scans/${_seg(scanId)}/ai-cancel',
      jsonBody: empty,
    );
  }

  /// Starts a speed measurement of the selected model.
  Future<void> aiCalibrate() async {
    const empty = <String, Object?>{};
    await requestJson('POST', '/api/ai/calibrate', jsonBody: empty);
  }

  /// The stored model calls behind a finding, newest first.
  Future<List<AiCall>> findingAiCalls(int findingId) async {
    final data = _asMap(
      await requestJson('GET', '/api/findings/${_seg(findingId)}/ai/calls'),
    );
    final items = data['items'];
    if (items is! List) throw _badResponse();
    return List<AiCall>.unmodifiable([
      for (final item in items) AiCall.fromJson(_asMap(item)),
    ]);
  }

  /// How many findings of [ruleId] the scan has (`total` of a 1-row page).
  Future<int> ruleCount(String scanId, String ruleId) async {
    final data = _asMap(
      await requestJson(
        'GET',
        '/api/scans/${_seg(scanId)}/findings',
        query: <String, String>{'rule': ruleId, 'limit': '1'},
      ),
    );
    final total = data['total'];
    return total is num ? total.toInt() : 0;
  }
}
