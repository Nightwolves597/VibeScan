/// The route inventory call (M3), as an extension in the `ai_api.dart`
/// pattern; it goes through `ApiClient.requestJson`.
library;

import 'api_client.dart';
import 'routes_models.dart';

/// One page request of `GET /api/scans/{id}/routes`. Null filters and an
/// empty [q] are left out of the query.
typedef RoutesQuery = ({
  int offset,
  int limit,
  String? framework,
  String? app,
  String? flag,
  String q,
});

/// The first 200 routes, unfiltered.
const RoutesQuery kFirstRoutesPage = (
  offset: 0,
  limit: 200,
  framework: null,
  app: null,
  flag: null,
  q: '',
);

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

extension RoutesApi on ApiClient {
  /// `GET /api/scans/{id}/routes`: one page of the scan's route inventory.
  Future<RoutesPage> scanRoutes(
    String scanId, {
    RoutesQuery query = kFirstRoutesPage,
  }) async {
    final params = <String, String>{
      'offset': '${query.offset}',
      'limit': '${query.limit}',
      'framework': ?query.framework,
      'app': ?query.app,
      'flag': ?query.flag,
      if (query.q.isNotEmpty) 'q': query.q,
    };
    final data = await requestJson(
      'GET',
      '/api/scans/${_seg(scanId)}/routes',
      query: params,
    );
    return RoutesPage.fromJson(_asMap(data));
  }
}
