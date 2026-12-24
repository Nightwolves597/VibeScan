import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/routes_api.dart';

import '../support/harness.dart';
import '../support/routes_fakes.dart';

void main() {
  test('scanRoutes sends the filters it is given', () async {
    final log = <http.Request>[];
    final api = apiWith(recordingClient(log, (_) => routesPageJson()));
    const RoutesQuery query = (
      offset: 200,
      limit: 200,
      framework: 'flask',
      app: null,
      flag: 'no_rate_limit',
      q: 'log',
    );
    final page = await api.scanRoutes('s 1', query: query);
    expect(page.status, 'ran');
    expect(log.single.method, 'GET');
    expect(log.single.url.path, '/api/scans/s%201/routes');
    expect(log.single.url.queryParameters, {
      'offset': '200',
      'limit': '200',
      'framework': 'flask',
      'flag': 'no_rate_limit',
      'q': 'log',
    });
    await api.scanRoutes('abc');
    expect(log.last.url.queryParameters, {'offset': '0', 'limit': '200'});
  });

  test('scanRoutes rejects a body that is not an object', () async {
    final api = apiWith(recordingClient(<http.Request>[], (_) => <Object>[]));
    await expectLater(api.scanRoutes('abc'), throwsA(isA<ApiException>()));
  });
}
