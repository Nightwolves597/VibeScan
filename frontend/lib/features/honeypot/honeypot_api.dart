/// Calls for the Honeypot tab: your honeypots, their attack logs and website trap code.
library;

import '../../core/api_client.dart';
import '../machine/machine_api.dart' show asMap;

String _path(String id) => '/api/honeypots/${Uri.encodeComponent(id)}';

extension HoneypotApi on ApiClient {
  /// `items` (your honeypots) and `types` (what can be added, with options).
  Future<Map<String, Object?>> honeypots() async =>
      asMap(await requestJson('GET', '/api/honeypots'));

  Future<Map<String, Object?>> addHoneypot(Map<String, Object?> body) async =>
      asMap(await requestJson('POST', '/api/honeypots', jsonBody: body));

  Future<Map<String, Object?>> honeypot(String id) async =>
      asMap(await requestJson('GET', _path(id)));

  /// [action]: `start`, `stop` or `test`.
  Future<void> honeypotAction(String id, String action) async {
    await requestJson('POST', '${_path(id)}/$action');
  }

  Future<void> clearHoneypot(String id) async {
    await requestJson('DELETE', '${_path(id)}/events');
  }

  Future<void> deleteHoneypot(String id) async {
    await requestJson('DELETE', _path(id));
  }

  Future<Map<String, Object?>> websiteCode(Map<String, Object?> body) async =>
      asMap(
        await requestJson(
          'POST',
          '/api/honeypots/website-code',
          jsonBody: body,
        ),
      );
}
