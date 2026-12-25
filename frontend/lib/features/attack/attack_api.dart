/// Calls for "Attack my app": local targets, starting, polling and listing attacks.
library;

import '../../core/api_client.dart';
import '../machine/machine_api.dart' show asMap, asMaps;

extension AttackApi on ApiClient {
  Future<List<Map<String, Object?>>> attackTargets() async =>
      asMaps(asMap(await requestJson('GET', '/api/attack/targets'))['items']);

  Future<Map<String, Object?>> startAttack(
    String url, {
    String testUser = '',
    String testPassword = '',
  }) async => asMap(
    await requestJson(
      'POST',
      '/api/attack',
      jsonBody: {
        'url': url,
        'confirm_own_app': true,
        'test_user': testUser,
        'test_password': testPassword,
      },
    ),
  );

  Future<List<Map<String, Object?>>> attacks() async =>
      asMaps(asMap(await requestJson('GET', '/api/attack'))['items']);

  Future<Map<String, Object?>> attack(String id) async =>
      asMap(await requestJson('GET', '/api/attack/${Uri.encodeComponent(id)}'));

  Future<void> cancelAttack(String id) async {
    await requestJson('POST', '/api/attack/${Uri.encodeComponent(id)}/cancel');
  }

  Future<void> deleteAttack(String id) async {
    await requestJson('DELETE', '/api/attack/${Uri.encodeComponent(id)}');
  }
}
