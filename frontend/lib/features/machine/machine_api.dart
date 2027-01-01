/// Calls for the "My PC" page: hardware specs, the recommended AI model, model downloads.
library;

import '../../core/api_client.dart';

Map<String, Object?> asMap(Object? v) =>
    v is Map ? Map<String, Object?>.from(v) : <String, Object?>{};

List<Map<String, Object?>> asMaps(Object? v) =>
    v is List ? [for (final e in v) asMap(e)] : const <Map<String, Object?>>[];

String str(Object? v, [String fallback = '']) => v is String ? v : fallback;

double? dbl(Object? v) => v is num ? v.toDouble() : null;

int intOf(Object? v) => v is num ? v.toInt() : 0;

extension MachineApi on ApiClient {
  Future<Map<String, Object?>> systemSpecs() async =>
      asMap(await requestJson('GET', '/api/system/specs'));

  /// Local AI already on this computer. [refresh] searches again instead of reusing the last result.
  Future<Map<String, Object?>> localAi({bool refresh = false}) async => asMap(
    await requestJson(
      'GET',
      '/api/system/local-ai',
      query: refresh ? {'refresh': 'true'} : null,
    ),
  );

  /// The models behind an AI server [address] on this PC. Saves nothing.
  Future<Map<String, Object?>> checkAiServer(String address) async => asMap(
    await requestJson(
      'POST',
      '/api/system/ai-server',
      jsonBody: {'address': address},
    ),
  );

  Future<Map<String, Object?>> pullModel(String model) async => asMap(
    await requestJson(
      'POST',
      '/api/system/models/pull',
      jsonBody: {'model': model},
    ),
  );

  Future<Map<String, Object?>> pullStatus() async =>
      asMap(await requestJson('GET', '/api/system/models/pull'));
}
