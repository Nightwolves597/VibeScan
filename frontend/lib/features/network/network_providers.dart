/// Providers of the network module's data (M5).
library;

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/providers.dart';
import 'network_api.dart';
import 'network_models.dart';

/// `GET /api/network/policy`.
final networkPolicyProvider = FutureProvider.autoDispose<NetworkPolicy>((ref) {
  return ref.watch(apiClientProvider).networkPolicy();
});

/// `GET /api/network/self`.
final networkSelfProvider = FutureProvider.autoDispose<NetworkSelf>((ref) {
  return ref.watch(apiClientProvider).networkSelf();
});

/// `GET /api/scans/{id}/network`, by scan id.
final networkResultProvider = FutureProvider.autoDispose.family(_loadResult);

Future<NetworkResult> _loadResult(Ref ref, String scanId) {
  return ref.watch(apiClientProvider).networkResult(scanId);
}
