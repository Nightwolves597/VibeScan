/// Providers of the local AI layer's settings data.
library;

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/ai_api.dart';
import '../../core/ai_models.dart';
import '../../core/providers.dart';

/// How often [aiStatusProvider] re-fetches while a speed test is waiting or
/// running. Intervals live in providers so tests can shrink them.
final aiStatusRefreshIntervalProvider = Provider<Duration>(
  (_) => const Duration(seconds: 2),
);

/// `GET /api/ai/status`, re-fetched every interval while the speed test is
/// `queued` or `running`.
final aiStatusProvider = FutureProvider.autoDispose<AiStatus>((ref) async {
  final api = ref.watch(apiClientProvider);
  final interval = ref.watch(aiStatusRefreshIntervalProvider);
  final status = await api.aiStatus();
  final testing =
      status.calibrationJob == 'queued' || status.calibrationJob == 'running';
  if (ref.mounted && testing) {
    final timer = Timer(interval, ref.invalidateSelf);
    ref.onDispose(timer.cancel);
  }
  return status;
});
