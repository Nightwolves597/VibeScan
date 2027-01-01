import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/notify.dart';
import '../../core/providers.dart';
import '../machine/machine_api.dart';
import 'honeypot_api.dart';

/// How often the whole app checks its honeypots for new attacks, so a hit
/// shows up even when you are on another tab. Overridable in tests.
final honeypotWatchIntervalProvider = Provider<Duration>(
  (_) => const Duration(seconds: 5),
);

@immutable
class HoneypotAlert {
  const HoneypotAlert({
    this.unseen = 0,
    this.running = 0,
    this.pulse = 0,
    this.title = '',
    this.body = '',
  });

  /// New attack events since you last opened the Honeypot tab.
  final int unseen;

  /// How many honeypots are listening right now.
  final int running;

  /// Bumped once for every poll that finds new hits, so the shell can react
  /// each time without re-reacting to the same hit.
  final int pulse;

  /// A one-line summary of the most recent batch of new hits.
  final String title;
  final String body;

  HoneypotAlert copyWith({
    int? unseen,
    int? running,
    int? pulse,
    String? title,
    String? body,
  }) => HoneypotAlert(
    unseen: unseen ?? this.unseen,
    running: running ?? this.running,
    pulse: pulse ?? this.pulse,
    title: title ?? this.title,
    body: body ?? this.body,
  );
}

/// Watches every honeypot in the background and raises an alert when a new
/// attack lands: a badge count, and (where the browser allows it) a desktop
/// notification fired by the shell when the [pulse] changes.
class HoneypotAlertController extends Notifier<HoneypotAlert> {
  Timer? _timer;
  bool _disposed = false;

  /// Total recorded events seen at the last poll, per honeypot id. Lets us
  /// tell a brand-new hit from the log we already knew about.
  final Map<String, int> _seen = {};

  /// True until the first poll finishes, so loading an app that already has a
  /// full attack log does not fire an alert for history.
  bool _primed = false;

  @override
  HoneypotAlert build() {
    final interval = ref.watch(honeypotWatchIntervalProvider);
    // A zero/negative interval means "off" — the watcher stays idle and never
    // touches the API. Tests use this to mount the shell without a live poll.
    if (interval <= Duration.zero) return const HoneypotAlert();
    _timer = Timer.periodic(interval, (_) => _poll());
    ref.onDispose(() {
      _timer?.cancel();
      _disposed = true;
    });
    // First read right away so the badge and running count are current.
    scheduleMicrotask(_poll);
    return const HoneypotAlert();
  }

  /// Called when the Honeypot tab is opened: the badge goes back to zero.
  void acknowledge() {
    if (state.unseen != 0) state = state.copyWith(unseen: 0);
  }

  Future<void> _poll() async {
    final List<Map<String, Object?>> items;
    try {
      final doc = await ref.read(apiClientProvider).honeypots();
      items = asMaps(doc['items']);
    } catch (_) {
      return; // a hiccup; try again next tick
    }
    if (_disposed) return; // disposed while the request was in flight

    var running = 0;
    var newHits = 0;
    String? hitName;
    var hitType = '';
    var hitPots = 0;
    final live = <String>{};

    for (final item in items) {
      final id = str(item['id']);
      live.add(id);
      if (item['running'] == true) running++;
      final events = intOf(asMap(item['counts'])['events']);
      final before = _seen[id];
      _seen[id] = events;
      if (_primed && before != null && events > before) {
        final delta = events - before;
        newHits += delta;
        hitPots++;
        hitName = str(item['name']);
        hitType = str(item['type']);
      }
    }
    _seen.removeWhere((id, _) => !live.contains(id));

    if (!_primed) {
      _primed = true;
      if (state.running != running) state = state.copyWith(running: running);
      return;
    }

    if (newHits > 0) {
      final where = hitPots > 1
          ? '$hitPots honeypots'
          : (hitName != null && hitName.isNotEmpty ? hitName : 'Your honeypot');
      final title = '$where attacked';
      final body = newHits == 1
          ? 'A new attack was just recorded.'
          : '$newHits new attacks were just recorded.';
      state = state.copyWith(
        unseen: state.unseen + newHits,
        running: running,
        pulse: state.pulse + 1,
        title: title,
        body: hitType.isEmpty ? body : '$body (${hitType.toUpperCase()})',
      );
    } else if (state.running != running) {
      state = state.copyWith(running: running);
    }
  }
}

final honeypotAlertProvider =
    NotifierProvider<HoneypotAlertController, HoneypotAlert>(
      HoneypotAlertController.new,
    );

/// Re-exported so the shell can request notification permission and fire one
/// without importing the platform layer directly.
Future<bool> askHoneypotNotifyPermission() => ensureNotifyPermission();
void fireHoneypotNotification(String title, String body) =>
    showDesktopNotification(title, body);
