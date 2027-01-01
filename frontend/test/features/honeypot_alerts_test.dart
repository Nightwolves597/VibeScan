import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/honeypot/honeypot_alerts.dart';

import '../support/harness.dart';

/// A honeypot list whose one honeypot has [events] recorded events.
MockClient potWith(int Function() events) {
  return MockClient((req) async {
    final doc = {
      'items': [
        {
          'id': 'h1',
          'name': 'Fake SSH',
          'type': 'ssh',
          'running': true,
          'counts': {'events': events()},
        },
      ],
      'types': <Object?>[],
    };
    return http.Response.bytes(
      utf8.encode(jsonEncode(doc)),
      200,
      headers: const {'content-type': 'application/json; charset=utf-8'},
    );
  });
}

void main() {
  test(
    'first poll primes without alerting; a new hit badges and pulses',
    () async {
      var events = 0;
      final container = ProviderContainer(
        overrides: [
          apiClientProvider.overrideWithValue(apiWith(potWith(() => events))),
          honeypotWatchIntervalProvider.overrideWithValue(
            const Duration(milliseconds: 15),
          ),
        ],
      );
      addTearDown(container.dispose);
      final sub = container.listen(honeypotAlertProvider, (_, _) {});
      addTearDown(sub.close);

      // Priming: the log already has 0 events, so no alert fires.
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(container.read(honeypotAlertProvider).unseen, 0);
      expect(container.read(honeypotAlertProvider).running, 1);
      expect(container.read(honeypotAlertProvider).pulse, 0);

      // An attack lands.
      events = 3;
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final after = container.read(honeypotAlertProvider);
      expect(after.unseen, 3);
      expect(after.pulse, greaterThan(0));
      expect(after.title, contains('Fake SSH'));

      // Opening the Honeypot tab clears the badge.
      container.read(honeypotAlertProvider.notifier).acknowledge();
      expect(container.read(honeypotAlertProvider).unseen, 0);
    },
  );

  test('a zero interval keeps the watcher idle (no API call)', () async {
    var called = false;
    final mock = MockClient((req) async {
      called = true;
      return http.Response('{}', 200);
    });
    final container = ProviderContainer(
      overrides: [
        apiClientProvider.overrideWithValue(apiWith(mock)),
        honeypotWatchIntervalProvider.overrideWithValue(Duration.zero),
      ],
    );
    addTearDown(container.dispose);
    final sub = container.listen(honeypotAlertProvider, (_, _) {});
    addTearDown(sub.close);

    await Future<void>.delayed(const Duration(milliseconds: 40));
    expect(called, isFalse);
    expect(container.read(honeypotAlertProvider).unseen, 0);
  });
}
