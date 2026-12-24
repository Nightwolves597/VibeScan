import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/core/ai_models.dart';
import 'package:vibescan_frontend/features/ai/waiting_caption.dart';
import 'package:vibescan_frontend/features/scan_progress/waiting_screen.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

WaitingFor w(String kind, [String? name]) =>
    WaitingFor(kind: kind, scanId: 'x', displayName: name);

void main() {
  test('captions for a queued scan', () {
    expect(
      waitingCaption(
        fakeScan(status: 'queued', waitingFor: w('ai_run', 'shop.zip')),
      ),
      'Waiting for the local AI on shop.zip…',
    );
    expect(
      waitingCaption(
        fakeScan(status: 'queued', waitingFor: w('scan', 'a\u202Eb.zip')),
      ),
      r'Waiting for a\u202Eb.zip to finish…',
    );
    expect(
      waitingCaption(fakeScan(status: 'queued', waitingFor: w('ai_calibrate'))),
      'Waiting for the AI speed test to finish…',
    );
    expect(
      waitingCaption(fakeScan(status: 'queued', waitingFor: w('ai_run'))),
      'Waiting for the local AI on another scan…',
    );
    expect(
      waitingCaption(fakeScan(status: 'running', waitingFor: w('ai_run', 'x'))),
      isNull,
    );
    expect(waitingCaption(fakeScan(status: 'queued')), isNull);
  });

  testWidgets('the waiting screen shows the caption under the loader', (
    tester,
  ) async {
    await pumpRouted(
      tester,
      initial: '/',
      routes: [
        GoRoute(
          path: '/',
          builder: (_, _) => WaitingScreen(
            scan: fakeScan(
              status: 'queued',
              phase: 'queued',
              progress: 0,
              waitingFor: w('ai_run', 'shop.zip'),
            ),
            onCancel: () {},
          ),
        ),
      ],
    );
    // The loader animates in a loop: pump explicit durations, never settle.
    await tester.pump(const Duration(milliseconds: 100));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('Waiting for the local AI on shop.zip…'), findsOneWidget);
    expect(find.text('Waiting to start…'), findsNothing);
  });
}
