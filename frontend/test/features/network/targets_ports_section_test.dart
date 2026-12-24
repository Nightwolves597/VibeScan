import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/features/network/network_copy.dart';
import 'package:vibescan_frontend/features/network/network_models.dart';
import 'package:vibescan_frontend/features/network/network_providers.dart';
import 'package:vibescan_frontend/features/network/targets_ports_section.dart';
import 'package:vibescan_frontend/features/network/tls_grade_chip.dart';

import '../../support/harness.dart';
import 'network_fixtures.dart';

final _now = DateTime.utc(2026, 11, 4, 14);

Override _fixture() {
  return networkResultProvider.overrideWith((ref, id) async {
    return NetworkResult.fromJson(kResultJson);
  });
}

Override _result(NetworkResult result) {
  return networkResultProvider.overrideWith((ref, id) async => result);
}

Future<void> _pumpSection(
  WidgetTester tester,
  Override result, {
  double width = 1200,
}) async {
  await pumpHost(
    tester,
    const SingleChildScrollView(child: TargetsPortsSection(scanId: 'net1')),
    overrides: [result, clockProvider.overrideWithValue(() => _now)],
    width: width,
  );
  await tester.pumpAndSettle();
}

Future<void> _tapKey(WidgetTester tester, String key) async {
  final finder = find.byKey(Key(key));
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('the table lists every port with its scope and product', (
    tester,
  ) async {
    await _pumpSection(tester, _fixture());
    expect(find.byType(DataTable), findsOneWidget);
    for (final port in [22, 6379, 443, 8080]) {
      expect(find.byKey(Key('port-row-$port')), findsOneWidget);
    }
    expect(find.text('Local network'), findsOneWidget);
    expect(find.text('OpenSSH 9.6'), findsOneWidget);
    expect(find.text('nginx 1.24.0'), findsOneWidget);
    expect(find.text('you confirmed ownership 2 h ago'), findsOneWidget);
    expect(find.text('52 closed · 1 filtered'), findsOneWidget);
    expect(find.byKey(const Key('tls-chip-B?')), findsOneWidget);
    expect(find.text(kTlsLimitedTooltip), findsNothing);
    expect(find.byKey(const Key('network-truncated')), findsNothing);
  });

  testWidgets('grade chips show their letter; a ? suffix explains itself', (
    tester,
  ) async {
    const grades = ['A', 'B', 'C', 'F', '?', 'B?'];
    await pumpHost(
      tester,
      Wrap(children: [for (final g in grades) TlsGradeChip(grade: g)]),
    );
    for (final g in grades) {
      final chip = find.byKey(Key('tls-chip-$g'));
      expect(
        find.descendant(of: chip, matching: find.text(g)),
        findsOneWidget,
        reason: 'chip $g shows its letter',
      );
    }
    Finder tooltipOf(String g) {
      return find.ancestor(
        of: find.byKey(Key('tls-chip-$g')),
        matching: find.byType(Tooltip),
      );
    }

    final tooltip = tester.widget<Tooltip>(tooltipOf('B?'));
    expect(tooltip.message, kTlsLimitedTooltip);
    for (final g in grades.take(5)) {
      expect(tooltipOf(g), findsNothing, reason: 'chip $g has no tooltip');
    }
  });

  testWidgets('a tapped row shows its pages and copies its address', (
    tester,
  ) async {
    final calls = <MethodCall>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      calls.add(call);
      return null;
    });
    addTearDown(() {
      messenger.setMockMethodCallHandler(SystemChannels.platform, null);
    });
    await _pumpSection(tester, _fixture());
    expect(find.textContaining('/.env'), findsNothing);

    await _tapKey(tester, 'port-row-8080');
    expect(find.textContaining('/.env'), findsOneWidget);
    expect(find.textContaining('exposed'), findsOneWidget);
    expect(find.textContaining('/admin'), findsNothing);
    expect(
      find.text('1 issue on this port — see the list below'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('copy-8080')), findsOneWidget);

    await _tapKey(tester, 'copy-8080');
    final copied = [
      for (final c in calls)
        if (c.method == 'Clipboard.setData') (c.arguments as Map)['text'],
    ];
    expect(copied, ['192.168.1.20:8080']);
  });

  testWidgets('a tapped TLS row shows the certificate facts', (tester) async {
    await _pumpSection(tester, _fixture());
    await _tapKey(tester, 'port-row-443');
    expect(find.text('Subject: CN=nas.local'), findsOneWidget);
    expect(find.text('Key: RSA 2048'), findsOneWidget);
    expect(find.text('Signature hash: sha256'), findsOneWidget);
    expect(find.text('Trusted: no (self-signed)'), findsOneWidget);
    expect(find.text('Name matches: yes'), findsOneWidget);
    expect(find.text('Expires: 2027-01-01 (in 57 days)'), findsOneWidget);
    expect(
      find.text('2 issues on this port — see the list below'),
      findsOneWidget,
    );
  });

  test('nothing under lib/features/network opens a link', () {
    final dir = Directory('lib/features/network');
    final files = [
      for (final f in dir.listSync(recursive: true))
        if (f is File && f.path.endsWith('.dart')) f,
    ];
    expect(files, isNotEmpty);
    final linkWidget = RegExp(r'\bLink\(');
    for (final f in files) {
      final src = f.readAsStringSync();
      expect(src.contains('url_launcher'), isFalse, reason: f.path);
      expect(linkWidget.hasMatch(src), isFalse, reason: f.path);
    }
  });

  testWidgets('a narrow screen shows one card per port and no table', (
    tester,
  ) async {
    await _pumpSection(tester, _fixture(), width: 400);
    expect(find.byKey(const Key('port-card-22')), findsOneWidget);
    expect(find.byKey(const Key('port-card-8080')), findsOneWidget);
    expect(find.byType(DataTable), findsNothing);

    await _tapKey(tester, 'port-card-8080');
    expect(find.textContaining('/.env'), findsOneWidget);
    expect(find.byKey(const Key('copy-8080')), findsOneWidget);
  });

  testWidgets('a banner with a bidi override is shown escaped', (tester) async {
    const result = NetworkResult(
      targets: [
        TargetRow(
          ip: '192.168.1.30',
          ports: [PortRow(port: 22, banner: 'SSH-2.0-x\u202Ey')],
        ),
      ],
    );
    await _pumpSection(tester, _result(result));
    await _tapKey(tester, 'port-row-22');
    expect(find.textContaining(r'SSH-2.0-x\u202Ey'), findsOneWidget);
    expect(find.textContaining('\u202E'), findsNothing);
  });

  testWidgets('this computer splits its ports by bind; a cut list says so', (
    tester,
  ) async {
    const result = NetworkResult(
      scope: 'loopback',
      truncated: true,
      targets: [
        TargetRow(
          ip: '127.0.0.1',
          label: 'This computer',
          closed: 3,
          ports: [
            PortRow(port: 5432, service: 'postgresql', bind: 'all'),
            PortRow(port: 11434, service: 'ollama', bind: 'loopback'),
          ],
        ),
      ],
    );
    await _pumpSection(tester, _result(result));
    expect(
      find.text('This computer — reachable from your network'),
      findsOneWidget,
    );
    expect(find.text('Only this computer'), findsOneWidget);
    expect(find.text('3 closed · 0 filtered'), findsOneWidget);
    expect(
      find.text('Some ports were left out of this list to keep it small'),
      findsOneWidget,
    );
    await _tapKey(tester, 'port-row-11434');
    expect(find.text('Listens on: only this computer'), findsOneWidget);
  });
}
