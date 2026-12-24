import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';
import 'package:vibescan_frontend/features/scan_new/archive_drop_zone.dart';
import 'package:vibescan_frontend/features/scan_new/new_scan_page.dart';

import '../support/fakes.dart';
import '../support/harness.dart';

const String _header = 'Rescanning shop — drop the updated zip of this project';
const String _unknownHeader =
    'Rescanning this project — drop the updated zip of this project';
const String _note =
    'A rescan checks your latest code, so it needs the updated zip — '
    "VibeScan can't see changes made since your last upload. To refresh only "
    'the AI explanations for code scanned in the last 24 hours, open its '
    'results and use Re-run AI.';

final List<RouteBase> _routes = [
  GoRoute(
    path: '/scan/new',
    builder: (_, s) =>
        NewScanPage(initialProjectId: s.uri.queryParameters['project']),
  ),
  stubRoute('/scans/:id', 'WAIT'),
  stubRoute('/', 'HOME'),
];

List<Override> _overrides(List<http.Request> log, {int hours = 24}) => [
  settingsProvider.overrideWith(
    (ref) async => fakeSettings(retentionHours: hours),
  ),
  categoriesProvider.overrideWith((ref) async => fakeCategories),
  healthProvider.overrideWith((ref) async => fakeHealth()),
  projectsProvider.overrideWith(
    (ref) async => [
      fakeProject(id: 'p1', name: 'flask-vibe'),
      fakeProject(id: 'p2', name: 'shop'),
      fakeProject(id: 'p3', name: 'evil\u202Ename'),
    ],
  ),
  apiClientProvider.overrideWithValue(
    apiWith(recordingClient(log, (_) => <String, Object?>{})),
  ),
];

Future<void> _open(
  WidgetTester tester,
  String location, {
  int hours = 24,
}) async {
  await pumpRouted(
    tester,
    initial: location,
    routes: _routes,
    overrides: _overrides(<http.Request>[], hours: hours),
    height: 1800,
  );
  await tester.pump();
}

FilledButton _start(WidgetTester tester) {
  return tester.widget<FilledButton>(find.byKey(const Key('new-scan-start')));
}

void _pick(WidgetTester tester) {
  final element = tester.element(find.byType(NewScanPage));
  final container = ProviderScope.containerOf(element);
  final controller = container.read(newScanControllerProvider.notifier);
  controller.pick(
    PickedArchive(name: 'shop.zip', size: 10, read: () async => Uint8List(10)),
  );
}

Color _dropZoneEdge(WidgetTester tester) {
  final box = tester.widget<AnimatedContainer>(
    find.descendant(
      of: find.byType(ArchiveDropZone),
      matching: find.byType(AnimatedContainer),
    ),
  );
  final decoration = box.decoration! as BoxDecoration;
  return (decoration.border! as Border).top.color;
}

void main() {
  testWidgets('Rescan: header, note and Choose a zip', (tester) async {
    await _open(tester, '/scan/new?project=p2');
    expect(find.text(_header), findsOneWidget);
    expect(find.text(_note), findsOneWidget);
    expect(find.text('Choose a zip to rescan'), findsOneWidget);
    expect(find.text('Start scan'), findsNothing);
    expect(_start(tester).onPressed, isNull);
    expect(_dropZoneEdge(tester), VsColors.light.tint);
  });

  testWidgets('Rescan header escapes the name', (tester) async {
    await _open(tester, '/scan/new?project=p3');
    final header = tester.widget<Text>(
      find.byKey(const Key('new-scan-rescan-header')),
    );
    expect(header.data, isNot(contains('\u202E')));
    expect(header.data, startsWith('Rescanning evil'));
  });

  testWidgets('Rescan of an unknown project', (tester) async {
    await _open(tester, '/scan/new?project=gone');
    expect(find.text(_unknownHeader), findsOneWidget);
  });

  testWidgets('a normal New scan is unchanged', (tester) async {
    await _open(tester, '/scan/new');
    expect(find.byKey(const Key('new-scan-rescan-header')), findsNothing);
    expect(find.byKey(const Key('new-scan-rescan-note')), findsNothing);
    expect(find.text('Choose a zip to rescan'), findsNothing);
    expect(find.text('Start scan'), findsOneWidget);
    expect(_start(tester).onPressed, isNull);
    expect(_dropZoneEdge(tester), VsColors.light.separator);
  });

  testWidgets('Rescan: a chosen file enables Start', (tester) async {
    await _open(tester, '/scan/new?project=p2');
    _pick(tester);
    await tester.pump();
    expect(find.text('Choose a zip to rescan'), findsNothing);
    expect(find.text('Start scan'), findsOneWidget);
    expect(_start(tester).onPressed, isNotNull);
    // The header stays; the highlight has done its job.
    expect(find.text(_header), findsOneWidget);
    expect(_dropZoneEdge(tester), VsColors.light.separator);
  });

  testWidgets('Rescan note names the retention window', (tester) async {
    await _open(tester, '/scan/new?project=p2', hours: 48);
    final note = find.byKey(const Key('new-scan-rescan-note'));
    expect(
      tester.widget<Text>(note).data,
      contains('for code scanned in the last 48 hours,'),
    );
    expect(rescanNote(1), contains('in the last hour,'));
  });
}
