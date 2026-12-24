import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme.dart';
import 'package:vibescan_frontend/features/scan_new/archive_drop_zone.dart';
import 'package:vibescan_frontend/features/scan_new/new_scan_page.dart';

import '../support/fakes.dart';
import '../support/harness.dart'
    show locationOf, pumpRouted, recordingClient, stubRoute;

http.Response jsonResponse(Object body, [int status = 200]) {
  return http.Response(
    jsonEncode(body),
    status,
    headers: {'content-type': 'application/json'},
  );
}

const uploadJson = {
  'upload_id': 'upl1',
  'display_name': 'app.zip',
  'size_bytes': 4,
  'sha256': 'x',
  'kind': 'zip',
  'entry_count': 1,
  'declared_bytes': 10,
  'skipped': <Object>[],
  'nested_archives': <Object>[],
};

ApiClient apiWith(MockClient mock) {
  return ApiClient(base: Uri.parse('http://127.0.0.1:8000'), inner: mock);
}

Widget harness(List<Override> overrides) {
  return ProviderScope(
    overrides: [
      projectsProvider.overrideWith((ref) async => const <Project>[]),
      healthProvider.overrideWith((ref) async => fakeHealth()),
      ...overrides,
    ],
    retry: (_, _) => null,
    child: MaterialApp(theme: buildTheme(), home: const NewScanPage()),
  );
}

ProviderContainer containerOf(WidgetTester tester) {
  return ProviderScope.containerOf(tester.element(find.byType(NewScanPage)));
}

String? selectedProject(WidgetTester tester) {
  return containerOf(tester).read(newScanControllerProvider).projectId;
}

NewScanController controllerOf(WidgetTester tester) {
  return containerOf(tester).read(newScanControllerProvider.notifier);
}

const String _verbatimAdvice =
    'Zip only your source folder; skip node_modules, .venv, .git and build '
    'output';
const String _verbatimZoneSentence =
    'Drop a project zip here to scan it · or choose a file · up to 200 MB · '
    'nothing leaves this computer';

void main() {
  final neverCalled = MockClient((_) async => fail('no HTTP call expected'));

  testWidgets(
    'rejects a 201 MB archive with the oversize advice and keeps Start '
    'disabled',
    (tester) async {
      await tester.pumpWidget(
        harness([
          categoriesProvider.overrideWith((ref) async => fakeCategories),
          apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        ]),
      );
      await tester.pump();
      controllerOf(tester).pick(
        PickedArchive(
          name: 'big.zip',
          size: 201 * 1024 * 1024,
          read: () async =>
              fail('bytes must not be read for an oversized file'),
        ),
      );
      await tester.pump();
      expect(find.byKey(const Key('new-scan-error')), findsOneWidget);
      expect(find.textContaining('over the 200 MB limit'), findsOneWidget);
      expect(find.textContaining(kOversizeAdvice), findsOneWidget);
      expect(find.textContaining('201.0 MB'), findsOneWidget);
      expect(
        tester
            .widget<FilledButton>(find.byKey(const Key('new-scan-start')))
            .onPressed,
        isNull,
      );
    },
  );

  test('the upload limit is 200 MB, inclusive, with the verbatim advice', () {
    expect(kMaxUploadBytes, 209715200);
    final message = tooLargeMessage(209715201);
    expect(message, contains('over the 200 MB limit'));
    expect(message, contains(kOversizeAdvice));
    expect(kOversizeAdvice, _verbatimAdvice);
    expect(kDropZoneSentence, _verbatimZoneSentence);
    final container = ProviderContainer();
    addTearDown(container.dispose);
    final controller = container.read(newScanControllerProvider.notifier);
    PickedArchive archive(int size) {
      return PickedArchive(
        name: 'a.zip',
        size: size,
        read: () async => Uint8List(0),
      );
    }

    controller.pick(archive(kMaxUploadBytes));
    expect(container.read(newScanControllerProvider).file, isNotNull);
    controller.pick(archive(kMaxUploadBytes + 1));
    expect(container.read(newScanControllerProvider).file, isNull);
    expect(container.read(newScanControllerProvider).error, contains('200 MB'));
  });

  testWidgets('rejects a non-archive file', (tester) async {
    await tester.pumpWidget(
      harness([
        categoriesProvider.overrideWith((ref) async => fakeCategories),
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
      ]),
    );
    await tester.pump();
    controllerOf(tester).pick(
      PickedArchive(
        name: 'notes.pdf',
        size: 10,
        read: () async => Uint8List(0),
      ),
    );
    await tester.pump();
    expect(find.text(kWrongTypeMessage), findsOneWidget);
  });

  testWidgets('a throwing picker shows the error card', (tester) async {
    await tester.pumpWidget(
      harness([
        categoriesProvider.overrideWith((ref) async => fakeCategories),
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
      ]),
    );
    await tester.pump();
    await controllerOf(tester).pickGuarded(() async => throw StateError('x'));
    await tester.pump();
    expect(find.byKey(const Key('new-scan-error')), findsOneWidget);
    expect(find.text(kUnreadableMessage), findsOneWidget);
  });

  testWidgets('a picker result goes through pick', (tester) async {
    await tester.pumpWidget(
      harness([
        categoriesProvider.overrideWith((ref) async => fakeCategories),
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
      ]),
    );
    await tester.pump();
    await controllerOf(tester).pickGuarded(() async {
      return PickedArchive(
        name: 'notes.pdf',
        size: 10,
        read: () async => Uint8List(0),
      );
    });
    await tester.pump();
    expect(find.text(kWrongTypeMessage), findsOneWidget);
  });

  testWidgets('escapes bidi control characters in the picked file name', (
    tester,
  ) async {
    await tester.pumpWidget(
      harness([
        categoriesProvider.overrideWith((ref) async => fakeCategories),
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
      ]),
    );
    await tester.pump();
    controllerOf(tester).pick(
      PickedArchive(
        name: 'app\u202Egpj.zip',
        size: 10,
        read: () async => Uint8List(0),
      ),
    );
    await tester.pump();
    expect(find.textContaining('app\\u202Egpj.zip'), findsOneWidget);
    expect(find.textContaining('\u202E'), findsNothing);
  });

  testWidgets(
    'renders 12 category chips with coverage badges, disabled until Targeted '
    'is chosen, and the AI switch',
    (tester) async {
      await tester.pumpWidget(
        harness([
          categoriesProvider.overrideWith((ref) async => fakeCategories),
          apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        ]),
      );
      await tester.pump();
      await tester.pump();
      expect(find.byType(FilterChip), findsNWidgets(12));
      expect(
        tester.widget<FilterChip>(find.byType(FilterChip).first).onSelected,
        isNull,
      );
      expect(find.text(kDropLimits), findsOneWidget);
      expect(find.byTooltip('coming later'), findsNothing);
      final toggle = tester.widget<SwitchListTile>(
        find.byKey(const Key('new-scan-ai')),
      );
      expect(toggle.onChanged, isNotNull);
      expect(toggle.value, isTrue);
      await tester.tap(find.text('Targeted'));
      await tester.pump();
      expect(
        tester.widget<FilterChip>(find.byType(FilterChip).first).onSelected,
        isNotNull,
      );
      await tester.ensureVisible(find.byType(FilterChip).first);
      await tester.pump();
      await tester.tap(find.byType(FilterChip).first);
      await tester.pump();
      final selected = containerOf(tester)
          .read(newScanControllerProvider)
          .categories;
      expect(selected, {'injection'});
    },
  );

  testWidgets(
    'chip availability comes only from the API available flag, not from ids',
    (tester) async {
      // Deliberately inverted against the usual coverage: no id is special.
      const categories = <CategoryInfo>[
        CategoryInfo(
          id: 'xss_csrf_ssrf',
          label: 'Label One',
          owasp: 'A00',
          description: 'd',
          available: true,
          detectors: <String>['bandit'],
        ),
        CategoryInfo(
          id: 'injection',
          label: 'Label Two',
          owasp: 'A00',
          description: 'd',
          available: false,
          detectors: <String>[],
        ),
      ];
      await tester.pumpWidget(
        harness([
          categoriesProvider.overrideWith((ref) async => categories),
          apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        ]),
      );
      await tester.pump();
      await tester.pump();
      FilterChip chip(String label) =>
          tester.widget<FilterChip>(find.widgetWithText(FilterChip, label));
      expect(chip('Label One').tooltip, startsWith('Detectors:'));
      expect(chip('Label Two').tooltip, startsWith('No detector available'));
      final onIcon = (chip('Label One').avatar! as Icon).icon;
      final offIcon = (chip('Label Two').avatar! as Icon).icon;
      expect(onIcon, Icons.check_circle_outline);
      expect(offIcon, Icons.remove_circle_outline);
    },
  );

  testWidgets('category label and detectors are escaped on the chips', (
    tester,
  ) async {
    const categories = <CategoryInfo>[
      CategoryInfo(
        id: 'jwt',
        label: 'Ev\u202Eil',
        owasp: 'A00',
        description: 'd',
        available: true,
        detectors: <String>['ban\u202Edit'],
      ),
    ];
    await tester.pumpWidget(
      harness([
        categoriesProvider.overrideWith((ref) async => categories),
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
      ]),
    );
    await tester.pump();
    await tester.pump();
    final chip = tester.widget<FilterChip>(find.byType(FilterChip));
    expect(chip.tooltip, contains('ban\\u202Edit'));
    expect(chip.tooltip, isNot(contains('\u202E')));
    expect(find.textContaining('\u202E'), findsNothing);
    expect(find.text('Ev\\u202Eil'), findsOneWidget);
  });

  group('project selector', () {
    late List<http.Request> log;
    late List<RouteBase> routes;
    late List<Override> overrides;

    setUp(() {
      log = <http.Request>[];
      routes = [
        GoRoute(
          path: '/scan/new',
          builder: (_, s) =>
              NewScanPage(initialProjectId: s.uri.queryParameters['project']),
        ),
        stubRoute('/scans/:id', 'WAIT'),
        stubRoute('/', 'HOME'),
      ];
      overrides = [
        categoriesProvider.overrideWith((ref) async => fakeCategories),
        healthProvider.overrideWith((ref) async => fakeHealth()),
        projectsProvider.overrideWith(
          (ref) async => [
            fakeProject(id: 'p1', name: 'flask-vibe'),
            fakeProject(id: 'p2', name: 'shop'),
          ],
        ),
        apiClientProvider.overrideWithValue(
          apiWith(
            recordingClient(log, (req) {
              if (req.url.path == '/api/uploads') return uploadJson;
              if (req.url.path == '/api/scans') return {'scan_id': 's1'};
              return <String, Object?>{};
            }),
          ),
        ),
      ];
    });

    Future<void> startScan(WidgetTester tester) async {
      controllerOf(tester).pick(
        PickedArchive(
          name: 'shop.zip',
          size: 10,
          read: () async => Uint8List(10),
        ),
      );
      await tester.pump();
      await tester.ensureVisible(find.byKey(const Key('new-scan-start')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('new-scan-start')));
      await tester.pump();
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
    }

    testWidgets(
      '?project= preselects the project and the scan is created with it',
      (tester) async {
        final r = await pumpRouted(
          tester,
          initial: '/scan/new?project=p2',
          routes: routes,
          overrides: overrides,
          height: 1800,
        );
        await tester.pump();
        expect(find.byKey(const Key('new-scan-project')), findsOneWidget);
        expect(find.text('shop'), findsWidgets);
        expect(
          find.text(
            'Scans of the same project share a history. Automatic groups by '
            'the zip’s name.',
          ),
          findsOneWidget,
        );
        await startScan(tester);
        final create = log.singleWhere((q) => q.url.path == '/api/scans');
        expect(jsonDecode(create.body), containsPair('project_id', 'p2'));
        expect(locationOf(r), '/scans/s1');
      },
    );

    testWidgets(
      'opening New scan after a Rescan starts with Automatic, not the old '
      'project',
      (tester) async {
        final r = await pumpRouted(
          tester,
          initial: '/scan/new?project=p2',
          routes: routes,
          overrides: overrides,
          height: 1800,
        );
        await tester.pump();
        await tester.pump();
        expect(selectedProject(tester), 'p2');
        // Leave without starting, then open New scan from the rail.
        r.go('/');
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        r.go('/scan/new');
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.pump();
        expect(find.byType(NewScanPage), findsOneWidget);
        expect(selectedProject(tester), isNull);
        expect(find.text('Automatic (by file name)'), findsWidgets);
        expect(find.text('shop'), findsNothing);
        await startScan(tester);
        final create = log.singleWhere((q) => q.url.path == '/api/scans');
        expect(jsonDecode(create.body), isNot(contains('project_id')));
      },
    );

    testWidgets('changing ?project= on the open page updates the selection', (
      tester,
    ) async {
      final r = await pumpRouted(
        tester,
        initial: '/scan/new?project=p2',
        routes: routes,
        overrides: overrides,
        height: 1800,
      );
      await tester.pump();
      await tester.pump();
      r.go('/scan/new?project=p1');
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pump();
      expect(selectedProject(tester), 'p1');
      r.go('/scan/new');
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pump();
      expect(selectedProject(tester), isNull);
    });

    test('createScan refreshes the projects list and Home stats', () async {
      final calls = <String, int>{'projects': 0, 'stats': 0};
      final requests = <http.Request>[];
      final container = ProviderContainer(
        retry: (_, _) => null,
        overrides: [
          healthProvider.overrideWith((ref) async => fakeHealth()),
          apiClientProvider.overrideWithValue(
            apiWith(
              recordingClient(requests, (req) {
                if (req.url.path == '/api/uploads') return uploadJson;
                if (req.url.path == '/api/scans') return {'scan_id': 's1'};
                return <String, Object?>{};
              }),
            ),
          ),
          scansProvider.overrideWith((ref) async => <ScanSummary>[]),
          projectsProvider.overrideWith((ref) async {
            calls['projects'] = calls['projects']! + 1;
            return <Project>[];
          }),
          statsOverviewProvider.overrideWith((ref) async {
            calls['stats'] = calls['stats']! + 1;
            return const StatsOverview();
          }),
        ],
      );
      addTearDown(container.dispose);
      container.listen(projectsProvider, (_, _) {});
      container.listen(statsOverviewProvider, (_, _) {});
      await container.read(projectsProvider.future);
      await container.read(statsOverviewProvider.future);
      expect(calls, {'projects': 1, 'stats': 1});
      final controller = container.read(newScanControllerProvider.notifier);
      controller.pick(
        PickedArchive(
          name: 'shop.zip',
          size: 10,
          read: () async => Uint8List(10),
        ),
      );
      expect(await controller.start(), 's1');
      await container.read(projectsProvider.future);
      await container.read(statsOverviewProvider.future);
      expect(calls, {'projects': 2, 'stats': 2});
    });

    testWidgets('Automatic leaves project_id out of the body', (tester) async {
      final r = await pumpRouted(
        tester,
        initial: '/scan/new',
        routes: routes,
        overrides: overrides,
        height: 1800,
      );
      await tester.pump();
      expect(find.text('Automatic (by file name)'), findsWidgets);
      await startScan(tester);
      final create = log.singleWhere((q) => q.url.path == '/api/scans');
      expect(jsonDecode(create.body), isNot(contains('project_id')));
      expect(locationOf(r), '/scans/s1');
    });

    testWidgets('mode and category chips still work with a project chosen', (
      tester,
    ) async {
      await pumpRouted(
        tester,
        initial: '/scan/new',
        routes: routes,
        overrides: overrides,
        height: 1800,
      );
      await tester.pump();
      controllerOf(tester).setProject('p1');
      await tester.pump();
      await tester.tap(find.text('Targeted'));
      await tester.pump();
      await tester.tap(find.byType(FilterChip).first);
      await tester.pump();
      await startScan(tester);
      final create = log.singleWhere((q) => q.url.path == '/api/scans');
      final body = jsonDecode(create.body) as Map<String, Object?>;
      expect(body['mode'], 'targeted');
      expect(body['categories'], ['injection']);
      expect(body['project_id'], 'p1');
    });

    testWidgets('an id missing from the list is still submitted', (
      tester,
    ) async {
      await pumpRouted(
        tester,
        initial: '/scan/new?project=gone',
        routes: routes,
        overrides: overrides,
        height: 1800,
      );
      await tester.pump();
      await startScan(tester);
      final create = log.singleWhere((q) => q.url.path == '/api/scans');
      expect(jsonDecode(create.body), containsPair('project_id', 'gone'));
    });
  });

  test('fake categories mark xss_csrf_ssrf available (Bandit covers it)', () {
    final byId = {for (final c in fakeCategories) c.id: c};
    expect(byId['xss_csrf_ssrf']!.available, isTrue);
    expect(byId['mfa']!.available, isFalse);
  });

  test(
    'NewScanController.start uploads, creates the scan and resets its state',
    () async {
      final calls = <String>[];
      final container = ProviderContainer(
        overrides: [
          healthProvider.overrideWith((ref) async => fakeHealth()),
          apiClientProvider.overrideWithValue(
            apiWith(
              MockClient((req) async {
                calls.add('${req.method} ${req.url.path}');
                if (req.url.path == '/api/uploads') {
                  return jsonResponse(uploadJson, 201);
                }
                if (req.url.path == '/api/scans') {
                  expect(jsonDecode(req.body)['categories'], ['jwt']);
                  return jsonResponse({'scan_id': 'scan123'}, 202);
                }
                return jsonResponse({'items': <Object>[]});
              }),
            ),
          ),
        ],
      );
      addTearDown(container.dispose);
      final controller = container.read(newScanControllerProvider.notifier);
      controller.pick(
        PickedArchive(
          name: 'app.zip',
          size: 4,
          read: () async => Uint8List.fromList([80, 75, 3, 4]),
        ),
      );
      controller.setMode('targeted');
      controller.toggleCategory('jwt', true);
      expect(container.read(newScanControllerProvider).canStart, isTrue);
      final id = await controller.start();
      expect(id, 'scan123');
      expect(calls.take(2), ['POST /api/uploads', 'POST /api/scans']);
      expect(container.read(newScanControllerProvider).file, isNull);
      expect(container.read(newScanControllerProvider).busy, isFalse);
    },
  );

  test('NewScanController.start surfaces the backend error envelope', () async {
    final container = ProviderContainer(
      overrides: [
        healthProvider.overrideWith((ref) async => fakeHealth()),
        apiClientProvider.overrideWithValue(
          apiWith(
            MockClient(
              (_) async => jsonResponse({
                'error': {
                  'code': 'upload_too_large',
                  'message': 'Upload exceeds 200 MiB.',
                  'hint': 'Zip less.',
                },
              }, 413),
            ),
          ),
        ),
      ],
    );
    addTearDown(container.dispose);
    final controller = container.read(newScanControllerProvider.notifier);
    controller.pick(
      PickedArchive(name: 'app.zip', size: 4, read: () async => Uint8List(4)),
    );
    expect(await controller.start(), isNull);
    expect(
      container.read(newScanControllerProvider).error,
      'Upload exceeds 200 MiB. Zip less.',
    );
    expect(
      container.read(newScanControllerProvider).file,
      isNotNull,
      reason: 'keep the file so the user can retry',
    );
  });

  test('hasArchiveExtension accepts the four archive kinds', () {
    for (final ok in ['a.zip', 'A.ZIP', 'src.tgz', 'src.tar', 'src.tar.gz']) {
      expect(hasArchiveExtension(ok), isTrue, reason: ok);
    }
    for (final bad in ['a.rar', 'a.7z', 'main.py', 'archive']) {
      expect(hasArchiveExtension(bad), isFalse, reason: bad);
    }
  });
}
