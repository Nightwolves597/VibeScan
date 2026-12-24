import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme.dart';
import 'package:vibescan_frontend/features/email/email_kind.dart';
import 'package:vibescan_frontend/features/network/network_kind.dart';
import 'package:vibescan_frontend/features/scan_kinds/registry.dart';
import 'package:vibescan_frontend/features/scan_new/new_scan_page.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart' show apiWith;
import '../../support/kinds.dart';

final MockClient _throwing = MockClient((req) async {
  throw StateError('no HTTP call expected: $req');
});

Widget harness(Widget page) {
  return ProviderScope(
    overrides: [
      projectsProvider.overrideWith((ref) async => const <Project>[]),
      healthProvider.overrideWith((ref) async => fakeHealth()),
      categoriesProvider.overrideWith((ref) async => fakeCategories),
      apiClientProvider.overrideWithValue(apiWith(_throwing)),
    ],
    retry: (_, _) => null,
    child: MaterialApp(theme: buildTheme(), home: page),
  );
}

void main() {
  testWidgets('the switcher offers Code, Network and Email', (tester) async {
    kScanKinds['email'] = testKind('email');
    addTearDown(() => kScanKinds['email'] = emailKind);
    const page = NewScanPage(
      initialKind: 'email',
      kindQuery: {'domains': 'shop.dev'},
    );
    await tester.pumpWidget(harness(page));
    await tester.pump();
    expect(find.byKey(const Key('new-scan-kind')), findsOneWidget);
    for (final label in ['Code', 'Network', 'Email']) {
      expect(find.text(label), findsOneWidget);
    }
    expect(find.text('form:email domains=shop.dev'), findsOneWidget);
    expect(find.byKey(const Key('new-scan-ai')), findsNothing);
    await tester.tap(find.text('Code'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.byKey(const Key('test-email-form')), findsNothing);
    // Today's code form.
    expect(find.byKey(const Key('new-scan-ai')), findsOneWidget);
  });

  testWidgets('a disabled kind is shown disabled and cannot be opened', (
    tester,
  ) async {
    kScanKinds['network'] = testKind('network', enabled: false);
    addTearDown(() => kScanKinds['network'] = networkKind);
    await tester.pumpWidget(harness(const NewScanPage(initialKind: 'network')));
    await tester.pump();
    // A disabled kind in the link falls back to Code.
    expect(find.byKey(const Key('new-scan-ai')), findsOneWidget);
    await tester.tap(find.text('Network'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.byKey(const Key('test-network-form')), findsNothing);
    expect(find.byKey(const Key('new-scan-ai')), findsOneWidget);
  });
}
