import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/remediation.dart';
import 'package:vibescan_frontend/core/theme/glass.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';
import 'package:vibescan_frontend/features/results/code_view.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

LinkLauncher recorder(List<Uri> launched) {
  return (uri) async {
    launched.add(uri);
    return true;
  };
}

Widget linkButton(String? href, List<Uri> launched) {
  return Builder(
    builder: (context) {
      final launcher = recorder(launched);
      return TextButton(
        onPressed: () => openExternalLink(context, href, launcher: launcher),
        child: const Text('go'),
      );
    },
  );
}

void main() {
  testWidgets('numbered lines, tinted finding lines', (tester) async {
    // context = lines 2..23, finding at 12-13
    final f = fakeFinding();
    final view = CodeView(
      lines: f.context,
      firstLine: contextFirstLine(f),
      language: 'python',
      highlightStart: f.lineStart,
      highlightEnd: f.lineEnd,
    );
    await pumpHost(tester, SingleChildScrollView(child: view));
    expect(find.byKey(const Key('code-line-2')), findsOneWidget);
    expect(find.byKey(const Key('code-line-1')), findsNothing);
    final hit = tester.widget<Container>(find.byKey(const Key('code-line-12')));
    final miss = tester.widget<Container>(find.byKey(const Key('code-line-5')));
    expect((hit.decoration! as BoxDecoration).color, isNotNull);
    expect(miss.decoration, isNull);
    expect(
      find.textContaining('line 12 of app.py', findRichText: true),
      findsOneWidget,
    );
  });

  testWidgets('escapes bidi and C1 characters in code', (tester) async {
    final rlo = String.fromCharCode(0x202E);
    final c1 = String.fromCharCode(0x85);
    final view = CodeView(
      lines: ['x = "${rlo}gpj.exe"', 'y = "$c1"'],
      firstLine: 11,
      language: 'python',
      highlightStart: 11,
    );
    await pumpHost(tester, view);
    expect(find.textContaining(rlo, findRichText: true), findsNothing);
    expect(find.textContaining(c1, findRichText: true), findsNothing);
    expect(
      find.textContaining(r'\u202Egpj.exe', findRichText: true),
      findsOneWidget,
    );
  });

  testWidgets('blocks javascript: links, asks before https', (tester) async {
    final launched = <Uri>[];
    await pumpHost(tester, linkButton('javascript:alert(1)', launched));
    await tester.tap(find.text('go'));
    await tester.pump();
    expect(launched, isEmpty);
    expect(find.textContaining('Blocked'), findsOneWidget);
    expect(find.byKey(const Key('link-confirm-dialog')), findsNothing);
    const docs = 'https://bandit.readthedocs.io/';
    await pumpHost(tester, linkButton(docs, launched));
    await tester.tap(find.text('go'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('link-confirm-dialog')), findsOneWidget);
    expect(launched, isEmpty, reason: 'nothing opens before the user agrees');
    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    expect(launched.single.toString(), 'https://bandit.readthedocs.io/');
  });

  testWidgets('dialog shows the escaped href', (tester) async {
    final launched = <Uri>[];
    await pumpHost(
      tester,
      linkButton('https://evil.example/\u202Epath', launched),
    );
    await tester.tap(find.text('go'));
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(const Key('link-confirm-dialog')),
        matching: find.byType(SingleChildScrollView),
      ),
      findsOneWidget,
    );
    expect(find.textContaining('https://evil.example/'), findsOneWidget);
    expect(find.textContaining('\u202E'), findsNothing);
    expect(find.textContaining(r'\u202Epath'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('link-confirm-dialog')), findsNothing);
    expect(launched, isEmpty);
  });

  testWidgets('the link dialog floats on glass', (tester) async {
    await pumpHost(tester, linkButton('https://example.com/a', <Uri>[]));
    await tester.tap(find.text('go'));
    await tester.pumpAndSettle();
    final surface = find.ancestor(
      of: find.byKey(const Key('link-confirm-dialog')),
      matching: find.byType(GlassSurface),
    );
    expect(surface, findsOneWidget);
    final box = tester.widget<DecoratedBox>(
      find.descendant(of: surface, matching: find.byType(DecoratedBox)).first,
    );
    expect((box.decoration as BoxDecoration).color, VsColors.light.glassFill);
  });

  test('safeExternalUri allows only http(s)', () {
    expect(
      safeExternalUri('https://example.com/a?b=1').toString(),
      'https://example.com/a?b=1',
    );
    expect(
      safeExternalUri('http://example.com').toString(),
      'http://example.com',
    );
    expect(safeExternalUri('HTTPS://EXAMPLE.COM/x')!.scheme, 'https');
    expect(safeExternalUri('javascript:alert(1)'), isNull);
    expect(safeExternalUri('data:text/html,hi'), isNull);
    expect(safeExternalUri('file:///etc/passwd'), isNull);
    expect(safeExternalUri('//evil.example/x'), isNull);
    expect(safeExternalUri('mailto:a@b.c'), isNull);
    expect(safeExternalUri('https://'), isNull);
    expect(safeExternalUri(''), isNull);
    expect(safeExternalUri(null), isNull);
  });

  test('highlightLanguageFor maps extensions, else plaintext', () {
    expect(highlightLanguageFor('app.py'), 'python');
    expect(highlightLanguageFor('src/index.js'), 'javascript');
    expect(highlightLanguageFor('a.tsx'), 'typescript');
    expect(highlightLanguageFor('docker-compose.yml'), 'yaml');
    expect(highlightLanguageFor('index.html'), 'xml');
    expect(highlightLanguageFor('Dockerfile'), 'plaintext');
    expect(highlightLanguageFor(null), 'plaintext');
    expect(contextFirstLine(fakeFinding(lineStart: 12)), 2);
    expect(contextFirstLine(fakeFinding(lineStart: 4)), 1);
    expect(contextFirstLine(fakeFinding(lineStart: null)), 1);
  });

  testWidgets('evidence table escapes keys and values', (tester) async {
    final rlo = String.fromCharCode(0x202E);
    final table = EvidenceTable(evidence: {'k${rlo}x': 'v\u0007'});
    await pumpHost(tester, table);
    expect(find.text(r'k\u202Ex'), findsOneWidget);
    final value = tester.widget<SelectableText>(find.byType(SelectableText));
    expect(value.data, r'v\u0007');
    await pumpHost(tester, const EvidenceTable(evidence: {}));
    expect(find.text('No evidence recorded.'), findsOneWidget);
  });
}
