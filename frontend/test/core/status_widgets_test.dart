import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/status.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';

import '../support/fakes.dart';
import '../support/harness.dart';

ScanSummary doneWith(RiskSummary summary, {Map<String, String>? coverage}) {
  return fakeScan(
    status: 'done',
    summary: summary,
    coverage: coverage ?? const {'injection': 'ran'},
  );
}

void main() {
  testWidgets('nothing scanned is an amber ! with its reason', (tester) async {
    final handle = tester.ensureSemantics();
    final summary = fakeSummary(
      grade: null,
      incomplete: true,
      total: 0,
      coverageReasons: const {'injection': 'no_python_files'},
    );
    final scan = doneWith(summary, coverage: const {'injection': 'skipped'});
    final column = Column(
      children: [
        StatusTile.forScan(scan),
        StatusLabel(scan: scan),
      ],
    );
    await tester.pumpWidget(host(column));
    expect(find.text('!'), findsOneWidget);
    expect(find.byIcon(Icons.check_rounded), findsNothing);
    expect(find.bySemanticsLabel('Nothing scanned'), findsOneWidget);
    expect(find.text('Nothing scanned'), findsOneWidget);
    expect(find.text('no Python files found'), findsOneWidget);
    final glyph = tester.widget<Text>(find.text('!'));
    expect(glyph.style!.color, VsColors.light.amberText);
    handle.dispose();
  });

  testWidgets('issues show the grade letter, clean a tick', (tester) async {
    final handle = tester.ensureSemantics();
    final issues = doneWith(fakeSummary(grade: 'D', total: 4));
    final clean = doneWith(
      fakeSummary(grade: 'A', total: 0, bySeverity: const {}),
    );
    final column = Column(
      children: [StatusTile.forScan(issues), StatusTile.forScan(clean)],
    );
    await tester.pumpWidget(host(column));
    expect(find.text('D'), findsOneWidget);
    expect(find.bySemanticsLabel('Grade D'), findsOneWidget);
    expect(find.byIcon(Icons.check_rounded), findsOneWidget);
    expect(find.bySemanticsLabel('Clean'), findsOneWidget);
    handle.dispose();
  });

  testWidgets('failed, cancelled, running tiles', (tester) async {
    final handle = tester.ensureSemantics();
    final column = Column(
      children: [
        StatusTile.forScan(fakeScan(status: 'failed')),
        StatusTile.forScan(fakeScan(status: 'cancelled')),
        StatusTile.forScan(fakeScan(status: 'running', progress: 42)),
      ],
    );
    await tester.pumpWidget(host(column));
    expect(find.byIcon(Icons.close_rounded), findsOneWidget);
    expect(find.byIcon(Icons.stop_rounded), findsOneWidget);
    expect(find.bySemanticsLabel('Failed'), findsOneWidget);
    expect(find.bySemanticsLabel('Cancelled'), findsOneWidget);
    expect(find.bySemanticsLabel('Scanning 42 percent'), findsOneWidget);
    handle.dispose();
  });

  testWidgets('failed label shows the escaped error inline', (tester) async {
    final scan = fakeScan(status: 'failed', error: 'bad zip\u202E');
    await tester.pumpWidget(host(StatusLabel(scan: scan)));
    expect(find.text('Failed'), findsOneWidget);
    expect(find.text('bad zip\\u202E'), findsOneWidget);
    final reason = tester.widget<Text>(find.text('bad zip\\u202E'));
    expect(reason.style!.color, VsColors.light.criticalText);
  });
}
