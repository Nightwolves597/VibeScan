import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/status.dart';
import 'package:vibescan_frontend/features/projects/sparkline.dart';

import '../support/fakes.dart';
import '../support/harness.dart';

void main() {
  test('null grades leave gaps; better grades sit higher', () {
    final p = sparklinePoints(const ['D', null, 'B'], const Size(96, 28));
    expect(p[1], isNull);
    expect(p[0]!.dx, lessThan(p[2]!.dx));
    expect(p[2]!.dy, lessThan(p[0]!.dy));
    expect(sparklinePoints(const ['A'], const Size(96, 28)).single!.dx, 48);
  });

  test('points keep a 3 px inset from every edge', () {
    const size = Size(96, 28);
    final p = sparklinePoints(const ['A', 'F'], size);
    expect(p[0]!.dx, 3);
    expect(p[1]!.dx, 93);
    expect(p[0]!.dy, 3);
    expect(p[1]!.dy, 25);
  });

  test('gradeRank orders A to F and ignores anything else', () {
    expect(gradeRank('A'), 4);
    expect(gradeRank('B'), 3);
    expect(gradeRank('C'), 2);
    expect(gradeRank('D'), 1);
    expect(gradeRank('F'), 0);
    expect(gradeRank(null), isNull);
    expect(gradeRank('E'), isNull);
  });

  test('gradeDelta compares the first and last graded scans', () {
    expect(gradeDelta(const ['D', null, 'B']), 2);
    expect(gradeDelta(const [null, 'C']), isNull);
    expect(gradeDelta(const ['B', 'C']), -1);
    expect(gradeDelta(const <String?>[]), isNull);
  });

  test('projectGradeDelta uses first_grade, not the capped grades list', () {
    // More than 8 scans: the capped list starts at B, but first_grade is F.
    final capped = fakeProject(
      grades: List.filled(8, 'B'),
      firstGrade: 'F',
      latestGrade: 'B',
    );
    expect(projectGradeDelta(capped), 3);
    expect(projectGradeDelta(fakeProject(firstGrade: null)), isNull);
    expect(projectGradeDelta(fakeProject(latestGrade: null)), isNull);
  });

  testWidgets('sparkline announces its grades', (tester) async {
    final handle = tester.ensureSemantics();
    await pumpHost(tester, const Sparkline(grades: ['D', null, 'B']));
    expect(find.bySemanticsLabel('Grades: D, not graded, B'), findsOneWidget);
    handle.dispose();
  });
}
