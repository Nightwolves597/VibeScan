import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/features/scan_progress/sonar_loader.dart';

void main() {
  test('trail maths', () {
    expect(trailStep(Offset.zero, const Offset(100, 50)), const Offset(12, 6));
    expect(
      clampLoaderCentre(const Offset(2000, -50), const Size(1000, 700)),
      const Offset(940, 60),
    );
    expect(
      clampLoaderCentre(const Offset(500, 9999), const Size(1000, 700)),
      const Offset(500, 608),
    );
    expect(
      clampLoaderCentre(const Offset(5, 5), const Size(80, 80)),
      const Offset(40, 40),
    );
    expect(phaseCaption('extract'), 'Unpacking your project…');
    expect(phaseCaption('bandit'), 'Running Bandit…');
  });

  test('every pipeline phase has a caption and unknown phases are escaped', () {
    expect(phaseCaption('queued'), 'Waiting to start…');
    expect(phaseCaption('inventory'), 'Looking through your files…');
    expect(phaseCaption('semgrep'), 'Running Semgrep…');
    expect(phaseCaption('analyzers'), 'Checking routes and settings…');
    expect(phaseCaption('ai_triage'), 'Double-checking with the local AI…');
    expect(phaseCaption('ai_review'), 'Reviewing with the local AI…');
    expect(phaseCaption('summary'), 'Adding it all up…');
    expect(phaseCaption('done'), 'Done');
    expect(phaseCaption('we\u202Eird'), 'we\\u202Eird');
  });

  test('the loader constants are the specified values', () {
    expect(kLoaderCursorOffset, const Offset(70, 40));
    expect(kLoaderLerp, 0.12);
    expect(kLoaderSize, 120);
    expect(kLoaderCaptionReserve, 32);
  });

  test('analyzers caption', () {
    expect(phaseCaption('analyzers'), 'Checking routes and settings…');
  });
}
