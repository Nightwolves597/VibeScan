import '../../core/models.dart';

/// What the waiting screen says under the loader for a scan that is queued
/// behind another job, or `null` when the usual phase caption applies.
String? waitingCaption(ScanSummary scan) {
  final waiting = scan.waitingFor;
  if (scan.status != 'queued' || waiting == null) return null;
  final raw = waiting.displayName;
  final name = (raw == null || raw.isEmpty)
      ? 'another scan'
      : escapeControlChars(raw);
  return switch (waiting.kind) {
    'ai_run' => 'Waiting for the local AI on $name…',
    'scan' => 'Waiting for $name to finish…',
    'ai_calibrate' => 'Waiting for the AI speed test to finish…',
    _ => null,
  };
}
