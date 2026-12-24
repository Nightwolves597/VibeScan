import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/models.dart';

void main() {
  test('Finding reads status_changed_at and resolved_at (absent -> null)', () {
    final f = Finding.fromJson({
      'id': 1,
      'status': 'fixed',
      'status_changed_at': '2026-10-29T10:00:00',
      'resolved_at': '2026-10-29T11:00:00Z',
    });
    expect(f.statusChangedAt, DateTime.utc(2026, 10, 29, 10));
    expect(f.resolvedAt, DateTime.utc(2026, 10, 29, 11));
    final bare = Finding.fromJson({'id': 2});
    expect(bare.statusChangedAt, isNull);
    expect(bare.resolvedAt, isNull);
  });

  test('RiskSummary reads by_status (absent -> empty)', () {
    expect(
      RiskSummary.fromJson({
        'by_status': {'open': 2, 'fixed': 1},
      }).byStatus,
      {'open': 2, 'fixed': 1},
    );
    expect(RiskSummary.fromJson(const {}).byStatus, isEmpty);
  });
}
