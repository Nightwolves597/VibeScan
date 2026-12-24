import 'package:flutter/material.dart';
import 'package:vibescan_frontend/core/models.dart' show ScanSummary;
import 'package:vibescan_frontend/features/scan_kinds/scan_kind.dart';

/// A stand-in for a registry kind (R90: tests install their own kinds and
/// restore the entry in `addTearDown`): its form shows `form:<kind>` and the
/// query it was given.
ScanKindUi testKind(
  String kind, {
  bool enabled = true,
  List<KindStep> steps = const <KindStep>[],
  SectionsFor? sections,
  String? Function(ScanSummary scan)? stateLine,
}) {
  return ScanKindUi(
    kind: kind,
    label: kind == 'network' ? 'Network' : 'Email',
    icon: Icons.science_outlined,
    enabled: enabled,
    form: (context, query) => Text(
      'form:$kind ${query.entries.map((e) => '${e.key}=${e.value}').join('&')}',
      key: Key('test-$kind-form'),
    ),
    steps: (_) => steps,
    resultsSections: sections ?? ((_, _) => const <Widget>[]),
    stateLine: stateLine ?? ((_) => null),
  );
}
