/// What a scan kind other than code (network, email) gives the shared pages:
/// its New scan form, its progress steps and its results sections (contract
/// "Frontend contract", R81). The kinds live in `registry.dart`.
library;

import 'package:flutter/material.dart';

import '../../core/models.dart';

/// The `/scan/new` query parameters other than `kind` and `project`.
typedef KindQuery = Map<String, String>;

/// A kind's New scan form, given the remaining query parameters.
typedef ScanKindFormBuilder = Widget Function(BuildContext, KindQuery query);

/// The progress steps of a scan of the kind, in order.
typedef StepsFor = List<KindStep> Function(ScanSummary scan);

/// The kind's own sections of its results page.
typedef SectionsFor = List<Widget> Function(BuildContext, ScanSummary scan);

/// A card a kind adds to a code scan's results; null shows nothing.
typedef CodeResultsCard = Widget? Function(BuildContext, ScanSummary scan);

/// One progress step: the `Scan.phase` it stands for and its label.
@immutable
class KindStep {
  const KindStep(this.phase, this.label);

  final String phase;
  final String label;
}

List<Widget> _noSections(BuildContext context, ScanSummary scan) {
  return const <Widget>[];
}

String? _noCoverageCopy(String code) => null;

String? _noStateLine(ScanSummary scan) => null;

/// One scan kind in the registry. A lane replaces its stub with a full kind
/// and sets [enabled].
@immutable
class ScanKindUi {
  const ScanKindUi({
    required this.kind,
    required this.label,
    required this.icon,
    this.enabled = true,
    required this.form,
    required this.steps,
    this.resultsSections = _noSections,
    this.codeResultsCards = const <CodeResultsCard>[],
    this.coverageCopy = _noCoverageCopy,
    this.stateLine = _noStateLine,
  });

  /// The `scans.kind` value.
  final String kind;
  final String label;
  final IconData icon;

  /// False keeps the kind's segment on New scan disabled.
  final bool enabled;
  final ScanKindFormBuilder form;
  final StepsFor steps;
  final SectionsFor resultsSections;

  /// Cards shown on a code scan's results, right after the verdict row.
  final List<CodeResultsCard> codeResultsCards;

  /// The copy for one of the kind's coverage reason codes; null for none.
  final String? Function(String code) coverageCopy;

  /// The verdict reason line of a scan; null keeps the default.
  final String? Function(ScanSummary scan) stateLine;
}
