/// The scan-kind registry (contract R81). A plain mutable map: app code never
/// writes it, widget tests may swap an entry and restore it in `addTearDown`.
/// The foundation owns this file; a lane only replaces its kind's file.
library;

import 'package:flutter/material.dart';

import '../email/email_kind.dart';
import '../network/network_kind.dart';
import 'scan_kind.dart';

final Map<String, ScanKindUi> kScanKinds = <String, ScanKindUi>{
  'network': networkKind,
  'email': emailKind,
};

/// Every kind's code results cards, in registry order.
List<CodeResultsCard> get kCodeResultsCards {
  return <CodeResultsCard>[
    for (final kind in kScanKinds.values) ...kind.codeResultsCards,
  ];
}

/// The icon of [kind]; a code scan (or an unknown kind) shows a zip.
IconData scanKindIcon(String kind) {
  return kScanKinds[kind]?.icon ?? Icons.folder_zip_outlined;
}
