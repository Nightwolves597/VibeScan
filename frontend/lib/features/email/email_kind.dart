/// The email scan kind (contract R81): its New scan form, its waiting steps,
/// its results sections, the sending-domains card on code results, its
/// coverage copy and its verdict line. Replaces the foundation stub.
library;

import 'package:flutter/material.dart';

import '../../core/models.dart';
import '../scan_kinds/scan_kind.dart';
import 'domains_card.dart';
import 'email_copy.dart';
import 'email_form.dart';
import 'email_results.dart';

Widget _emailForm(BuildContext context, KindQuery query) {
  return EmailForm(query: query);
}

/// The waiting steps of an email check (plan decision 17): `dns` only for a
/// live check; `summary` so the shell marks the last phase too.
List<KindStep> emailSteps(ScanSummary scan) {
  final live = scan.target?['mode'] == 'live';
  return <KindStep>[
    const KindStep('parse', 'Reading records'),
    if (live) const KindStep('dns', 'Looking up DNS'),
    const KindStep('evaluate', 'Checking'),
    const KindStep('summary', 'Writing the results'),
    const KindStep('done', 'Done'),
  ];
}

const ScanKindUi emailKind = ScanKindUi(
  kind: 'email',
  label: 'Email',
  icon: Icons.mail_outline,
  enabled: true,
  form: _emailForm,
  steps: emailSteps,
  resultsSections: emailResultsSections,
  codeResultsCards: <CodeResultsCard>[emailDomainsCard],
  coverageCopy: emailCoverageCopy,
  stateLine: emailStateLine,
);
