import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/explainers.dart';
import '../../core/families.dart';
import '../../core/models.dart';
import '../../core/navigation.dart';
import '../../core/providers.dart';
import '../../core/remediation.dart';
import '../../core/responsive.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_panel.dart';
import '../../core/theme/vs_text.dart';
import '../ai/in_your_project.dart';
import '../results/code_view.dart' show LinkLauncher, openExternalLink;

const String _rulePrefix = 'rule:';

/// A plain-language write-up of one rule family. Known families come from
/// [kExplainers]; an unknown one (`rule:<id>`, or anything else) falls back to
/// the remediation of the finding it was opened from, or says there is no
/// write-up yet. Opened from a finding (or a Home bar's sample), an
/// [InYourProjectPanel] about that finding comes first, for known and unknown
/// families alike. The family comes from the URL, so it is always escaped.
class PatternPage extends ConsumerWidget {
  const PatternPage({
    super.key,
    required this.family,
    this.findingId,
    this.launcher,
  });

  final String family;
  final int? findingId;

  /// Tests inject a launcher; the app uses url_launcher.
  final LinkLauncher? launcher;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final known = kRuleFamilies[family];
    final explainer = kExplainers[family];
    final String title;
    final Widget body;
    if (known != null && explainer != null) {
      title = known.title;
      body = _KnownBody(explainer: explainer);
    } else {
      final raw = family.startsWith(_rulePrefix)
          ? family.substring(_rulePrefix.length)
          : family;
      title = escapeControlChars(raw);
      body = _UnknownBody(findingId: findingId, launcher: launcher);
    }
    final id = findingId;
    final c = VsColors.of(context);
    return Scaffold(
      appBar: AppBar(
        leading: const AppBackButton(fallback: '/'),
        title: Text(
          title,
          maxLines: 2,
          overflow: TextOverflow.ellipsis,
          style: VsText.heading.copyWith(color: c.label),
        ),
      ),
      body: SafeArea(
        child: Align(
          alignment: Alignment.topCenter,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 720),
            child: ListView(
              padding: pagePadding(context),
              children: [
                if (id != null) InYourProjectPanel(findingId: id),
                body,
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _Section extends StatelessWidget {
  const _Section({required this.heading, required this.children});

  final String heading;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: VsPanel(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(heading, style: VsText.heading.copyWith(color: c.label)),
            const SizedBox(height: 8),
            ...children,
          ],
        ),
      ),
    );
  }
}

class _KnownBody extends StatelessWidget {
  const _KnownBody({required this.explainer});

  final PatternExplainer explainer;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    Widget text(String value) =>
        Text(value, style: VsText.body.copyWith(color: c.label));
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _Section(heading: 'What it is', children: [text(explainer.what)]),
        _Section(heading: 'How to spot it', children: [text(explainer.spot)]),
        _Section(heading: 'How to avoid it', children: [text(explainer.avoid)]),
      ],
    );
  }
}

class _UnknownBody extends ConsumerWidget {
  const _UnknownBody({required this.findingId, required this.launcher});

  final int? findingId;
  final LinkLauncher? launcher;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final id = findingId;
    if (id == null) return const _NoWriteUp();
    final async = ref.watch(findingProvider(id));
    final finding = async.value;
    if (finding != null) {
      return _ScannerSays(finding: finding, launcher: launcher);
    }
    if (async.hasError) return const _NoWriteUp();
    return const Padding(
      padding: EdgeInsets.all(24),
      child: Center(child: CircularProgressIndicator()),
    );
  }
}

class _NoWriteUp extends StatelessWidget {
  const _NoWriteUp();

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    return VsPanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'No write-up for this pattern yet.',
            style: VsText.heading.copyWith(color: c.label),
          ),
          const SizedBox(height: 8),
          Text(
            'Open a finding of this kind to see the scanner’s advice.',
            style: VsText.body.copyWith(color: c.secondaryLabel),
          ),
        ],
      ),
    );
  }
}

class _ScannerSays extends StatelessWidget {
  const _ScannerSays({required this.finding, required this.launcher});

  final Finding finding;
  final LinkLauncher? launcher;

  void _open(BuildContext context, Uri link) {
    unawaited(openExternalLink(context, link.toString(), launcher: launcher));
  }

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final parts = splitRemediation(finding.remediation);
    final link = parts.link;
    return _Section(
      heading: 'What the scanner says',
      children: [
        if (parts.why.isNotEmpty)
          Text(parts.why, style: VsText.body.copyWith(color: c.label)),
        if (parts.fix.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(parts.fix, style: VsText.body.copyWith(color: c.label)),
          ),
        if (link != null)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: TextButton(
              onPressed: () => _open(context, link),
              child: const Text('Open scanner documentation'),
            ),
          ),
      ],
    );
  }
}
