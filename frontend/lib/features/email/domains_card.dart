/// The sending-domains card on a code scan's results (M6 spec §11.2): the
/// domains the harvesting step found in the code, where each was seen, the
/// mail provider it sends through and the last email check of it, with a
/// button that opens the email form prefilled. Nothing on this card sends a
/// lookup: the only request is `GET /api/email/checks` to the local server.
library;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/theme/vs_colors.dart';
import '../../core/theme/vs_shapes.dart';
import 'email_api.dart';
import 'email_copy.dart';
import 'email_models.dart';

/// At most this many domains are listed.
const int kMaxDomainRows = 10;

/// Text buttons at least 44 px tall.
final _tall = TextButton.styleFrom(minimumSize: const Size(44, 44));

/// The newest email check of each domain in the key (the domains joined by
/// `,`); domains never checked are left out.
final emailChecksProvider = FutureProvider.autoDispose.family(_emailChecks);

Future<List<EmailCheck>> _emailChecks(Ref ref, String key) {
  final domains = key.split(',').where((d) => d.isNotEmpty).toList();
  return ref.watch(apiClientProvider).emailChecks(domains);
}

const List<String> _months = <String>[
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

/// "3 Nov", in local time.
String shortDate(DateTime t) {
  final local = t.toLocal();
  return '${local.day} ${_months[local.month - 1]}';
}

/// The name of a mail provider id; an unknown id is shown as it is.
String _providerName(String id) => switch (id) {
  'sendgrid' => 'SendGrid',
  'mailgun' => 'Mailgun',
  'google' => 'Google',
  'microsoft' => 'Microsoft 365',
  'ses' => 'Amazon SES',
  'postmark' => 'Postmark',
  'resend' => 'Resend',
  'zoho' => 'Zoho',
  'mandrill' => 'Mailchimp Transactional',
  _ => escapeControlChars(id),
};

/// "found in .env.example:12 (MAIL_FROM) (+2 more)"; null without evidence.
String? _foundLine(HarvestedDomain domain) {
  if (domain.evidence.isEmpty) return null;
  final first = domain.evidence.first;
  final key = first.key;
  final named = key == null || key.isEmpty ? '' : ' ($key)';
  final more = domain.count > 1 ? ' (+${domain.count - 1} more)' : '';
  return 'found in ${first.file}:${first.line}$named$more';
}

/// "sends via SendGrid"; null when no provider was recognised.
String? _providersLine(HarvestedDomain domain) {
  if (domain.providers.isEmpty) return null;
  return 'sends via ${domain.providers.map(_providerName).join(', ')}';
}

const String _notEverything = ' (not everything was checked)';

/// "Last checked 3 Nov: grade B (not everything was checked)"; null for a
/// check that has not finished. A partial check still has its computed
/// grade; only the copy changes (R102).
String? _lastCheckedLine(EmailCheck check) {
  final finished = check.finishedAt;
  if (finished == null) return null;
  final grade = check.grade ?? '–';
  final partial = check.coverage == 'partial' ? _notEverything : '';
  return 'Last checked ${shortDate(finished)}: grade $grade$partial';
}

/// The email form prefilled with [domain] and the code scan it came from.
String _checkLocation(String domain, String scanId) {
  final name = Uri.encodeComponent(domain);
  final from = Uri.encodeComponent(scanId);
  return '/scan/new?kind=email&domains=$name&from=$from';
}

/// The card for a code scan's results (`CodeResultsCard`): null unless
/// [scan] is a code scan whose summary lists at least one sending domain.
Widget? emailDomainsCard(BuildContext context, ScanSummary scan) {
  if (!scan.isCode) return null;
  final domains = harvestedDomains(scan);
  if (domains == null || domains.isEmpty) return null;
  return DomainsCard(scan: scan, domains: domains);
}

class DomainsCard extends ConsumerWidget {
  const DomainsCard({super.key, required this.scan, required this.domains});

  final ScanSummary scan;
  final List<HarvestedDomain> domains;

  /// The finished check of [domain] in [checks], if any.
  EmailCheck? _checkOf(List<EmailCheck> checks, String domain) {
    final lower = domain.toLowerCase();
    for (final check in checks) {
      if (check.domain.toLowerCase() == lower && check.finishedAt != null) {
        return check;
      }
    }
    return null;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = Theme.of(context);
    final shown = domains.take(kMaxDomainRows).toList(growable: false);
    final key = shown.map((d) => d.domain).join(',');
    // While loading, or when the request failed, the rows have no check.
    final loaded = ref.watch(emailChecksProvider(key));
    final checks = loaded.value ?? const <EmailCheck>[];
    return Padding(
      padding: const EdgeInsets.only(top: 16),
      child: Card(
        key: const Key('email-domains-card'),
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(kDomainsCardTitle, style: theme.textTheme.titleMedium),
              const SizedBox(height: 4),
              for (final domain in shown)
                _DomainRow(
                  scanId: scan.id,
                  domain: domain,
                  check: _checkOf(checks, domain.domain),
                ),
              const SizedBox(height: 8),
              Text(kNothingLookedUp, style: theme.textTheme.bodySmall),
            ],
          ),
        ),
      ),
    );
  }
}

class _DomainRow extends StatelessWidget {
  const _DomainRow({
    required this.scanId,
    required this.domain,
    required this.check,
  });

  final String scanId;
  final HarvestedDomain domain;

  /// The domain's last finished email check; null when it has none.
  final EmailCheck? check;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final name = domain.domain;
    final found = _foundLine(domain);
    final providers = _providersLine(domain);
    final last = check;
    final lastLine = last == null ? null : _lastCheckedLine(last);
    final label = last == null ? 'Check email authentication' : 'Check again';
    final small = theme.textTheme.bodySmall;
    return Padding(
      key: Key('email-domain-row-$name'),
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(name, style: theme.textTheme.titleSmall),
              _ConfidenceChip(confidence: domain.confidence),
            ],
          ),
          if (found != null) Text(found, style: small),
          if (providers != null) Text(providers, style: small),
          if (lastLine != null) Text(lastLine),
          TextButton(
            key: Key('email-check-$name'),
            style: _tall,
            onPressed: () => context.go(_checkLocation(name, scanId)),
            child: Text(label),
          ),
        ],
      ),
    );
  }
}

IconData _confidenceIcon(String confidence) => switch (confidence) {
  'high' => Icons.verified_outlined,
  'medium' => Icons.adjust,
  _ => Icons.help_outline,
};

/// How sure the harvest is that the domain sends mail, as an icon and a
/// word ("high confidence"), never colour alone.
class _ConfidenceChip extends StatelessWidget {
  const _ConfidenceChip({required this.confidence});

  final String confidence;

  @override
  Widget build(BuildContext context) {
    final c = VsColors.of(context);
    final word = escapeControlChars(confidence);
    final icon = _confidenceIcon(confidence);
    return DecoratedBox(
      decoration: BoxDecoration(
        border: Border.all(color: c.separator),
        borderRadius: BorderRadius.circular(VsShapes.pillRadius),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 16, color: c.secondaryLabel),
            const SizedBox(width: 4),
            Text('$word confidence'),
          ],
        ),
      ),
    );
  }
}
