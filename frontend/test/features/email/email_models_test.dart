import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/features/email/email_models.dart';

import '../../support/fakes.dart';

const Map<String, Object?> _summaryEmail = {
  'mode': 'pasted',
  'domains': [
    {
      'domain': 'shop.dev',
      'org_domain': 'shop.dev',
      'records': [
        {
          'type': 'spf',
          'name': 'shop.dev',
          'state': 'found',
          'source': 'nslookup',
          'raw': 'v=spf1 +all\u202e',
          'facts': {'lookups': 0, 'lookups_exact': true, 'all': '+all'},
          'terms': [
            {
              'text': '+all',
              'meaning': 'Any server',
              'lookups': null,
              'rule': 'spf.all_pass',
            },
          ],
          'finding_ids': [41],
        },
        {
          'type': 'dkim',
          'selector': 's1',
          'state': 7,
          'terms': 'x',
          'finding_ids': ['a', 2],
        },
      ],
      'not_checked': ['dmarc'],
      'selectors_tried': 0,
      'selectors_note': null,
      'message': {
        'from': 'shop.dev',
        'results': [
          {'method': 'dmarc', 'result': 'fail'},
          'junk',
        ],
      },
    },
    'junk',
  ],
  'dns': {
    'resolvers': ['192.168.1.1'],
    'queries': 23,
    'capped': false,
    'wall_s': 1.9,
  },
};

const Map<String, Object?> _harvestSummary = {
  'email_domains': [
    {
      'domain': 'shop.dev',
      'registrable': 'shop.dev',
      'confidence': 'high',
      'evidence': [
        {'file': '.env.example', 'line': 1, 'kind': 'key', 'key': 'MAIL_FROM'},
      ],
      'count': 3,
      'providers': ['sendgrid'],
    },
  ],
};

const Map<String, Object?> _preview = {
  'domains': [
    {
      'domain': 'shop.dev',
      'records': [
        {
          'type': 'spf',
          'name': 'shop.dev',
          'state': 'found',
          'source': 'dig',
          'selector': null,
          'raw_preview': 'v=spf1 -all',
        },
      ],
      'not_provided': ['dkim', 'bimi'],
      'selectors_from_headers': ['s1'],
    },
  ],
  'unattributed': 0,
  'unrecognised_lines': 3,
  'warnings': ['x'],
};

const Map<String, Object?> _check = {
  'domain': 'shop.dev',
  'scan_id': 's1',
  'status': 'done',
  'mode': 'pasted',
  'finished_at': '2026-11-03T10:00:00',
  'grade': 'B',
  'coverage': 'partial',
  'counts': {'critical': 1, 'high': 0, 'medium': 0, 'low': 0, 'info': 0},
};

void main() {
  test('summary.email parses the spec shape and survives junk', () {
    final block = EmailBlock.tryParse(_summaryEmail)!;
    final domain = block.domains.single;
    final rec = domain.records.first;
    expect((rec.type, rec.terms.single.rule), ('spf', 'spf.all_pass'));
    expect(rec.findingIds, [41]);
    expect(rec.raw.contains('\u202e'), isFalse);
    expect(rec.raw, r'v=spf1 +all\u202E');
    expect(rec.facts['all'], '+all');
    expect(rec.terms.single.lookups, isNull);
    final odd = domain.records.last;
    expect((odd.state, odd.selector), ('7', 's1'));
    expect(odd.terms, isEmpty);
    expect(odd.findingIds, [2]);
    expect(domain.orgDomain, 'shop.dev');
    expect(domain.notChecked, ['dmarc']);
    expect(domain.message!.results.single, (method: 'dmarc', result: 'fail'));
    expect((block.dns!.queries, block.dns!.wallS), (23, 1.9));
    expect(EmailBlock.tryParse('junk'), isNull);
    expect(EmailBlock.tryParse({'domains': 'x'})!.domains, isEmpty);
    expect(EmailBlock.tryParse(<String, Object?>{})!.dns, isNull);
  });

  test('harvested domains are null without the key and parsed with it', () {
    expect(harvestedDomains(fakeScan(summary: fakeSummary())), isNull);
    final odd = RiskSummary.fromJson({'email_domains': 'x'});
    expect(harvestedDomains(fakeScan(summary: odd)), isNull);
    final scan = fakeScan(summary: RiskSummary.fromJson(_harvestSummary));
    final found = harvestedDomains(scan)!.single;
    expect(found.evidence.single.key, 'MAIL_FROM');
    expect(found.count, 3);
    expect(found.providers, ['sendgrid']);
    final none = RiskSummary.fromJson({'email_domains': <Object?>[]});
    expect(harvestedDomains(fakeScan(summary: none)), isEmpty);
  });

  test('preview, status, checks and DNS rows parse leniently', () {
    final preview = EmailPreview.fromJson(_preview);
    final domain = preview.domains.single;
    expect(domain.records.single.rawPreview, 'v=spf1 -all');
    expect(domain.notProvided, ['dkim', 'bimi']);
    expect(preview.unrecognisedLines, 3);
    final status = EmailStatus.fromJson({'limits': 'x'});
    expect(status.liveAllowed, isFalse);
    expect(status.resolvers, isEmpty);
    expect(status.limits.maxQueries, 120);
    expect(status.limits.maxPasteChars, 65536);
    final check = EmailCheck.fromJson(_check);
    expect(check.finishedAt, DateTime.utc(2026, 11, 3, 10));
    expect((check.grade, check.coverage), ('B', 'partial'));
    expect(check.counts['critical'], 1);
    final row = DnsQueryRow.fromJson({'qname': 'shop.dev', 'answers': '2'});
    expect((row.qname, row.answers, row.ms), ('shop.dev', 2, 0));
  });

  test('the target draft sends pasted fields only in pasted mode', () {
    const pasted = EmailTargetDraft(
      domains: ['shop.dev'],
      mode: 'pasted',
      pasted: 'v=spf1 -all',
      declaredAbsent: {
        'shop.dev': ['dmarc'],
      },
      selectors: ['s1'],
      sourceScanId: 'c1',
    );
    expect(pasted.toJson(), {
      'domains': ['shop.dev'],
      'mode': 'pasted',
      'pasted': 'v=spf1 -all',
      'declared_absent': {
        'shop.dev': ['dmarc'],
      },
      'selectors': ['s1'],
      'source_scan_id': 'c1',
    });
  });
}
