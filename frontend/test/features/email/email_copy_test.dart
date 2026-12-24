import 'package:flutter_test/flutter_test.dart';
import 'package:vibescan_frontend/features/email/email_copy.dart';

void main() {
  test('copy is exact', () {
    expect(
      emailCoverageCopy('records_not_provided'),
      'some records were not pasted, so they were not checked',
    );
    expect(
      emailCoverageCopy('dns_incomplete'),
      'some DNS lookups did not finish',
    );
    expect(emailCoverageCopy('no_detector'), isNull);
    expect(
      notCheckedLine(['mx', 'mta_sts', 'tls_rpt', 'bimi']),
      'Not checked: MX, MTA-STS, TLS-RPT, BIMI were not pasted',
    );
    expect(notCheckedLine(['mx']), 'Not checked: MX was not pasted');
    expect(
      dnsIncompleteLine(2),
      'Some DNS lookups did not finish (2 timed out)',
    );
    expect(dnsIncompleteLine(0), 'Some DNS lookups did not finish');
    expect(kNoIssuesChecked, 'No issues in what was checked');
    expect(emailLabel(['a.dev', 'b.dev', 'c.dev']), 'Email · a.dev +2');
    expect(emailLabel(['a.dev']), 'Email · a.dev');
  });

  test('labels of record types, states and sources', () {
    const types = ['spf', 'dmarc', 'dkim', 'mx', 'mta_sts', 'mta_sts_policy'];
    expect(types.map(recordTypeLabel), [
      'SPF',
      'DMARC',
      'DKIM',
      'MX',
      'MTA-STS',
      'MTA-STS policy',
    ]);
    expect(recordTypeLabel('tls_rpt'), 'TLS-RPT');
    expect(recordTypeLabel('bimi'), 'BIMI');
    expect(recordTypeLabel('x\u202e'), r'x\u202E');
    const states = ['found', 'missing', 'not_provided', 'lookup_failed'];
    expect(states.map(recordStateLabel), [
      'Found',
      'Missing',
      'Not checked',
      'Lookup failed',
    ]);
    expect(recordStateLabel('unverified'), 'Unverified');
    expect(recordStateLabel('truncated'), 'Cut off');
    expect(recordStateLabel('refused'), 'Not looked up');
    expect(states.map(previewStateLabel), [
      'Found',
      'Missing',
      'Not pasted',
      'Lookup failed',
    ]);
    expect(previewStateLabel('truncated'), 'Cut off');
    const sources = ['dig', 'nslookup', 'powershell', 'pasted', 'header'];
    expect(sources.map(sourceLabel), [
      'from dig',
      'from nslookup',
      'from PowerShell',
      'pasted',
      'from the message headers',
    ]);
    expect(sourceLabel('declared_absent'), 'you said there is none');
    expect(sourceLabel('live', ms: 23), 'live, 23 ms');
  });

  test('form and card copy is exact', () {
    expect(
      kDomainsHelper,
      'The domain your app sends mail from, e.g. example.com',
    );
    expect(
      kLiveOff,
      'Live lookups are off. Turn on Allow live DNS lookups in Settings to '
      'use them.',
    );
    expect(
      liveOnLine('192.168.1.1'),
      'Looks up SPF, DKIM and DMARC for these domains through your DNS '
      'resolver (192.168.1.1). Up to 120 lookups, logged in the scan.',
    );
    expect(
      kLiveIncludes,
      'Also follows the SPF includes your record names, e.g. _spf.google.com.',
    );
    expect(
      kSelectorsHelper,
      'Find it as s= in the DKIM-Signature header of a message you sent.',
    );
    expect(
      kNothingLookedUp,
      'Nothing was looked up. VibeScan only checks a domain when you start a '
      'check.',
    );
    expect(kDomainsCardTitle, 'Sending domains found in your code');
    expect(helpCommands('shop.dev'), [
      'nslookup -type=txt shop.dev',
      'nslookup -type=txt _dmarc.shop.dev',
      'nslookup -type=txt <selector>._domainkey.shop.dev',
      'nslookup -type=mx shop.dev',
      'dig TXT shop.dev +noall +answer',
      'dig TXT _dmarc.shop.dev +noall +answer',
    ]);
  });

  test('domain problems mirror the server rules', () {
    expect(
      domainProblem('shop.local', live: true),
      'shop.local is a private name, so it cannot be looked up',
    );
    expect(domainProblem('shop.local', live: false), isNull);
    expect(
      domainProblem('192.0.2.1', live: false),
      '192.0.2.1 is an IP address, not a domain',
    );
    expect(
      domainProblem('::1', live: true),
      '::1 is an IP address, not a domain',
    );
    expect(domainProblem(' @Shop.DEV. ', live: true), isNull);
    expect(domainProblem('example.com', live: false), isNull);
    expect(domainProblem('x.home.arpa', live: true), isNotNull);
    expect(domainProblem('mail.example.org', live: true), isNotNull);
    expect(domainProblem('bücher.de', live: true), isNull);
    const invalid = ['localhost', 'a..dev', '-a.dev', 'a.123', 'user@shop.dev'];
    for (final name in [...invalid, 'shop.dev/x', '_spf.shop.dev']) {
      expect(
        domainProblem(name, live: false),
        '$name is not a valid domain name',
      );
    }
    expect(domainProblem('${'a' * 64}.dev', live: false), isNotNull);
    expect(domainProblem('${'x.' * 126}dev', live: false), isNotNull);
  });
}
