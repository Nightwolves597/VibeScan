"""Rule table, exact remediation text and finding drafts of the email module (spec §8).

`RULES` holds the 53 rows of spec §8.3 in table order, each with its §8.4 remediation text
copied verbatim (a golden test compares both with the spec). The first paragraph of a
remediation is the Why, the rest the Fix, and an optional last line `See: <URL>` the link
(`core/remediation.dart` `splitRemediation`). `to_draft` turns one check-module `Issue` into
the `FindingDraft` that `store.persist_subject_drafts` writes, keyed by `evidence["subject"]`.
"""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass

from app.email.model import PARAM_MAX, SNIPPET_MAX, Issue, Source, clean_text
from app.findings.categories import CATEGORY_META, Category
from app.findings.schema import FindingDraft

RULE_PREFIX = "vibescan.email."
SOURCE_TOOL = "email"
CATEGORY = "email_auth"

PLACEHOLDERS = frozenset(
    {"domain", "name", "value", "selector", "bits", "count", "target", "method", "result", "policy"}
)
SEE_ALLOWLIST = ("https://www.rfc-editor.org/", "https://datatracker.ietf.org/")

# Evidence from these sources is weaker than a record read whole: a domain the user only
# declared has no record, a header shows one message, PowerShell output may be cut.
LOWERED_SOURCES: frozenset[str] = frozenset({"declared_absent", "header", "powershell"})
_LOWER = {"high": "medium", "medium": "low", "low": "low"}

SUBJECT_MAX = 300
_SUBJECT_HASH = 16


@dataclass(frozen=True)
class Rule:
    """One §8.3 row: short id, severity, default confidence, CWE, title and remediation."""

    id: str
    severity: str
    confidence: str
    cwe: str
    title: str
    remediation: str


_TABLE: tuple[Rule, ...] = (
    # SPF (RFC 7208)
    Rule(
        "spf.missing",
        "high",
        "high",
        "CWE-290",
        "{domain} has no SPF record",
        """\
Without an SPF record, receiving mail servers cannot tell which servers are allowed to send mail as {domain}, so mail forged in your name is not stopped by SPF.

Publish one TXT record at {domain} that lists every service that sends your mail and ends in -all, for example: v=spf1 include:_spf.google.com -all (use the include your mail provider documents). Then run this check again.
See: https://www.rfc-editor.org/rfc/rfc7208#section-3""",  # noqa: E501
    ),
    Rule(
        "spf.multiple",
        "high",
        "high",
        "CWE-290",
        "{domain} has more than one SPF record",
        """\
{domain} publishes {count} TXT records starting with v=spf1. Receivers treat that as a permanent error, so SPF protects nothing.

Merge them into a single record: keep one v=spf1, combine all include:, ip4: and ip6: terms, and end with one -all. Delete the other SPF records at your DNS host.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.5""",  # noqa: E501
    ),
    Rule(
        "spf.syntax",
        "high",
        "high",
        "CWE-290",
        "SPF record of {domain} has errors",
        """\
The SPF record of {domain} contains terms receivers cannot parse ({value}). A syntax error makes the whole record fail, so SPF protects nothing.

Fix or remove the listed terms. Valid terms are include:, a, mx, ip4:, ip6:, exists:, redirect= and a final -all or ~all, separated by single spaces.
See: https://www.rfc-editor.org/rfc/rfc7208#section-12""",  # noqa: E501
    ),
    Rule(
        "spf.all_pass",
        "critical",
        "high",
        "CWE-290",
        "SPF lets any server send mail as {domain}",
        """\
The SPF record of {domain} ends in +all, which tells every mail server on the internet that it may send mail as {domain}. Anyone can forge your address and pass SPF.

Replace +all with -all (or ~all while you confirm that every service sending for you is listed), for example: v=spf1 include:_spf.google.com -all. Publish the change, then run this check again.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.1""",  # noqa: E501
    ),
    Rule(
        "spf.all_neutral",
        "high",
        "high",
        "CWE-290",
        "SPF of {domain} ends in ?all (no protection)",
        """\
The SPF record of {domain} ends in ?all, which tells receivers to treat mail from any other server as neutral: forged mail is neither rejected nor marked.

Replace ?all with -all (or ~all while you test), after checking that every service sending for you is listed.
See: https://www.rfc-editor.org/rfc/rfc7208#section-8.2""",  # noqa: E501
    ),
    Rule(
        "spf.no_all",
        "high",
        "high",
        "CWE-290",
        'SPF of {domain} has no "all" rule',
        """\
The SPF record of {domain} has no all term and no redirect=, so mail from servers not listed gets a neutral result, the same as ?all. Forged mail is not stopped.

Add -all at the end of the record (or ~all while you test), for example: {value} -all.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.7""",  # noqa: E501
    ),
    Rule(
        "spf.all_softfail",
        "low",
        "high",
        "CWE-290",
        "SPF of {domain} ends in ~all (soft fail)",
        """\
The SPF record of {domain} ends in ~all (soft fail): mail from other servers is marked suspicious but is usually still delivered. Combined with a DMARC policy of quarantine or reject this is acceptable; on its own it is weak.

When you are sure every sending service is listed, change ~all to -all, and make sure DMARC is set to p=quarantine or p=reject.
See: https://www.rfc-editor.org/rfc/rfc7208#section-8.5""",  # noqa: E501
    ),
    Rule(
        "spf.ptr",
        "medium",
        "high",
        "CWE-290",
        "SPF of {domain} uses the deprecated ptr mechanism",
        """\
The SPF record of {domain} uses ptr, which RFC 7208 says should not be used: it is slow, unreliable and some receivers ignore or penalise it.

Replace ptr with the ip4:/ip6: ranges or include: of the servers that really send your mail.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.5""",  # noqa: E501
    ),
    Rule(
        "spf.too_many_lookups",
        "high",
        "high",
        "CWE-290",
        "SPF of {domain} needs {count} DNS lookups (limit 10)",
        """\
Checking the SPF record of {domain} needs {count} DNS lookups (include, a, mx, ptr, exists and redirect across all nested includes). Receivers stop at 10 and return a permanent error, so SPF fails for all your mail.

Remove includes of services you no longer use, replace a and mx with ip4:/ip6: ranges where you can, or ask your provider for a flatter include. Aim for 8 lookups or fewer.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4""",  # noqa: E501
    ),
    Rule(
        "spf.lookups_near_limit",
        "low",
        "high",
        "CWE-290",
        "SPF of {domain} is close to the 10-lookup limit ({count})",
        """\
Checking the SPF record of {domain} needs {count} DNS lookups; the limit is 10. One more include from a provider (or a provider changing theirs) breaks SPF for all your mail.

Remove includes you no longer use, or replace a and mx with ip4:/ip6: ranges, to leave some headroom.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4""",  # noqa: E501
    ),
    Rule(
        "spf.void_lookups",
        "medium",
        "high",
        "CWE-290",
        "SPF of {domain} points at {count} names that do not exist",
        """\
The SPF record of {domain} points at {count} names that do not exist ({value}). Receivers allow at most two such void lookups before returning a permanent error.

Remove the include:, a or mx terms that point at names which no longer exist.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4""",  # noqa: E501
    ),
    Rule(
        "spf.wide_network",
        "medium",
        "high",
        "CWE-290",
        "SPF of {domain} allows very large IP ranges",
        """\
The SPF record of {domain} authorises very large IP ranges ({value}). Anyone who can send mail from any address in those ranges (for example other customers of the same hosting provider) passes SPF as {domain}.

List only the addresses of your own mail servers, or use your provider's include: instead of a whole network range.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.6""",  # noqa: E501
    ),
    Rule(
        "spf.too_long",
        "medium",
        "high",
        "CWE-290",
        "SPF record of {domain} is {count} bytes long",
        """\
The SPF record of {domain} is {count} bytes long. Records over 512 bytes can make DNS answers too large for some resolvers, and some receivers then treat SPF as failed.

Shorten the record: remove unused includes and merge ip4:/ip6: ranges, or move groups of terms into a separate include you control.
See: https://www.rfc-editor.org/rfc/rfc7208#section-3.4""",  # noqa: E501
    ),
    Rule(
        "spf.include_loop",
        "high",
        "high",
        "CWE-290",
        "SPF of {domain} includes itself in a loop",
        """\
The SPF record of {domain} includes {target}, which leads back to a record already being checked. Receivers stop with a permanent error, so SPF fails for your mail.

Remove the include that points back to {target}.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.2""",  # noqa: E501
    ),
    Rule(
        "spf.include_missing",
        "high",
        "high",
        "CWE-290",
        "SPF of {domain} includes {target}, which has no SPF record",
        """\
The SPF record of {domain} includes {target}, but {target} has no SPF record. Receivers treat this as a permanent error, so SPF fails for all your mail.

Remove include:{target}, or replace it with the include your mail provider currently documents.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.2""",  # noqa: E501
    ),
    Rule(
        "spf.include_unverified",
        "info",
        "low",
        "CWE-290",
        "SPF include {target} was not checked",
        """\
The SPF record of {domain} includes {target}, which VibeScan did not check ({value}). The lookup count and the final result are therefore incomplete; this is not a pass.

Paste the TXT record of {target} too (nslookup -type=txt {target}), or run a live lookup if you have turned it on in Settings.""",  # noqa: E501
    ),
    Rule(
        "spf.macros",
        "info",
        "medium",
        "CWE-290",
        "SPF of {domain} uses macros VibeScan cannot expand",
        """\
The SPF record of {domain} uses macros ({value}). Their result depends on each message, so VibeScan cannot evaluate them; the terms were counted as one lookup each.

If you did not add these on purpose, replace them with plain include: or ip4:/ip6: terms.
See: https://www.rfc-editor.org/rfc/rfc7208#section-7""",  # noqa: E501
    ),
    Rule(
        "spf.redirect_ignored",
        "low",
        "high",
        "CWE-290",
        "SPF redirect of {domain} is ignored",
        """\
The SPF record of {domain} has both an all term and redirect={target}. When all is present the redirect is ignored, which is usually not what was intended.

Keep either the all term or the redirect, not both.
See: https://www.rfc-editor.org/rfc/rfc7208#section-6.1""",  # noqa: E501
    ),
    Rule(
        "spf.after_all",
        "info",
        "high",
        "CWE-290",
        'SPF of {domain} has terms after "all" that never apply',
        """\
The SPF record of {domain} has terms after all ({value}). Receivers stop at all, so these terms never apply.

Move the listed terms before all, or remove them.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.1""",  # noqa: E501
    ),
    # DMARC (RFC 7489)
    Rule(
        "dmarc.missing",
        "high",
        "high",
        "CWE-290",
        "{domain} has no DMARC record",
        """\
{domain} has no DMARC record at _dmarc.{domain}. Without DMARC, receivers have no instruction to reject mail that fails SPF and DKIM, and you get no reports about who sends mail in your name.

Publish a TXT record at _dmarc.{domain}. Start with monitoring: v=DMARC1; p=none; rua=mailto:dmarc@{domain}. Read the reports for two to four weeks, then move to p=quarantine and finally p=reject.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3""",  # noqa: E501
    ),
    Rule(
        "dmarc.malformed",
        "high",
        "high",
        "CWE-290",
        "DMARC record of {domain} is invalid",
        """\
The DMARC record of {domain} is invalid ({value}). Receivers ignore an invalid record, so {domain} has no DMARC protection.

Rewrite the record so it starts with v=DMARC1, has exactly one p= (none, quarantine or reject), no repeated tags, and rua=/ruf= addresses starting with mailto:, for example: v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.4""",  # noqa: E501
    ),
    Rule(
        "dmarc.multiple",
        "high",
        "high",
        "CWE-290",
        "{domain} has more than one DMARC record",
        """\
{domain} publishes {count} DMARC records at _dmarc.{domain}. Receivers then apply no DMARC policy at all.

Keep a single TXT record starting with v=DMARC1 at _dmarc.{domain} and delete the others.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3""",  # noqa: E501
    ),
    Rule(
        "dmarc.p_none",
        "medium",
        "high",
        "CWE-290",
        "DMARC of {domain} only monitors (p=none)",
        """\
The DMARC policy of {domain} is p=none: receivers only report failures and still deliver forged mail. This is the right first step, but it does not protect anyone.

After reading the aggregate reports and fixing your legitimate senders, change the record to p=quarantine, then to p=reject, for example: v=DMARC1; p=reject; rua=mailto:dmarc@{domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3""",  # noqa: E501
    ),
    Rule(
        "dmarc.p_quarantine",
        "info",
        "high",
        "CWE-290",
        "DMARC of {domain} quarantines instead of rejecting",
        """\
The DMARC policy of {domain} is p=quarantine: forged mail goes to spam rather than being refused. That protects users well; p=reject is stronger.

When your reports show that legitimate mail passes, change p=quarantine to p=reject.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3""",  # noqa: E501
    ),
    Rule(
        "dmarc.sp_none",
        "medium",
        "high",
        "CWE-290",
        "DMARC of {domain} does not protect subdomains (sp=none)",
        """\
The DMARC record of {domain} sets sp=none, so mail forged from any subdomain (for example billing.{domain}) is still delivered even though {domain} itself is protected.

Remove sp=none (subdomains then inherit p=) or set sp=reject.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3""",  # noqa: E501
    ),
    Rule(
        "dmarc.pct_partial",
        "medium",
        "high",
        "CWE-290",
        "DMARC of {domain} applies to only {count}% of failing mail",
        """\
The DMARC record of {domain} has pct={count}, so the policy applies to only {count}% of failing mail; the rest is treated as p=none.

When you are ready, remove pct= (the default is 100) or set pct=100.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3""",  # noqa: E501
    ),
    Rule(
        "dmarc.no_rua",
        "low",
        "high",
        "CWE-290",
        "DMARC of {domain} sends no reports (no rua)",
        """\
The DMARC record of {domain} has no rua= address, so you receive no aggregate reports and cannot see who sends mail in your name or whether your own mail passes.

Add a reporting address, for example: rua=mailto:dmarc@{domain}. A free DMARC report service can read the reports for you.
See: https://www.rfc-editor.org/rfc/rfc7489#section-7.2""",  # noqa: E501
    ),
    Rule(
        "dmarc.alignment_invalid",
        "low",
        "high",
        "CWE-290",
        "DMARC of {domain} has an invalid alignment setting",
        """\
The DMARC record of {domain} has {value}; the only valid values for adkim and aspf are r (relaxed) and s (strict). Receivers fall back to relaxed or may reject the record.

Set adkim=r and aspf=r (or s for strict), or remove the tags to use the relaxed default.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3""",  # noqa: E501
    ),
    Rule(
        "dmarc.rua_unauthorised",
        "low",
        "high",
        "CWE-290",
        "DMARC reports for {domain} may be refused by {target}",
        """\
The DMARC record of {domain} sends reports to {target}, but {target} does not publish {domain}._report._dmarc.{target}. Receivers must not send reports to an address that has not agreed to receive them, so you may get none.

Ask the report service to publish that authorisation record, or send reports to an address at {domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-7.1""",  # noqa: E501
    ),
    Rule(
        "dmarc.inherited",
        "info",
        "high",
        "CWE-290",
        "{domain} uses the DMARC policy of {target}",
        """\
{domain} has no DMARC record of its own; receivers use the policy of {target} ({policy}).

Nothing to fix if that policy is what you want for {domain}. To set a different policy, publish a record at _dmarc.{domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3""",  # noqa: E501
    ),
    # DKIM (RFC 6376, RFC 8301)
    Rule(
        "dkim.none_found",
        "medium",
        "low",
        "CWE-290",
        "No DKIM key found for {domain}",
        """\
No DKIM key was found for {domain} under the {count} selectors that were tried. Either mail from {domain} is not DKIM-signed (so DMARC can rely only on SPF), or your provider uses a selector VibeScan cannot guess (Amazon SES and Postmark use random selectors).

Turn on DKIM signing in your mail provider's settings and publish the TXT record it gives you. If DKIM is already on, find the selector (s= in the DKIM-Signature header of a message you sent) and run this check again with that selector.
See: https://www.rfc-editor.org/rfc/rfc6376#section-3.6.2.1""",  # noqa: E501
    ),
    Rule(
        "dkim.revoked",
        "high",
        "high",
        "CWE-290",
        "DKIM selector {selector} of {domain} is revoked",
        """\
The DKIM record {selector}._domainkey.{domain} has an empty p=, which means the key was revoked, and no other working key was found. Mail signed with this selector fails DKIM.

If you still send with this selector, publish its current public key (your provider shows it). If you moved to another selector, check that one instead.
See: https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1""",  # noqa: E501
    ),
    Rule(
        "dkim.revoked_rotated",
        "info",
        "high",
        "CWE-290",
        "Old DKIM selector {selector} of {domain} is revoked",
        """\
The old DKIM selector {selector} of {domain} has been revoked (empty p=), and another selector has a working key. This is normal key rotation.

Nothing to fix. You may delete the revoked record once no mail signed with it is in transit.""",  # noqa: E501
    ),
    Rule(
        "dkim.key_weak",
        "critical",
        "high",
        "CWE-326",
        "DKIM key {selector} of {domain} is only {bits} bits",
        """\
The DKIM key {selector}._domainkey.{domain} is only {bits} bits. Keys this short can be factored, which would let an attacker sign mail as {domain} that passes DKIM, and many receivers ignore them.

Generate a new 2048-bit key in your mail provider (or ed25519 alongside RSA), publish it under a new selector, switch signing to it, then revoke this one by setting p= to empty.
See: https://www.rfc-editor.org/rfc/rfc8301#section-3.2""",  # noqa: E501
    ),
    Rule(
        "dkim.key_1024",
        "medium",
        "high",
        "CWE-326",
        "DKIM key {selector} of {domain} is 1024 bits",
        """\
The DKIM key {selector}._domainkey.{domain} is 1024 bits, the minimum RFC 8301 allows. It is considered weak today and some providers already prefer 2048.

When convenient, rotate to a 2048-bit key under a new selector and revoke this one.
See: https://www.rfc-editor.org/rfc/rfc8301#section-3.2""",  # noqa: E501
    ),
    Rule(
        "dkim.testing",
        "medium",
        "high",
        "CWE-290",
        "DKIM key {selector} of {domain} is in testing mode",
        """\
The DKIM record {selector}._domainkey.{domain} has t=y (testing). Receivers may treat failed and passed signatures the same, so DKIM gives little protection.

Remove t=y from the record once signing works.
See: https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1""",  # noqa: E501
    ),
    Rule(
        "dkim.malformed",
        "medium",
        "high",
        "CWE-290",
        "DKIM record {selector} of {domain} cannot be read",
        """\
The DKIM record {selector}._domainkey.{domain} cannot be read ({value}). Receivers cannot verify signatures made with this selector, so DKIM fails for that mail.

Copy the record again exactly as your mail provider shows it (one TXT value starting with v=DKIM1; k=rsa; p=…) and publish it in full; long keys are often cut off when pasted into a DNS panel.
See: https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1""",  # noqa: E501
    ),
    Rule(
        "dkim.sha1_only",
        "medium",
        "high",
        "CWE-328",
        "DKIM key {selector} of {domain} allows only SHA-1",
        """\
The DKIM record {selector}._domainkey.{domain} has h=sha1, allowing only SHA-1 signatures. RFC 8301 forbids SHA-1 for DKIM and receivers treat such signatures as failed.

Remove h= from the record (or set h=sha256) and make sure your provider signs with rsa-sha256.
See: https://www.rfc-editor.org/rfc/rfc8301#section-3.1""",  # noqa: E501
    ),
    # MX (RFC 7505)
    Rule(
        "mx.null",
        "info",
        "high",
        "CWE-290",
        "{domain} says it receives no mail (null MX)",
        """\
{domain} publishes a null MX (0 .), which says it accepts no mail. That is correct for a domain that only sends, or sends nothing.

Nothing to fix if {domain} should receive no mail. If it sends no mail either, also publish v=spf1 -all and v=DMARC1; p=reject so nobody can send in its name.
See: https://www.rfc-editor.org/rfc/rfc7505""",  # noqa: E501
    ),
    Rule(
        "mx.null_spf_open",
        "low",
        "high",
        "CWE-290",
        "{domain} receives no mail but its SPF still allows senders",
        """\
{domain} says it receives no mail (null MX), but its SPF record still authorises senders ({value}). If {domain} really sends no mail, those senders can be abused to send mail in its name.

If {domain} sends no mail, replace its SPF record with v=spf1 -all and set DMARC to p=reject.
See: https://www.rfc-editor.org/rfc/rfc7505#section-4""",  # noqa: E501
    ),
    Rule(
        "mx.missing",
        "info",
        "high",
        "CWE-290",
        "{domain} has no MX record",
        """\
{domain} has no MX record, so mail sent to addresses at {domain} (including replies and bounces) cannot be delivered.

If {domain} should receive mail, publish the MX records your provider gives you. If it should not, publish a null MX (0 .).
See: https://www.rfc-editor.org/rfc/rfc7505""",  # noqa: E501
    ),
    # MTA-STS (RFC 8461)
    Rule(
        "mta_sts.missing",
        "info",
        "high",
        "CWE-319",
        "{domain} has no MTA-STS record",
        """\
{domain} receives mail but has no MTA-STS record, so other servers may deliver mail to it without encryption if an attacker on the path strips STARTTLS.

Optional hardening: publish _mta-sts.{domain} TXT v=STSv1; id=<date> and host a policy file at https://mta-sts.{domain}/.well-known/mta-sts.txt (your mail provider documents both). Start with mode: testing.
See: https://www.rfc-editor.org/rfc/rfc8461""",  # noqa: E501
    ),
    Rule(
        "mta_sts.malformed",
        "low",
        "high",
        "CWE-319",
        "MTA-STS record of {domain} is invalid",
        """\
The MTA-STS record of {domain} is invalid ({value}), so senders ignore your MTA-STS policy.

Publish exactly one TXT record at _mta-sts.{domain} of the form v=STSv1; id=20261104 (id: 1 to 32 letters or digits, changed whenever the policy changes).
See: https://www.rfc-editor.org/rfc/rfc8461#section-3.1""",  # noqa: E501
    ),
    Rule(
        "mta_sts.policy_malformed",
        "low",
        "high",
        "CWE-319",
        "MTA-STS policy of {domain} is invalid",
        """\
The pasted MTA-STS policy of {domain} is invalid ({value}), so senders ignore it.

The policy file needs version: STSv1, mode: (enforce, testing or none), at least one mx: line matching your MX hosts and max_age: in seconds (at most 31557600).
See: https://www.rfc-editor.org/rfc/rfc8461#section-3.2""",  # noqa: E501
    ),
    Rule(
        "mta_sts.testing",
        "info",
        "high",
        "CWE-319",
        "MTA-STS of {domain} is in testing mode",
        """\
The MTA-STS policy of {domain} is in testing mode: failures are only reported, not enforced.

When TLS-RPT reports show no failures, change mode: testing to mode: enforce and update the id in the _mta-sts TXT record.
See: https://www.rfc-editor.org/rfc/rfc8461#section-5""",  # noqa: E501
    ),
    Rule(
        "mta_sts.disabled",
        "low",
        "high",
        "CWE-319",
        "MTA-STS of {domain} is switched off (mode: none)",
        """\
The MTA-STS policy of {domain} has mode: none, which switches the protection off.

If this was not a deliberate step while removing MTA-STS, set mode: testing or mode: enforce and update the id in the _mta-sts TXT record.
See: https://www.rfc-editor.org/rfc/rfc8461#section-5""",  # noqa: E501
    ),
    # TLS-RPT (RFC 8460)
    Rule(
        "tls_rpt.missing",
        "info",
        "high",
        "CWE-319",
        "{domain} has no TLS-RPT record",
        """\
{domain} has MTA-STS but no TLS-RPT record, so you never hear about senders that fail to deliver to you securely.

Publish _smtp._tls.{domain} TXT v=TLSRPTv1; rua=mailto:tls-reports@{domain}.
See: https://www.rfc-editor.org/rfc/rfc8460#section-3""",  # noqa: E501
    ),
    Rule(
        "tls_rpt.malformed",
        "low",
        "high",
        "CWE-319",
        "TLS-RPT record of {domain} is invalid",
        """\
The TLS-RPT record of {domain} is invalid ({value}), so senders send no reports.

Publish one TXT record at _smtp._tls.{domain} starting with v=TLSRPTv1; and a rua= with mailto: or https: addresses.
See: https://www.rfc-editor.org/rfc/rfc8460#section-3""",  # noqa: E501
    ),
    # BIMI
    Rule(
        "bimi.without_enforcement",
        "low",
        "high",
        "CWE-290",
        "BIMI of {domain} will be ignored without DMARC enforcement",
        """\
{domain} publishes a BIMI record, but mailbox providers show a BIMI logo only when DMARC is p=quarantine or p=reject at 100%. Today the record has no effect.

Move DMARC to p=quarantine or p=reject first (and remove any pct= below 100).""",  # noqa: E501
    ),
    Rule(
        "bimi.malformed",
        "info",
        "high",
        "CWE-290",
        "BIMI record of {domain} is invalid",
        """\
The BIMI record of {domain} is invalid ({value}), so no logo will be shown.

Publish default._bimi.{domain} TXT v=BIMI1; l=https://…/logo.svg (and a= if you have a certificate), exactly as your BIMI provider documents.""",  # noqa: E501
    ),
    # Pasted message headers
    Rule(
        "header.dkim_sha1",
        "medium",
        "medium",
        "CWE-328",
        "The pasted message was signed with SHA-1",
        """\
The pasted message carries a DKIM-Signature with a=rsa-sha1 from {domain}. RFC 8301 forbids SHA-1 for DKIM, so receivers treat this signature as failed.

Switch your mail provider's DKIM signing to rsa-sha256 (most do this by default; older self-hosted setups may not).
See: https://www.rfc-editor.org/rfc/rfc8301#section-3.1""",  # noqa: E501
    ),
    Rule(
        "header.auth_failed",
        "low",
        "medium",
        "CWE-290",
        "The pasted message failed {method} ({result})",
        """\
The receiving server reported {method}={result} for the pasted message from {domain}. One failure may be a forwarded message, but if your own mail fails, receivers may already be filtering it.

Check that the service that sent this message is listed in your SPF record and signs with a DKIM key published under {domain}.""",  # noqa: E501
    ),
    Rule(
        "header.not_aligned",
        "low",
        "medium",
        "CWE-290",
        "The pasted message would fail DMARC alignment",
        """\
The pasted message is From: {domain}, but neither its DKIM signature domain nor its Return-Path domain ({value}) matches {domain}. Under DMARC this message fails even if SPF and DKIM pass for the provider.

In your mail provider, set up a custom sending domain (custom Return-Path or "domain authentication") and DKIM signing for {domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-3.1""",  # noqa: E501
    ),
)

RULES: dict[str, Rule] = {rule.id: rule for rule in _TABLE}


class _Params(dict[str, str]):
    def __missing__(self, key: str) -> str:
        return "?"


def render(template: str, params: Mapping[str, str]) -> str:
    """Fill `template`'s placeholders; a missing one renders as `?`, every value is cleaned.

    Values are `clean_text`-ed and capped at `PARAM_MAX`; substituted text is never itself
    treated as a template, so braces inside a record value stay as they are.
    """
    cleaned = _Params({key: clean_text(str(value), PARAM_MAX) for key, value in params.items()})
    return template.format_map(cleaned)


def confidence_for(rule: Rule, source: Source) -> str:
    """The rule's confidence, one step lower (never below `low`) for a weaker source."""
    if source in LOWERED_SOURCES:
        return _LOWER.get(rule.confidence, "low")
    return rule.confidence


def subject_of(issue: Issue) -> str:
    """The persist key of an issue: its name, plus `#<target>` when it has a target.

    Over `SUBJECT_MAX` characters the subject becomes its first 283 characters, `~` and the
    first 16 hex characters of the SHA-1 of the full subject, exactly 300 long (R94).
    """
    subject = issue.name
    target = issue.params.get("target")
    if target:
        subject = f"{subject}#{target}"
    if len(subject) <= SUBJECT_MAX:
        return subject
    tail = "~" + hashlib.sha1(subject.encode()).hexdigest()[:_SUBJECT_HASH]
    return subject[: SUBJECT_MAX - len(tail)] + tail


def _template_params(issue: Issue) -> dict[str, str]:
    params: dict[str, str] = {"domain": issue.domain, "name": issue.name}
    if issue.selector is not None:
        params["selector"] = issue.selector
    params.update(issue.params)
    return params


def to_draft(issue: Issue, *, query: Mapping[str, object] | None = None) -> FindingDraft:
    """The `FindingDraft` of one issue (spec §8.1); `query` is the live `{rcode, ms, resolver}`."""
    rule = RULES[issue.rule]
    params = _template_params(issue)
    evidence: dict[str, object] = {
        "subject": subject_of(issue),
        "domain": issue.domain,
        "record": issue.record,
        "name": issue.name,
        "source": issue.source,
        "state": issue.state,
        "params": {key: clean_text(str(value), PARAM_MAX) for key, value in issue.params.items()},
    }
    if issue.selector is not None:
        evidence["selector"] = issue.selector
    if query is not None:
        evidence["query"] = dict(query)
    return FindingDraft(
        category=CATEGORY,
        title=render(rule.title, params),
        severity=rule.severity,
        confidence=confidence_for(rule, issue.source),
        cwe=rule.cwe,
        owasp=CATEGORY_META[Category.email_auth]["owasp"],
        file=None,
        line_start=None,
        line_end=None,
        snippet=clean_text(issue.raw, SNIPPET_MAX),
        context=[],
        evidence=evidence,
        remediation=render(rule.remediation, params),
        source_tool=SOURCE_TOOL,
        rule_id=RULE_PREFIX + issue.rule,
        severity_static=rule.severity,
    )
