# inboxshield-dns-cli

Zero-dependency CLI to audit email deliverability DNS records (SPF, DKIM, DMARC, MX) over DNS-over-HTTPS.

`inboxshield-dns` looks up a domain's mail records through Cloudflare DNS-over-HTTPS, parses the SPF and DMARC policies, checks common DKIM selectors, and prints a pass / warn / fail checklist with a score out of 100. It uses only built-in Node.js modules, so there is nothing to install beyond Node.js 18 or newer.

Prefer a browser? Run the same kind of check with the hosted instant web auditor at [inboxshield.mawlii.com](https://inboxshield.mawlii.com/).

## Quick start

```bash
git clone https://github.com/JAMiller-Mawlii/inboxshield-dns-cli.git
cd inboxshield-dns-cli
node index.mjs example.com
```

Or run it straight from the repository with npx:

```bash
npx github:JAMiller-Mawlii/inboxshield-dns-cli example.com
```

Install it globally from a local clone to get the `inboxshield-dns` command:

```bash
npm install -g .
inboxshield-dns example.com
```

## Usage

```text
inboxshield-dns <domain> [options]

Options:
  -s, --selector <name>   Also check this DKIM selector (repeatable)
      --json              Print the full result as JSON
      --no-color          Disable colored output
  -h, --help              Show this help
  -v, --version           Show the version
```

The domain can be a bare domain, a URL, or an email address. A leading `www.` is removed, since mail records live on the root domain.

```bash
node index.mjs mawlii.com
node index.mjs https://mawlii.com/contact
node index.mjs mawlii.com --selector mailjet --selector krs
node index.mjs mawlii.com --json
```

## Sample output

```text
$ node index.mjs mawlii.com

InboxShield DNS audit: mawlii.com
----------------------------------------------------------------
[ WARN ] MX records  11/15
         1 MX record (1 smtp.google.com). A second MX host adds redundancy.
[ PASS ] SPF         30/30
         v=spf1 include:_spf.google.com ~all  [~all (softfail)]
[ PASS ] DKIM        25/25
         DKIM key found for selector google
[ WARN ] DMARC       15/30
         v=DMARC1; p=none; rua=mailto:contact@mawlii.com; adkim=r; aspf=r; fo=1;  [p=none only monitors; spoofed mail is still delivered; aggregate reports enabled]
----------------------------------------------------------------
Score: 81/100  Grade: B
Needs attention: MX records, DMARC

Full web report: https://inboxshield.mawlii.com/?domain=mawlii.com
```

Each run ends with a shareable link to the hosted report for that domain, for example [https://inboxshield.mawlii.com/?domain=example.com](https://inboxshield.mawlii.com/?domain=example.com).

## What it checks

| Check | Points | Pass | Warn | Fail |
| --- | --- | --- | --- | --- |
| MX | 15 | Two or more MX hosts | A single MX host | No MX, or a null MX (`0 .`) |
| SPF | 30 | One `v=spf1` record ending in `~all`, `-all`, or `redirect=` | `?all`, no `all`, a `ptr` mechanism, or 8 or more lookup mechanisms | No SPF, more than one SPF record, `+all`, or more than 10 lookup mechanisms |
| DKIM | 25 | An active key on a common or supplied selector | No key found on the checked selectors, or a wildcard record | Every key found is revoked (empty `p=`) |
| DMARC | 30 | `p=quarantine` or `p=reject` | `p=none`, `sp=none` under an enforcing policy, or `pct` below 100 | No DMARC, more than one DMARC record, or a missing or unknown `p=` |

Grades: A is 90 or above, B is 80 to 89, C is 65 to 79, D is 50 to 64, and F is below 50.

### DKIM selectors

DNS does not let you list DKIM selectors, so the CLI probes a set of common ones (`google`, `default`, `selector1`, `selector2`, `k1`, `s1`, `mail`, and others). If your provider uses a different selector, pass it with `--selector`. It also probes a random selector name to detect wildcard `*._domainkey` records, which would otherwise look like a key on every selector.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The audit ran and printed a report, whatever the score |
| 1 | Missing or invalid arguments |
| 2 | A DNS query failed or timed out |

## JSON output

`--json` prints the domain, score, grade, each check with its status and points, the raw MX, SPF, and DMARC records, and the shareable report URL, which makes it easy to use in scripts or CI.

## Hosted web auditor

If you would rather not use the command line, the hosted instant web auditor runs the check in your browser:

- Web auditor: [https://inboxshield.mawlii.com/](https://inboxshield.mawlii.com/)
- Shareable audit for any domain: [https://inboxshield.mawlii.com/?domain=example.com](https://inboxshield.mawlii.com/?domain=example.com)
- Compared with MXToolbox: [https://inboxshield.mawlii.com/vs-mxtoolbox](https://inboxshield.mawlii.com/vs-mxtoolbox)
- Compared with EasyDMARC: [https://inboxshield.mawlii.com/vs-easydmarc](https://inboxshield.mawlii.com/vs-easydmarc)

## Privacy

Lookups go directly from your machine to Cloudflare DNS-over-HTTPS (`https://cloudflare-dns.com/dns-query`). Nothing is sent to Mawlii servers by this CLI.

## License

[MIT](LICENSE) (c) 2026 J.A. Miller / Mawlii Digital

## Follow & Subscribe

- Follow `@mawliidigital` on X: https://x.com/mawliidigital
- Subscribe on YouTube: https://www.youtube.com/@mawliidigital?sub_confirmation=1
