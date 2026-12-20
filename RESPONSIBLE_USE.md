# Responsible use

nos-eye collects information about domains, IP addresses, accounts, email addresses, and organizations. Used on the wrong target, or with the results handled carelessly, it can harm people and break the law. You are responsible for how you use it.

This page is not legal advice. If you are unsure whether something is allowed, ask a lawyer before you scan, not after.

## What it is for

- Auditing your own footprint: your domains, your addresses, your accounts.
- Security assessments you are permitted to do, such as a penetration test or a bug bounty program, within its written scope.
- Defensive monitoring of an organization you work for, with its knowledge.
- Research on infrastructure, such as phishing or malware hosting, through public records.
- Learning how OSINT sources work, on targets such as `example.com`.

## What it is not for

- Stalking, harassing, doxxing, or profiling a person.
- Finding where someone lives, their phone number, their family, or their identity documents. nos-eye does not collect these, and you should not use its results to get to them.
- Unmasking someone who chose to be anonymous.
- Preparing an attack: finding targets to break into, to phish, or to extort.
- Screening employees, tenants, or partners without a legal basis and without telling them.
- Building or selling a database of people.

## Rules to follow

**1. Have a purpose, and write it down.** Every case needs a purpose. Write the real one. If you cannot write a purpose you would be comfortable showing to the person or organization concerned, do not run the scan.

**2. Mark a domain authorized only when it is.** `--authorized` turns on checks that touch the target itself: subdomain guessing, storage-name guessing, a port check, a TLS check, WAF detection, a nuclei detection scan, and lookups of exposed services and breach data. Use it only for a domain you own or have written permission to assess. Record that permission with `--authorization-note`. In many countries, probing a system without permission is a crime, whatever the intent.

**3. Remember that public does not mean free to use.** Data protection law covers personal data even when anyone can see it. Under the GDPR in the European Union, the UK GDPR, and KVKK (Law No. 6698) in Turkey, collecting and storing data about an identifiable person needs a legal basis, a specific purpose, and no more data than that purpose needs, and the person has rights over it. A username, an email address, and an account profile are personal data. If you act for an organization, involve the person responsible for data protection before you start.

**4. Do not treat a match as an identity.** The same username on two sites does not mean the same person. nos-eye marks such findings as `weak` or `likely`, never as proof. Do not act against someone, or publish anything about them, on the strength of a match.

**5. Respect each source's terms.** Every source has its own rate limit, storage rule, and commercial-use rule. nos-eye enforces the rate limits and storage periods, and `nos-eye sources` and [docs/sources.md](docs/sources.md) show the commercial-use rule. Many free tiers allow only personal or non-commercial use. If you do paid work, check each source you rely on and buy the plan it requires. Use your own API keys, and follow the agreement you accepted to get them.

**6. Keep data only as long as you need it.** Cases expire. Run `nos-eye purge --expired`, delete a case when the work is done, and do not keep exported reports longer than the case. Protect the database file and the reports: they hold what you collected.

**7. Report what you find to the right place.** If you find an exposed system, a leaked credential notice, or a vulnerable service, tell its owner or use their disclosure process. Do not use it, test it further without permission, or publish it.

## What the tool will not do

nos-eye is built to stay on the right side of these lines. It does not bypass CAPTCHAs, logins, paywalls, or bot protection. It does not scrape search engine result pages. It does not test accounts through login, sign-up, or password-reset forms. It does not download or search leaked data; breach exposure is checked only through the official Have I Been Pwned API, and no credentials are kept. It does not send exploit payloads, fuzz, or attempt logins.

These limits reduce harm. They do not make a use lawful or right. That part is yours.

## Threat intelligence and privacy

Looking a domain or address up in a third-party service tells that service about it, and some services add every query to a shared dataset. The opt-in sources join a scan only when you set their key. Leave the key unset for a case that must stay quiet.

## No warranty

nos-eye comes without any warranty. Results can be wrong, incomplete, or out of date; every finding names its source so you can check it. The authors accept no liability for how the tool is used or for decisions made on its output.
