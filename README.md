# OSINT methodology: the deliverable is the discard pile, not the asset list

Every OSINT engagement I run produces two artifacts, and the second one matters more than the first: an inventory of assets that belong to the client, and a discard list of everything that looked like it belonged but does not. Most teams only build the first. The result is the failure mode I keep getting paid to clean up after -- an attack-surface map polluted with same-named companies, typo domains, and hosting-provider noise, where the "critical" findings are somebody else's servers. My thesis after twelve years of pre-assessment intelligence work: OSINT is not collection, it is adjudication. Anyone can enumerate; the discipline is in being able to prove, months later, why each item is in or out, and what the confidence of that decision was. The enemy is not missing data. It is unverified data wearing a findings costume.

## Where collection actually fails, in order of cost

The most expensive failure is namespace collision. Automated recon keyword-matches on the client's name, and for any target whose name is a common word, the output is dominated by assets belonging to unrelated organizations -- repositories, cloud buckets, breach corpora, mobile apps. I triaged one operator engagement where the automated report listed hundreds of "criticals" and nearly all of them were false positives from a same-named company on another continent. The failure is not the tooling; it is the absence of an ownership test. I enforce a written expansion rule: an asset enters the inventory only if a documented linkage exists -- corporate registry records, certificate registration to a controlled domain, ASN assignment, DNS records on a client-controlled zone, or explicit client confirmation. Everything else goes to the discard list with the reason recorded. The discard list is what lets me defend the inventory's completeness when the client asks, in the remediation meeting, whether I checked their acquisition's subsidiaries.

The second failure is stale data presented as current. A credential found in a breach corpus is not a finding until verified within the engagement's rules, and I state the verification date inside the finding itself. The third is evidence decay: a screenshot with no UTC timestamp, no source URL, and no capture method is not evidence, it is a screenshot. Every row in my collection log carries source, capture time, tool version, and an artifact hash. Legal asked a client eight months after one engagement how I knew about an exposed staging host; the collection log answered.

## The pipeline, compressed to what pays

The five canonical stages -- seed discovery, asset expansion, enrichment, exposure analysis, synthesis -- are not equally valuable. Stage one and stage four pay; the middle three are where teams over-invest. Seed discovery establishes the corporate forest: root domains, acquisitions, name variants, the registry footprint. Expansion runs passive-first -- certificate transparency logs, passive DNS, subdomain aggregators -- then DNS records and ASN/netblock mapping. Enrichment resolves and fingerprints, and the one enrichment question that changes engagements is hosting: does this asset sit on shared infrastructure whose patching you inherit, or on owned netblocks. Exposure analysis is where value concentrates: leaked secrets in public code, breach-corpus identity overlap, exposed admin surfaces, third parties that trust the target's domain. The commands are boring on purpose, because reproducibility is the point:

```
whois -h whois.radb.net -- '-i origin AS12345' | grep ^route

curl -s "https://crt.sh/?q=%25.target.com&output=json" | \
  jq -r '.[] | .name_value' | sort -u > ct_hosts.txt
dig @8.8.8.8 target.com MX NS SOA TXT +noall +answer
```

The crt.sh query walks Certificate Transparency logs (RFC 6962's append-only log structure), which remains the single highest-yield passive source because certificates are issued before hosts are announced. The RADB inverse-origin query turns an ASN into its announced prefixes, which is how you discover that a "third-party" hosting an important subdomain is actually the client's own subsidiary. The DNS record sweep pays for the TXT records alone: SPF and DMARC records enumerate legitimate senders (and expose the third-party SaaS that can be impersonated), and NS records expose delegated zones that inherit the parent's trust.

## Verification and the false-positive economy

Every observation carries a confidence level, and the cost of a false positive is priced into the workflow before delivery. My rubric: leaked production credentials and exposed admin panels get verified within hours and escalated per the engagement rules; staging hosts and forgotten subdomains get verified before the report; everything else stays in the log as context. The verification mechanics differ by class. For credentials, the engagement rules decide whether test authentication is permitted; where it is not, I verify existence through secondary signals (the service accepts the username format, the breach corpus entry includes the password hint field that matches the target's naming convention) and say so explicitly. For secrets in public code, verification means reading the surrounding commit history -- a key deleted three years ago that was already rotated is a different finding from a live one, and git log tells you which:

```
git log -p -S "AKIA" --all | grep -B3 -A3 AKIA
```

The second-order meaning: the verification bar is what makes OSINT actionable by the client's SOC. An unverified finding costs the SOC an investigation; three unverified findings cost you the relationship, because their analysts learn your reports generate noise. I would rather deliver forty verified observations than two hundred plausible ones, and I say so in every scoping conversation. The false-positive economics also run in reverse -- under-reporting a real asset because an ownership check failed quietly. That is why the discard list keeps the reason: a discarded item whose linkage is later proven becomes an automatic re-inclusion, and the diff between engagements catches it.

## The exposure classes and what each one is worth

| Observation class | Typical signal | Verification cost | Attacker value |
|---|---|---|---|
| Live credentials in breach corpus | email + hash, plaintext rare | hours (policy-gated) | direct authentication |
| Secrets in public repos | AKIA/AIza/xox[bp]-prefix strings, private keys | minutes to confirm live | cloud account, CI, workspace takeover |
| Exposed admin/staging surface | CT-log host, dir listing, default page variants | minutes | initial access |
| Third-party trust overlap | SPF includes, SAML metadata references | low | phishing/federation abuse |
| Typo/lookalike domains | CT issuance for dname variants | minutes | monitoring trigger, not incident |
| Same-named org assets | keyword matches with no linkage | n/a -- discard | zero; pure noise |

The table's analytical point is the last row's position: it must exist as a first-class category in the report, not as silence. An attack-surface map with no discard section is claiming zero false positives, which no honest collector can claim.

## What the defender can actually control

OSINT has a defender side, and it is mostly inventory hygiene plus a small set of telemetry points. Reducing the footprint: rotate any credential ever committed to a public repository (deletion does not remove it from forks and caches), audit SPF/DMARC so third-party senders are enumerated deliberately rather than incidentally, and monitor CT logs for new certificates on your name space -- new issuance is the earliest public signal of a new host, and a log monitor costs nothing. The telemetry worth keeping: a change feed on your CT presence, passive-DNS deltas on your zones, and a periodic breach-corpus check on your own corporate domains, which tells you which credentials are already in circulation. One honest limitation I state in every report: most OSINT exposure cannot be "fixed," only inventoryed. The credential that leaked in a 2019 breach and was never rotated is a fix; the org chart on LinkedIn is not. Programs that promise to reduce OSINT exposure wholesale are selling something the internet does not work that way.

## Synthesis: the attacker's-eye view

The closing step converts the inventory into a plan: which identity fabric anchors authentication (and whether its tenant is enumerable), which clouds hold the workloads, which third parties process the data, and where the oldest infrastructure sits -- because age correlates with forgotten ownership and forgotten ownership correlates with exposure. The synthesis is what selects the two or three assets worth active testing; everything else stays passive. In operator estates the synthesis routinely changes the engagement: the perimeter the client asked me to test is rarely the perimeter an attacker would pick, and the OSINT map is usually the first place that divergence becomes visible. A field note that recurs across engagements: the asset that mattered most was almost never in the client's CMDB. It was a subsidiary's staging host on a domain acquired in a merger, discoverable only because a certificate in a transparency log named it. The map that finds it is a process, not a person -- if your recon lives in one analyst's browser history, it expires with their attention span.

The line I stand behind: OSINT's real product is not the asset list, it is the discard pile plus the verification log -- anyone can enumerate; only a disciplined collector can prove which findings are real.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
