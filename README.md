# OSINT methodology: the deliverable is the discard pile, not the asset list

Each OSINT engagement I run produces two artifacts, and the second one matters more than the first: an inventory of assets that belong to the client, and a discard list of everything that looked like it belonged but does not. Most teams only build the first. The result is the failure mode I keep getting paid to clean up after -- an attack-surface map polluted with same-named companies, typo domains, and hosting-provider noise, where the "critical" findings are somebody else's servers. My thesis after twelve years of pre-assessment intelligence work: OSINT is not collection, it is adjudication. Anyone can enumerate; the discipline is in being able to prove, months later, why each item is in or out. The enemy is not missing data. It is unverified data wearing a findings costume.

## Where collection actually fails, in order of cost

The most expensive failure is namespace collision. Automated recon keyword-matches on the client's name, and for any target whose name is a common word, the output is dominated by assets belonging to unrelated organizations -- repositories, cloud buckets, breach corpora, mobile apps. I triaged one operator engagement where the automated report listed hundreds of "criticals" and nearly all were false positives from a same-named company on another continent. The failure is not the tooling; it is the absence of an ownership test. I enforce a written expansion rule: an asset enters the inventory only if a documented linkage exists -- corporate registry records, certificate registration to a controlled domain, ASN assignment, DNS records on a client-controlled zone, or explicit client confirmation. Everything else goes to the discard list with the reason recorded. That list is what lets me defend the inventory's completeness when the client asks about acquisitions.

The second failure is stale data presented as current. A credential found in a breach corpus is not a finding until verified within the engagement's rules, and I state the verification date inside the finding itself. The third is evidence decay: a screenshot with no UTC timestamp, no source URL, and no capture method is not evidence. Every row in my collection log carries source, capture time, tool version, and an artifact hash -- legal asked a client eight months after one engagement how I knew about an exposed staging host, and the log answered.

## The pipeline, compressed to what pays

The five canonical stages -- seed discovery, asset expansion, enrichment, exposure analysis, synthesis -- are not equally valuable. Stage one and stage four pay; the middle three are where teams over-invest. Seed discovery establishes the corporate forest: root domains, acquisitions, name variants, the registry footprint. Expansion runs passive-first -- certificate transparency logs, passive DNS, subdomain aggregators -- then DNS records and ASN/netblock mapping. Enrichment resolves and fingerprints, and the one enrichment question that changes engagements is hosting: shared infrastructure whose patching you inherit, or owned netblocks. Exposure analysis is where value concentrates: leaked secrets in public code, breach-corpus identity overlap, exposed admin surfaces, third-party trust.

## The boring commands

```
whois -h whois.radb.net -- '-i origin AS12345' | grep ^route

curl -s "https://crt.sh/?q=%25.target.com&output=json" | \
  jq -r '.[] | .name_value' | sort -u > ct_hosts.txt
dig @8.8.8.8 target.com MX NS SOA TXT +noall +answer
```

The crt.sh query walks Certificate Transparency logs (RFC 6962's append-only log structure), the highest-yield passive source because certificates are issued before hosts are announced. The RADB inverse-origin query turns an ASN into its announced prefixes, which is how you discover that a "third-party" hosting an important subdomain is actually the client's own subsidiary. The DNS record sweep pays for the TXT records alone: SPF and DMARC records enumerate legitimate senders (and expose the third-party SaaS that can be impersonated), and NS records expose delegated zones that inherit the parent's trust.

## Confidence half-life: a mental model for everything you collected

I organize the whole adjudication problem around one idea I call **confidence half-life**: every collected fact has a shelf life, and the shelf life differs by orders of magnitude between observation classes, so verification follows the physics, not the calendar. A CT-log certificate for a staging host has a long half-life -- the host rarely moves. A breach-corpus credential has a short one: password rotation and MFA enrollment are actively destroying its value, and most exposed passwords are dead as authentication material within months. A GitHub secret has the shortest half-life of all -- measured in days, because secret-scanning bots and attacker ecosystems both sweep public commits continuously, and whoever acts first decides if the key is live. The model earns its keep twice: it sets verification order without argument (verify by decay rate, not by how interesting the find looks), and it dates the report, because every finding carries its collection timestamp AND its verification timestamp, and a finding whose half-life elapsed between those two moments is not a finding, it is history.

## Where decisions happen, forks included

The decision tree starts at triage, and the first fork is where most collectors go wrong. **Fork one: an asset looks juicy but has no linkage.** The tempting move is to park it in the report as "possible client asset, unconfirmed." That is the wrong turn. An unconfirmed asset is worse than an absent one -- the client wastes an investigation, and when it turns out to belong to someone else, every other finding inherits the doubt. The right move is the discard list with the linkage test written down, plus a re-check trigger that can resurrect it. **Fork two: you find what looks like live credentials in a public repo.** The tempting move is to test them immediately, because a working key is the difference between an assumption and a finding. Wrong turn again, for two reasons: the engagement rules may prohibit authentication outright, and even where permitted, an authentication attempt against a cloud API is a log event in the client's own audit trail -- you may be generating the incident you are about to report. The right path is evidence without use: read the commit history for rotation, check the key's structure against the client's cloud organization, and only authenticate if the scope document explicitly allows it. **Fork three: keep expanding the asset graph or start exposure analysis?** Collection has no natural end. The wrong turn is collecting until the clock runs out and reporting a pile. My cutoff is convergent evidence: when the last fifty new assets add zero new exposure classes, the hours move to exposure analysis.

## The numbers, honestly computed

The scale arithmetic is what makes the adjudication discipline non-optional. A mid-size enterprise namespace realistically yields 5,000 to 20,000 candidate hostnames from passive sources alone. If manual verification costs ten minutes per asset, the full-verification fantasy is 833 to 3,333 analyst-hours; at one full-time analyst that is five to twenty months, which is why nobody actually does it and why the unsupervised output is quietly trusted instead. The linkage rules cut that differently: roughly 80 to 90 percent of passive candidates fail an ownership test for a common-word brand, so the discard rules are the only thing that makes the workload finite. On the secret side, the search space math explains why public-code scanning works at all: an AWS access key ID is a 20-character base32-ish string, but the effective search space for a scanner is the small set of recognizable prefixes (AKIA, ASIA) inside a corpus of a few billion public commits -- prefix recognition collapses an intractable search into a grep. The same arithmetic cuts against the defender: a secret committed to a public repo is typically indexed by scraping platforms within minutes to hours, so "we deleted the commit" buys you nothing.

## Verification and the false-positive economy

Every observation carries a confidence level, and the cost of a false positive is priced into the workflow before delivery. My rubric: leaked production credentials and exposed admin panels get verified within hours and escalated per the engagement rules; staging hosts and forgotten subdomains get verified before the report; everything else stays in the log as context. For credentials, the engagement rules decide whether test authentication is permitted; where it is not, I verify existence through secondary signals and say so explicitly. For secrets in public code, verification means reading the surrounding commit history -- a key deleted three years ago and already rotated is a different finding from a live one, and git log tells you which:

```
git log -p -S "AKIA" --all | grep -B3 -A3 AKIA
```

## The verification bar

The consequence: the verification bar is what makes OSINT actionable by the client's SOC. An unverified finding costs the SOC an investigation; three unverified findings cost you the relationship, because their analysts learn your reports generate noise. I would rather deliver forty verified observations than two hundred plausible ones, and I say so in every scoping conversation. The economics run in reverse too -- under-reporting a real asset because an ownership check failed quietly. That is why the discard list keeps the reason: a discarded item whose linkage is later proven becomes an automatic re-inclusion.

## The exposure classes and what each one is worth

| Observation class | Typical signal | Verification cost | Half-life | Attacker value |
|---|---|---|---|---|
| Live credentials in breach corpus | email + hash, plaintext rare | hours (policy-gated) | short -- months | direct authentication |
| Secrets in public repos | AKIA/AIza/xox-prefix strings | minutes to confirm live | shortest -- days | cloud account, CI takeover |
| Exposed admin/staging surface | CT host, dir listing, default pages | minutes | long -- quarters | initial access |
| Third-party trust overlap | SPF includes, SAML metadata refs | low | medium | phishing/federation abuse |
| Typo/lookalike domains | CT issuance for dname variants | minutes | long | monitoring trigger, not incident |
| Same-named org assets | keyword matches, no linkage | n/a -- discard | n/a | zero; pure noise |

## Discard row

The table's point is the last row's position: it must exist as a first-class category in the report, not as silence. A map with no discard section is claiming zero false positives, which no honest collector can claim.

## What the recon costs the attacker, and what it leaves behind

OSINT is the quietest phase in offensive work, but quiet is a spectrum and the accounting still matters. Pure passive collection -- CT logs, passive DNS, breach corpora, public registries -- touches nothing the client operates and leaves no artifact on their side; its only cost is visibility to the data providers. The moment collection goes semi-active -- resolving your own subdomain candidates, fetching a suspicious host, probing a directory listing -- you are generating logs on the target's edge: DNS resolver queries, HTTP access entries, possibly WAF events. That is the loudest step: batch your semi-active checks behind the same resolution window, use your assessment infrastructure consistently rather than leaking a personal cloud VM into the trail, and accept that a handful of HTTP GETs to a staging host is recoverable noise while a full port scan of the domain is a different conversation with the SOC. The cost most collectors forget is time-side exposure: breach-corpus and repo-monitoring services log who searched for what -- authorize the research windows before the phase starts.

## When the steps fail, and the recovery that does not make it worse

Failures in this phase have a signature, and the wrong recovery makes them expensive. **CT-log queries return truncated or throttled results.** You notice when the host count suddenly drops an order of magnitude between runs. Wrong recovery: accept the smaller list -- you have just silently discarded the engagement's best source. Right recovery: paginate, fall back to a second aggregator, and record which source produced which slice so the log documents the gap. **The ownership test fails on an asset you are sure is the client's.** Wrong recovery: include it because you are sure. Right recovery: ask the client to confirm, in writing, and keep it quarantined until they do; I have been sure exactly twice, and one of the two was wrong. **The git history search finds a secret but the commit is ancient.** Wrong recovery: report it as live because it looks scary. Right recovery: trace rotation and report the finding with the decay evidence attached. The meta-pattern: every failure in OSINT presents as a smaller or cleaner dataset than reality.

## What the defender can actually control

OSINT has a defender side, and it is mostly inventory hygiene plus a small set of telemetry points. Reducing the footprint: rotate any credential ever committed to a public repository (deletion does not remove it from forks and caches), audit SPF/DMARC so third-party senders are enumerated deliberately rather than incidentally, and monitor CT logs for new certificates on your name space -- new issuance is the earliest public signal of a new host. The telemetry worth keeping: a change feed on your CT presence, passive-DNS deltas on your zones, and a periodic breach-corpus check on your own corporate domains. One honest limitation I state in every report: most OSINT exposure cannot be "fixed," only inventoryed -- the credential that leaked in a 2019 breach and was never rotated is a fix; the org chart on LinkedIn is not.

## Synthesis: the attacker's-eye view

The closing step converts the inventory into a plan: which identity fabric anchors authentication (and whether its tenant is enumerable), which clouds hold the workloads, which third parties process the data, and where the oldest infrastructure sits -- because age correlates with forgotten ownership and forgotten ownership correlates with exposure. The synthesis selects the two or three assets worth active testing; everything else stays passive. A pattern that recurs: the asset that mattered most was almost never in the client's CMDB. It was a subsidiary's staging host on a domain acquired in a merger, discoverable only because a certificate in a transparency log named it. The map that finds it is a process, not a person -- if your recon lives in one analyst's browser history, it expires with their attention span.

The line I stand behind: OSINT's real product is not the asset list, it is the discard pile plus the verification log -- anyone can enumerate; only a disciplined collector can prove which findings are real.

## Steel-manning the defense: the strongest defense is a small public footprint -- and it decays by itself

The defender's best move is to publish less: fewer subdomains, fewer certificates, fewer conference talks naming internal systems. The attacker's answer is patience, because footprints are not static -- every new product launch, every acquisition, every intern's scan re-grows the surface you just pruned. Which raises the uncomfortable question: if the surface regenerates faster than any quarterly review can shrink it, is a footprint-reduction program a control or a comfort? The honest answer is that it is a rate, not a state. You are not trying to reach zero exposure; you are trying to keep the growth rate below the defender's re-scan cadence, so that every new asset is discovered by the blue team before an attacker's passive collection ages it into a trusted-looking neighbor. The moment the growth rate wins, the registry that anchors this method is lying again.

## One run, start to finish: one subsidiary staging host, from nothing to confirmed

Follow one asset through the pipeline with every confidence decision exposed. (1) Seed -- the parent domain feeds a passive enumeration pass; nothing is sent to the target yet, and the output is a name list with no truth value. (2) Resolve -- the staging host resolves to a cloud IP range; confidence is still low because dangling and parked records resolve too. (3) Fingerprint -- the TLS certificate is issued by the same internal CA pattern as two known production hosts, and the SAN includes the subsidiary's real name; confidence moves to medium on corroboration. (4) Correlate -- the certificate serial appears in a wayback capture of a config page and a job posting mentions the subsidiary's platform migration; three independent weak signals now point at the same conclusion. (5) Probe -- one benign GET, logged, on the root path only; the response header confirms the framework version guessed at step 3. (6) Register -- the asset enters the engagement graph with tier, confidence, evidence pointers, and the probe cost recorded. (7) Hand off -- the finding goes to the active-testing queue with the two corroborating artifacts attached, so the next operator inherits reasoning, not a bare hostname. Every arrow either raised confidence or spent budget; a step that did neither was cut.

## Actor tiers on the same weakness

A hobbyist runs a subdomain enumerator with default wordlists, screenshots anything with an interesting title, and reports none of it; their coverage ends where the wordlist ends, and they never learn which of their hits were stale. A ransomware affiliate does the same pass in an afternoon but pairs it with breach-corpus credential checking on every VPN portal found, because their clock is measured in days to initial access, not months. A state-aligned team skips enumeration noise entirely -- they buy access brokers' existing footprints and spend their collection budget on the subsidiary you forgot you owned, which is why the forgotten-asset class dominates this file's discard-to-finding ratio. Same technique, three detection problems: volume for the first, credential-stuffing telemetry for the second, and nothing at all for the third until the registry itself improves.

## Detection artifact: new certificate issuance on the namespace

```text
# alert_rule: CT-log watch on owned namespace
# intent: catch staging/preview assets while their certificates are still warm
SCOPE:     base_domain = example.com AND all subsidiary namespaces
SOURCE:    public CT log streams, polled <= 60s behind issuance
MATCH:     new SAN entry not present in the asset registry
ENRICH:    resolve A/AAAA immediately; flag cloud-provider IP ranges
ALERT:     registry-miss AND resolves      -> P3, notify asset owner channel
ALERT:     registry-miss AND NX domain     -> P4, daily digest (likely dangling)
SUPPRESS:  renewals of existing serials; wildcard re-issuance on known names
TUNING:    quarterly review of registry-miss volume; rising misses = registry rot
```The rule is deliberately boring: it fires on the gap between the certificate log and your inventory, not on attacker behavior. That gap is the earliest honest signal this method found.

## What I would hunt next

Two threads left dangling. First: confidence decay as a measurable quantity -- every asset in the graph has a last-corroborated timestamp, and the delta between that timestamp and today is a number nobody currently graphs; plotting the estate's decay distribution would show when recon output starts lying, and I suspect the knee of that curve lands far earlier than review cadences assume. Both are one-scripts-away problems; the blocker is treating the registry as a deliverable rather than a living sensor.

## Proof of concept

v5-poc/osint-methodology-notes-poc.py adjudicates a registry CSV: linkage test first, then the half-life math, then a re-verify queue sorted by decay rate. The core:

```python
def adjudicate(row):
    if row["linkage"] not in LINKAGE_OK:
        return "DISCARD", "no documented linkage (%s)" % row["linkage"]
    half = HALF_LIVES.get(row["class"])
    corrob = days_since(row["last_corroborated"])
    if corrob > half:
        return "EXPIRED", "corroborated %dd ago, half-life %dd" % (corrob, half)
    return "LIVE", "corroborated %dd ago, half-life %dd" % (corrob, half)
```

Expected output: one `[LIVE]/[EXPIRED]/[DISCARD]` line per row with the decay numbers, a `[summary]` count, and `[reverify]` lines ordered shortest half-life first -- the cloud key gets rechecked before the staging host, exactly as the model demands.

## The lab

v5-lab/osint-methodology-notes-lab.yml runs the script over a five-row fixture registry (one same-name collision, two expired rows). No network, no scanning; one command.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## Past the basics

### Where the method runs out
Collection workflow is the known craft; the senior surface is *asset-graph integrity* — the recon graph's value is destroyed by contamination (same-named companies, keyword collisions, abandoned infrastructure that shares a brand), and the senior discipline is attribution-verified expansion: every node in the graph carries its evidence chain and its confidence level. At scale, an unvetted recon graph is worse than none, because it produces findings against companies that are not the client.

### The deeper cut
Two disciplines past collection: *the identity-fabric mapping* (the IdP estate — Entra, Okta, the ADFS fossil — mapped from public signals, because the authentication perimeter is the engagement's center of gravity and the public record reveals its shape), and *the breach-correlation layer* (credential exposure tied to the actual client domains with date and source confidence, feeding the phishing and password-attack planning within ROE). The advanced artifact is the graph with confidence labels — and the honesty to show the client what their public record tells an attacker about them, which is often the most persuasive slide in the readout.

### Where it chains
The de-contamination method and confidence discipline pair with `recon-automation`; the attack planning that consumes the graph is `redteam-operational-notes` and `social-engineering-assessment`; the namespace takeovers feed `dns-security-assessment`.
