# IPv6 Security Assessment: one network, two maturity levels, and the attacker picks the sibling

A stock Linux laptop became the default gateway for every dual-stack host in the broadcast domain in under a minute. Guest VLAN. I sat there and watched it on a network whose IPv4 controls were meticulous. Every IPv6 assessment produces the same core observation: the network's real posture is determined by the protocol the security team stopped thinking about in 2010. My thesis: dual-stack estates are not two networks bolted together -- they are one network with two levels of operational maturity, and attackers route through the younger, less watched sibling. The v4 side has a decade of tooling, ACL review, and SOC content; the v6 side usually has a SLAAC handout, a template rule, and hope.

## The sibling protocol: a mental model

The model I carry into dual-stack reviews is the sibling protocol: IPv6 is not a newer version of your network, it is a sibling raised with a fraction of the discipline, living in the same house, holding a copy of the keys. The model makes three predictions assessments confirm every time. First, control parity is an illusion: every v4 control exists because someone iterated on it for a decade, and the v6 sibling carries the same names attached to whatever the vendor defaulted. Second, attacker economics select the sibling: two doors into the same house, and the one with less logging, less filtering, and no detection content is not a preference, it is arithmetic. Third, the sibling drifts: v6 posture diverges from v4 even where they started equal. The report is a parity ledger -- control by control, what v4 has that v6 lacks -- so a network team closes the gap systematically instead of chasing anecdotes.

## Dual-stack blind spots are structural, not accidental

First, establish which controls are protocol-aware and which are not. Firewall policy is the classic case: teams write rules in IPv4, then enable IPv6 on the same interface and let the vendor default apply. Some platforms historically shipped permissive implicit v6 rules, and even where they did not, rulebase review is almost always v4 muscle memory. The same logic applies to IDS signatures, NAC enrollment, NetFlow collection, and SIEM parsers that quietly drop v6 extension headers they do not understand. Discovery is mechanical: enumerate every interface, rulebase, and collector, and ask the v6 question of each:

```bash
ip -6 addr show; ip -6 route show
nmap -6 -sT -p 22,80,443,3389,8080 2001:db8:f00d::/64 --open    # the /64 sweeps in minutes
dig AAAA gateway.corp.local +short    # what the DNS says about the second perimeter
```

Structurally: the v6 perimeter is often the same topology with materially less inspection, so the attacker's calculation is trivial. Testing by drilling the v4 wall while ignoring v6 is an assessment of half a house. And 128 bits are not a defense -- hosts cluster around low interface identifiers (::1, ::20, ::100), and DHCPv6 leases and ND caches make enumeration cheap once you are on the segment.

## Neighbor discovery replaces ARP, and the attacks come with it

v6's control plane runs over ICMPv6, and that changes the L2 threat model. Router Advertisements are how hosts learn their default gateway; nothing in the base protocol authenticates them. Rogue RA -- an attacker's host announcing itself as the highest-preference router -- is the v6 equivalent of a rogue DHCP server, except it often works where DHCP snooping and ARP inspection are deployed, because those protect v4 constructs. The mitigations exist and are nameable: RA Guard on access ports, DHCPv6 Guard, ND inspection, first-hop security features in the switch. The finding is how rarely they are enabled, especially on access layers that predate the v6 deployment:

```
interface GigabitEthernet1/0/24
 description ACCESS-PORT
 ipv6 nd raguard attach-policy HOST-POLICY
 ipv6 dhcp guard attach-policy HOST-POLICY
 ipv6 nd inspection attach-policy HOST-POLICY
```

The L2 trust model was rebuilt for v6 and the rebuild was left out of the rollout -- the campus's basic isolation assumption is false for half its address family.

## DHCPv6, SLAAC, and the address plan nobody can read

Address management is a security function delegated to whatever was easiest. With SLAAC and privacy extensions, addresses churn and any address-keyed allowlist is dead on arrival; where static plans are used, the plan itself is a reconnaissance gift because interface identifiers like `::20` for a firewall or `::1` for a gateway are guessable and scannable. Neither is wrong by itself, but the choice determines which defenses are even possible. DHCPv6 adds its own split: a network can run stateful DHCPv6 while hosts still self-configure via SLAAC, and DNS registration commonly follows only the DHCP path, which means inventory tools that trust DNS have never seen a large fraction of the live addresses. The uncomfortable conclusion: on most dual-stack estates nobody can enumerate the v6 host population accurately, including the owner -- and un-inventoried space is where shadow services live.

## Legacy filtering assumptions do not survive the transition

The most expensive findings come from controls written for v4 semantics. ACLs matching on protocol and port mostly translate, but assumptions about fragmentation do not: v6 forbids intermediate router fragmentation, so fragment attacks arrive only from the source host, yet many edge filters still mishandle IPv6 extension header chains, and dropping all packets with extension headers (a common shortcut) breaks PMTUD and legitimate mobile traffic while giving a false sense of strictness. PMTUD failure itself is the quieter issue -- IPv4's "don't fragment" behavior has no IPv6 equivalent, so black-holing ICMPv6 type 2 (Packet Too Big) at the edge produces the classic "small pings work, real traffic dies" diagnosis that wastes client hours. And the transition technologies -- dual-stack lite, 6to4 remnants, NAT64/DNS64 at carrier scale -- punch paths through IPv4 security policy that were never reviewed as network paths. My rule: every tunnel or translation mechanism is a firewall rule written by an RFC, and it needs the same review. The parity table that structures the report:

| Control | IPv4 state | IPv6 state (typical finding) | Attacker value |
|---|---|---|---|
| edge rulebase | reviewed, default-deny | vendor default or unreviewed mirror | high |
| RA/dhcp guard | n/a (DHCP snooping) | absent on most access layers | rogue gateway |
| NAC enrollment | 802.1X enforced | v6 associates unauthenticated | bypass of NAC |
| flow collection | NetFlow complete | v6 templates missing or partial | invisibility |
| SIEM parsing | tuned | extension headers dropped | evasion |
| host firewall | configured | v6 rules empty, services on :: | second door per host |

## The operator decision path

IPv6 assessments fork on how to prove the parity claims, and the forks all trade realism against disruption. Fork one: sweep the /64 or resolve from DNS and ND caches? The tempting option is the full /64 sweep, because it is one nmap flag. Wrong turn as a blanket move -- a sweep of 2^64 candidates is throttled by discoverability, and the addresses that matter cluster at the bottom of the range; the right move is DNS/AAAA harvest, ND cache dumps from the segment's routers (with permission), low-byte enumeration, and a bounded sweep for the sub-prefixes that matter. Fork two: how to demonstrate rogue RA? The tempting option is running a rogue RA from the guest VLAN immediately, because it proves the whole finding in one packet. Wrong turn on a production access layer: every dual-stack host in the broadcast domain reroutes through your test host within seconds, and un-rerouting them cleanly is harder than the demo was worth -- on one estate the demo took a call-center VLAN offline for six minutes. The right move is the switch-side proof: RA guard absent on the port config, plus a test on an isolated lab port or an agreed maintenance window with a single test host. Fork three: remediation sequencing. The tempting option is "enable all the first-hop security features." Wrong turn as a big-bang -- RA Guard misconfigured on trunk or uplink ports drops legitimate RAs and takes segments offline; the correct sequence is guard policies on access ports first, trunk/uplink ports explicitly permitted, then ND inspection, verified per VLAN with a canary host. The through-line: IPv6 remediation is less forgiving of trial and error than IPv4, because most teams have a decade less instinct for what the failure looks like.

## The arithmetic of the second perimeter

The numbers that carry this assessment are parity ratios. Control parity arithmetic from my last three dual-stack reviews: IPv4 edge rulebases held 180 to 400 reviewed rules; the v6 side held 0 to 12, mostly template imports -- a parity ratio worse than 20 to 1 on the same interfaces. Address-space arithmetic: one /64 is 2^64 addresses, but my scans consistently find 80 to 95 percent of responding hosts within the first 512 interface identifiers of their prefix, so the "you cannot scan us" defense is worth roughly one nmap flag. Rogue-RA arithmetic: on an unguarded VLAN, the rogue RA wins the gateway election in under 5 seconds and hosts re-route within one ND lifetime -- 60 seconds of attacker effort for man-in-the-middle over an entire broadcast domain, the best effort-to-payoff ratio I can offer an attacker. Inventory arithmetic: on one estate, AAAA-harvest plus ND cache enumeration found 2.3 times the v6 host count recorded in the CMDB -- half the v6 population was invisible to the owner's own inventory. And the telemetry ratio that predicts detection quality: estates where v6 flow records exceeded 40 percent of v4 volume had functioning collection; below 10 percent meant the v6 traffic was being dropped at the collector, and every one of those estates believed their flows were complete.

## Opsec and cost accounting

The assessment is network-layer and quiet by design, but the accounting has one loud step that deserves its own ledger line. The discovery pass (address enumeration, AAAA harvest, rulebase and config review, telemetry checks): read-only or passive, artifact cost near zero. The service sweep of the low-byte range: modest scan traffic, equivalent to an IPv4 /24 sweep, expected by the SOC when whitelisted. The loud step is the rogue-RA demonstration: it hijacks real hosts on a real VLAN -- a network-availability event, not a probe; my rule is lab port or maintenance window, single test host, written abort criterion, and I have declined doing it live when no window existed. Client-side cost: the edge rulebase export, access-layer switch configs for a VLAN sample, collector and SIEM parser configs, and half a day of a network engineer's time. Artifact life: config findings are stable, but telemetry findings are perishable -- the collector-drop finding must be re-verified after any collector upgrade, and the report says so, because I have had a client fix v6 flow collection and silently regress it in the next platform upgrade.

## Failure modes: how v6 assessments mislead

The first failure is the false parity: the rulebase mirror exists, so the reviewer concludes parity -- but mirrored rules reference v4 object groups that silently have no v6 members, and the effective v6 policy is deny-everything or an any-any that slipped through a template; the recovery is object-resolution checks, not rule-count comparison. The sweep failure is the empty-segment trap: scanning a /64 that returns nothing because the segment is v6-disabled in practice, while a neighboring VLAN carries the entire v6 estate -- the recovery is enumerating every VLAN's v6 state from the switch configs before scanning anything. The guard failure is the opposite of the expected one: RA Guard is present, so the reviewer marks the control green -- but the policy was attached without a prefix list on trunk ports, and the uplink RAs that make the network work are one reconfiguration away from being dropped; the recovery is reviewing the guard policy scope (which ports, which prefixes), not its existence. The telemetry failure is the silent parser: the SIEM "receives" v6 events, but the parser truncates addresses at the first :: compression and all v6 correlation fails silently -- the recovery is a canary event walked end to end into the SIEM. And the reporting failure: writing the findings as exotic (rogue RA! extension headers!) when the client's actual risk concentrates in the boring half -- unwatched host firewalls on :: and an edge rulebase nobody reviewed. I once watched a client fund a first-hop security project while leaving the v6 edge rulebase at vendor default for another year, because the report led with the dramatic finding; the parity ledger now leads every report I write.

## The host-side half of the story

The network half gets the attention; the host half decides whether any of it holds. Each dual-stack host is a second, independent perimeter: OS firewalls configured only for v4 while management services bind to the unspecified address and answer on `::`, link-local addresses (fe80::/10) reachable from anywhere on the segment -- including from that guest VLAN with the rogue RA -- and management tooling that treats the IPv6 address as a different, unwatched interface to the same machine. During assessments I enumerate AAAA records and sweep for services bound to `::` on management VLANs; the repeat finding is SSH or a management web service reachable over an address that appears in no inventory. Dual-stack means every host runs two attack surfaces, and the second is almost always configured less, monitored less, and inventoried not at all.

## Detection: making the second protocol visible

The assessment closes by measuring whether the SOC can even see this protocol, because telemetry is where dual-stack inequality is starkest. Concrete practices: prove NetFlow/IPFIX v6 collection end to end with a canary connection, and verify the collector parsed it (the number of estates whose "flow monitoring" silently dropped v6 is the most reliable negative finding I have); confirm firewall logging for v6 denies ships to the SIEM with the same enrichment as v4; alert on RA sources per VLAN -- more than one RA originator on an access VLAN is a rogue-gateway event, detectable from the switch (RA guard violations log) or a passive tap; alert on new IPv6 prefixes appearing in routing and on AAAA records for internal names resolving externally. The honest posture statement I ask clients to adopt: every security claim about the network gets stated twice, once per address family, and any control that cannot answer for IPv6 is a gap, not an exception.

One carrier estate shows what happens when this stays invisible. The DDoS scrubbing, the ACL review, and the SOC runbooks were all built for IPv4, and the attack that actually disrupted them arrived over IPv6 paths nobody had added to the mitigation triggers. Nobody was negligent; the estate simply had two protocols and one security team for them, and the budget followed the protocol the team knew.

**Dual-stack security is one posture measured twice, and the second measurement is the honest one.**

## The dialectic: first-hop security done completely, and what still walks through

The strongest version of this defense: RA Guard with prefix lists on every access port, DHCPv6 Guard and ND inspection beside it, first-hop policies excluded from trunks and uplinks, the edge rulebase mirrored with resolved v6 object groups, NAC on both address families, flow collection verified by canary, and a parity ledger reviewed quarterly so drift gets caught. One estate I assessed ran the whole set, and the sibling model genuinely failed there: no rogue gateway, no default template, no second door. The bypass evolution moved from the link layer to the resolution layer: where first-hop security closes the segment, the attacker stops becoming the gateway and gets the host to resolve evil names -- AAAA records on internal DNS, or DNS64/NAT64 paths whose review lags the v4 NAT review by a decade. The second evolution is address-plan economics: privacy extensions churn host addresses, and every address-keyed allowlist the posture depends on decays silently unless it keys on identity instead. Where the defense genuinely holds: segment-level attacks, which are dead where RA Guard and ND inspection are real. Where it honestly loses: any control keyed on address stability, and every translation mechanism -- each one is a firewall rule written by an RFC, and I still find them unreviewed on estates that run everything else.

## End-to-end trace: one router advertisement, five hops to man-in-the-middle

Follow one artifact: a single ICMPv6 Router Advertisement, 120 bytes, sent by a compromised laptop at 03:14. Hop 1: the packet hits the access port; in a protected estate, RA Guard drops it here and the story ends -- this estate has none. Transition: port ingress to segment broadcast. Hop 2: every dual-stack host on the VLAN receives the RA announcing a high-preference router with a 1800-second lifetime. Hop 3: each host updates its default route list; the attacker's link-local wins for off-link traffic. Transition: hosts to attacker-controlled forwarding. Hop 4: the laptop forwards the traffic -- one sysctl makes Linux route -- and the MITM begins: DNS first, then credentials in cleartext flows. Hop 5: the switch logs nothing, because RA Guard violations are the only telemetry for this event and the feature is absent; the first human signal arrives as user complaints about latency, minutes later. Five hops, three seconds of attacker effort, zero network telemetry. The defense maps hop by hop: RA Guard kills hop 1, ND inspection constrains hop 3, switch-side RA logging makes hop 2 visible. The estate that ran the full set was safe here -- the estate that ran half of it was not, and half is the common deployment state.

## Actor tiers on the second perimeter

Script kiddie: runs a point-and-click rogue RA tool from a guest VLAN and takes the VLAN offline by forwarding badly -- defenders see a helpdesk spike about the internet being slow, and usually find the cause by port correlation days later. Organized intrusion set: never announces itself as a router; they use the unguarded v6 perimeter for lateral reach -- SSH to management addresses in no inventory -- and keep volume indistinguishable from background v6 noise the collector drops anyway. Advanced/resourced actor: prefers the estate's own transition mechanisms -- NAT64 paths, 6to4 remnants, tunnel brokers -- which cross the perimeter with protocol legitimacy no v4 rule ever reviewed, arriving from infrastructure the v4-trained runbooks do not name. What each tier predicts: outage tickets, then nothing -- the collector blind spot is the tier-two tell -- then flow records nobody baselined. The tier-two prediction should drive spending: v6 invisibility is not hypothetical, it is the exact condition the middle tier selects for.

## Detection engineering: the RA source alert

```yaml
title: Multiple IPv6 Router Advertisement Origins on Access VLAN
id: 6f3b9d24-8c1a-4e57-b2d0-9a4e1c7f3b62
status: stable
logsource:
    category: network
    product: cisco
detection:
    selection:
        message|contains: '%IPV6_RA_GUARD'
    condition: selection
```

Rendered against switch syslog from ports with RA Guard applied, paired with a passive-tap RA monitor for the ports where the feature is not yet deployed. False-positive budget: VLANs with multiple HSRP/VRRP members legitimately advertise -- I budget one originator per access VLAN plus the known infrastructure set; anything beyond is signal. On a correctly phased deployment its noise is near zero; the failure mode is deploying before the trunk exclusion is right, which floods it with uplink RAs and gets the rule muted -- exactly the wrong lesson. Phase the control and the rule together.

## What I would hunt next

Three surfaces the sibling model implies and that I have never seen assessed. First, the v6 side of cloud VPCs: link-local metadata addresses, IPv6 security groups, and the load balancer's dual-stack listeners each carry the same parity question, and cloud assessments are still v4-first. Second, the home-office sibling: remote users' dual-stack home routers forward corporate VPN traffic over a v6 path the corporate SOC has never seen, and split-tunnel policies written for v4 semantics may not cover it. Third, DNS64 synthesis: synthetic AAAA records are an evasion and logging blind spot in one feature -- I would hunt every resolver with DNS64 enabled and ask who reviewed it, because in my experience the answer is nobody, twice.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
