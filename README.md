# IPv6 Security Assessment: one network, two maturity levels, and the attacker picks the sibling

A laptop with a stock Linux install became the default gateway for every dual-stack host in the broadcast domain in under a minute. Guest VLAN. I have sat there and watched it happen on a network whose IPv4 controls were meticulous. Every IPv6 assessment produces the same core observation: the network's real posture is determined by the protocol the security team stopped thinking about in 2010. My thesis is that dual-stack estates are not two networks bolted together -- they are one network with two different levels of operational maturity, and attackers route their activity through the younger, less watched sibling. The IPv4 side has a decade of tooling, ACL review, and SOC detection content; the v6 side usually has a SLAAC handout, a template firewall rule, and hope.

## The sibling protocol: a mental model

The organizing model I carry into dual-stack reviews I call the sibling protocol: IPv6 is not a newer version of your network, it is a sibling raised with a fraction of the discipline, living in the same house, with a copy of the keys. The sibling model makes three predictions assessments confirm every time. First, control parity is an illusion: every IPv4 control exists because someone iterated on it for a decade, and the v6 sibling has the same control names attached to whatever the vendor defaulted. Second, attacker economics select the sibling: given two doors into the same house, the one with less logging, less filtering, and no detection content is not a preference, it is arithmetic. Third, the sibling drifts: v6 posture diverges from v4 over time even where they started equal. The report is a parity ledger -- control by control, what the v4 sibling has that the v6 sibling lacks -- because that ledger lets a network team close the gap systematically instead of chasing anecdotes.

## Dual-stack blind spots are structural, not accidental

The first thing to establish in any assessment is which controls are protocol-aware and which are not. Firewall policy is the classic case: teams write rules in IPv4, then enable IPv6 on the same interface and let the vendor default apply. Some firewall platforms historically shipped permissive implicit IPv6 rules, and even where they did not, the rulebase review process is almost always IPv4 muscle memory. The same logic applies to IDS signatures, NAC enrollment, NetFlow collection, and the SIEM parsers that quietly drop IPv6 extension headers they do not understand. The discovery pass is mechanical: enumerate every interface, every rulebase, every collector, and ask the v6 question of each:

```bash
ip -6 addr show; ip -6 route show
nmap -6 -sT -p 22,80,443,3389,8080 2001:db8:f00d::/64 --open    # the /64 sweeps in minutes
dig AAAA gateway.corp.local +short    # what the DNS says about the second perimeter
```

What this means structurally: the IPv6 perimeter is often the same topology with materially less inspection, so the attacker's economic calculation is trivial. Testing an estate by drilling the IPv4 wall while ignoring IPv6 is a security assessment of one half of a house. And the 128-bit address space is not a defense -- a /64 contains more addresses than the entire IPv4 internet, but hosts cluster around low interface identifiers (::1, ::20, ::100) and DHCPv6 leases and ND caches make enumeration cheap once you are on the segment.

## Neighbor discovery replaces ARP, and the attacks come with it

IPv6's control plane runs over ICMPv6, and that changes the L2 threat model. Router Advertisements (RA) are how hosts learn their default gateway; nothing in the base protocol authenticates them. Rogue RA -- an attacker's host announcing itself as a router with the highest preference -- is the IPv6 equivalent of a rogue DHCP server, except it often works even on networks where DHCP snooping and ARP inspection are deployed, because those features protect IPv4 constructs. The mitigations exist and are nameable: RA Guard on access ports, DHCPv6 Guard, ND inspection, first-hop security features in the switch. The assessment finding is how rarely they are actually enabled, especially on access layers that predate the IPv6 deployment:

```
interface GigabitEthernet1/0/24
 description ACCESS-PORT
 ipv6 nd raguard attach-policy HOST-POLICY
 ipv6 dhcp guard attach-policy HOST-POLICY
 ipv6 nd inspection attach-policy HOST-POLICY
```

The L2 trust model was rebuilt for IPv6 and the rebuild was left out of the rollout. The campus's most basic isolation assumption is false for half its address family.

## DHCPv6, SLAAC, and the address plan nobody can read

Address management is a security function delegated to whatever was easiest. Where SLAAC is used with privacy extensions, addresses churn and any allowlist keyed on IPv6 address is dead on arrival; where static plans are used, the plan itself is a reconnaissance gift because interface identifiers like `::20` for a firewall or `::1` for a gateway are guessable and scannable. Neither is wrong by itself, but the choice determines which defenses are even possible. DHCPv6 adds its own split: a network can run stateful DHCPv6 while hosts still self-configure via SLAAC, and DNS registration commonly follows only the DHCP path, which means inventory tools that trust DNS have never seen a large fraction of the live addresses. The uncomfortable conclusion: on most dual-stack estates, nobody can enumerate the IPv6 host population accurately, including the owner -- and un-inventoried address space is where shadow services live.

## Legacy filtering assumptions do not survive the transition

The most expensive findings come from security controls written for IPv4 semantics. ACLs matching on protocol and port mostly translate, but assumptions about fragmentation do not: IPv6 forbids intermediate router fragmentation, so fragment attacks arrive only from the source host, yet many edge filters still mishandle IPv6 extension header chains, and dropping all packets with extension headers (a common shortcut) breaks PMTUD and legitimate mobile traffic while giving a false sense of strictness. PMTUD failure itself is the quieter issue -- IPv4's "don't fragment" behavior has no IPv6 equivalent, so black-holing ICMPv6 type 2 (Packet Too Big) at the edge produces the classic "small pings work, real traffic dies" diagnosis that wastes client hours. And the transition technologies -- dual-stack lite, 6to4 remnants, NAT64/DNS64 at carrier scale -- punch paths through IPv4 security policy that were never reviewed as network paths. My rule: every tunnel or translation mechanism is a firewall rule written by an RFC, and it needs the same review. The parity table that structures the report:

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

The network half of IPv6 gets the attention; the host half decides whether any of it holds. Each dual-stack host is a second, independent perimeter: operating-system firewalls configured only for IPv4 while management services bind to the unspecified address and answer on `::`, link-local addresses (fe80::/10) reachable from anywhere on the segment -- including from that guest VLAN with the rogue RA -- and management tooling that treats the IPv6 address as a different, unwatched interface to the same machine. During assessments I enumerate AAAA records and sweep for services bound to `::` on management VLANs; the repeat finding is SSH or a management web service reachable over an address that appears in no inventory. Dual-stack means every host runs two attack surfaces, and the second is almost always configured less, monitored less, and inventoried not at all.

## Detection: making the second protocol visible

The assessment closes by measuring whether the SOC can even see this protocol, because telemetry is where dual-stack inequality is starkest. Concrete practices: prove NetFlow/IPFIX v6 collection end to end with a canary connection, and verify the collector parsed it (the number of estates whose "flow monitoring" silently dropped v6 is the most reliable negative finding I have); confirm firewall logging for v6 denies ships to the SIEM with the same enrichment as v4; alert on RA sources per VLAN -- more than one RA originator on an access VLAN is a rogue-gateway event, detectable from the switch (RA guard violations log) or a passive tap; alert on new IPv6 prefixes appearing in routing and on AAAA records for internal names resolving externally. The honest posture statement I ask clients to adopt: every security claim about the network gets stated twice, once per address family, and any control that cannot answer for IPv6 is a gap, not an exception.

One carrier estate shows what happens when this stays invisible. The DDoS scrubbing, the ACL review, and the SOC runbooks were all built for IPv4, and the attack that actually disrupted them arrived over IPv6 paths nobody had added to the mitigation triggers. Nobody was negligent; the estate simply had two protocols and one security team for them, and the budget followed the protocol the team knew.

**Dual-stack security is one posture measured twice, and the second measurement is the honest one.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
