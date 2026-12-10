# IPv6 Security Assessment: one network, two maturity levels, and the attacker picks the sibling

A laptop with a stock Linux install became the default gateway for every dual-stack host in the broadcast domain in under a minute. Guest VLAN. I have sat there and watched it happen on a network whose IPv4 controls were meticulous. Every IPv6 assessment produces the same core observation: the network's real posture is determined by the protocol the security team stopped thinking about in 2010. My thesis is that dual-stack estates are not two networks bolted together -- they are one network with two different levels of operational maturity, and attackers route their activity through the younger, less watched sibling. The IPv4 side has a decade of tooling, ACL review, and SOC detection content. The IPv6 side usually has a /64 handed out by SLAAC, a stateful firewall rule someone imported from a template, and hope.

## Dual-stack blind spots are structural, not accidental

The first thing to establish in any assessment is which controls are protocol-aware and which are not. Firewall policy is the classic case: teams write rules in IPv4, then enable IPv6 on the same interface and let the vendor default apply. Some firewall platforms historically shipped permissive implicit IPv6 rules, and even where they did not, the rulebase review process -- who reviews, what they look for -- is almost always IPv4 muscle memory. The same logic applies to IDS signatures, NAC enrollment, NetFlow collection, and the SIEM parsers that quietly drop IPv6 extension headers they do not understand. The discovery pass is mechanical: enumerate every interface, every rulebase, every collector, and ask the v6 question of each:

```bash
ip -6 addr show; ip -6 route show
nmap -6 -sT -p 22,80,443,3389,8080 2001:db8:f00d::/64 --open    # the /64 sweeps in minutes
dig AAAA gateway.corp.local +short    # what the DNS says about the second perimeter
```

What this means structurally: the IPv6 perimeter is often the same topology with materially less inspection, which means the attacker's economic calculation is trivial. Testing an estate by drilling the IPv4 wall while ignoring IPv6 is a security assessment of one half of a house. And the 128-bit address space is not a defense -- a /64 contains more addresses than the entire IPv4 internet, but hosts cluster around low interface identifiers (::1, ::20, ::100) and DHCPv6 leases and ND caches make enumeration cheap once you are on the segment.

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

Address management is a security function that gets delegated to whatever was easiest. Where SLAAC is used with privacy extensions, addresses churn and any allowlist keyed on IPv6 address is dead on arrival; where static plans are used, the plan itself is a reconnaissance gift because interface identifiers like `::20` for a firewall or `::1` for a gateway are guessable and scannable. Neither is wrong by itself, but the choice determines which defenses are even possible. DHCPv6 adds its own split: a network can run stateful DHCPv6 while hosts still self-configure via SLAAC, and DNS registration commonly follows only the DHCP path, which means inventory tools that trust DNS have never seen a large fraction of the live addresses. The uncomfortable conclusion: on most dual-stack estates, nobody can enumerate the IPv6 host population accurately, including the owner -- and un-inventoried address space is where shadow services live.

## Legacy filtering assumptions do not survive the transition

The most expensive findings come from security controls written for IPv4 semantics. ACLs matching on protocol and port mostly translate, but assumptions about fragmentation do not: IPv6 forbids intermediate router fragmentation, so fragment attacks arrive only from the source host, yet many edge filters still mishandle IPv6 extension header chains, and dropping all packets with extension headers (a common shortcut) breaks PMTUD and legitimate mobile traffic while giving a false sense of strictness. PMTUD failure itself is the quieter issue -- IPv4's "don't fragment" clearing behavior has no IPv6 equivalent, so black-holing ICMPv6 type 2 (Packet Too Big) at the edge produces the classic "small pings work, real traffic dies" diagnosis that wastes client hours. And the transition technologies -- dual-stack lite, 6to4 remnants, NAT64/DNS64 at carrier scale -- punch paths through IPv4 security policy that were never reviewed as network paths. My rule: every tunnel or translation mechanism is a firewall rule written by an RFC, and it needs the same review. The controls-versus-reality table that structures the report:

| Control | IPv4 state | IPv6 state (typical finding) | Attacker value |
|---|---|---|---|
| edge rulebase | reviewed, default-deny | vendor default or unreviewed mirror | high |
| RA/dhcp guard | n/a (DHCP snooping) | absent on most access layers | rogue gateway |
| NAC enrollment | 802.1X enforced | v6 associates unauthenticated | bypass of NAC |
| flow collection | NetFlow complete | v6 templates missing or partial | invisibility |
| SIEM parsing | tuned | extension headers dropped | evasion |
| host firewall | configured | v6 rules empty, services on :: | second door per host |

## The host-side half of the story

The network half of IPv6 gets the attention; the host half decides whether any of it holds. Each dual-stack host is a second, independent perimeter: operating-system firewalls that are configured only for IPv4 rules while management services bind to the unspecified address and answer on `::`, link-local addresses (fe80::/10) reachable from anywhere on the segment -- including from that guest VLAN with the rogue RA -- and management tooling that treats the IPv6 address as a different, unwatched interface to the same machine. During assessments I enumerate AAAA records and sweep for services bound to `::` on management VLANs; the repeat finding is SSH or a management web service reachable over an address that appears in no inventory. Dual-stack means every host runs two attack surfaces, and the second one is almost always configured less, monitored less, and inventoried not at all -- so an attacker who cannot pick the lock picks the other door on the same wall.

## Detection: making the second protocol visible

The assessment closes by measuring whether the SOC can even see this protocol, because telemetry is where dual-stack inequality is starkest. Concrete practices: prove NetFlow/IPFIX v6 collection end to end with a canary connection, and verify the collector parsed it (the number of estates whose "flow monitoring" silently dropped v6 is the most reliable negative finding I have); confirm firewall logging for v6 denies ships to the SIEM with the same enrichment as v4; alert on RA sources per VLAN -- more than one RA originator on an access VLAN is a rogue-gateway event, and it is detectable from the switch (RA guard violations log) or from a passive monitoring tap; alert on new IPv6 prefixes appearing in routing and on AAAA records for internal names resolving externally. The honest posture statement I ask clients to adopt: every security claim about the network gets stated twice, once per address family, and any control that cannot answer for IPv6 is a gap, not an exception.

One carrier estate shows what happens when this stays invisible. The DDoS scrubbing, the ACL review, and the SOC runbooks were all built for IPv4, and the attack that actually disrupted them arrived over IPv6 paths nobody had added to the mitigation trigger conditions. Nobody was negligent; the estate simply had two protocols and one security team for them, and the budget followed the protocol the team knew.

Dual-stack security is not two configurations -- it is one posture measured twice, and the second measurement is the honest one.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
