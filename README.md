# ADversary_Lab

Active Directory Attack Simulation & Detection Environment — a 6-month self-directed project covering AD enumeration, attack execution, and SOC-side detection, built on a home lab of **1x Windows Server 2019 DC + 2x Windows 10 clients + Kali**, monitored with **Elastic + Kibana over Tailscale**.

Every attack below gets its own writeup (see template at the bottom). Each writeup walks: concept → misconfiguration → attack → logs generated → detection rule → fix.

## Lab Topology

| Host | Role | Notes |
|---|---|---|
| `DC01` (Server 2019) | Domain Controller | Domain: `evilcorp.lab` (adapt to your existing domain name) |
| `WIN10-A` | Domain-joined client | Standard user + optional local admin for ACL/delegation scenarios |
| `WIN10-B` | Domain-joined client | Used as second hop for lateral movement writeups |
| `Elastic Server` (8GB Dell) | SOC stack | Elasticsearch + Kibana in Docker, reached over Tailscale |

Host machine will be the attack box.

> Run Elastic Agent on `DC01`, `WIN10-A`, and `WIN10-B`. Keep the Elastic stack itself off the DC/client hosts — it needs its own box.

---

## Part 1 — Attack Catalog

Attacks are grouped by category. **OSCP-relevant attacks are marked `[OSCP]`** — these are the ones directly tested in the AD set in PEN-200/the OSCP exam and are the highest-priority ones to cover first if your goal is cert-aligned skill building.

### A. Enumeration
- [ ] A1. Manual LDAP enumeration (users, groups, OUs, computers) `[OSCP]`
- [ ] A2. PowerView / NetExec enumeration `[OSCP]`
- [ ] A3. BloodHound collection and attack-path analysis `[OSCP]`
- [ ] A4. SMB null session / anonymous LDAP bind checks
- [ ] A5. SMB share enumeration (including hidden/admin shares) `[OSCP]`
- [ ] A6. Domain password policy enumeration
- [ ] A7. SPN enumeration (precursor to Kerberoasting)

### B. Credential Attacks (no network position needed)
- [ ] B1. Password spraying `[OSCP]`
- [ ] B2. AS-REP Roasting `[OSCP]`
- [ ] B3. Kerberoasting `[OSCP]`
- [ ] B4. Targeted Kerberoasting (after you already have a foothold)
- [ ] B5. GPP/cpassword extraction from SYSVOL `[OSCP]`
- [ ] B6. Credentials in scripts / LDAP attributes (description fields, etc.)

### C. Network-Based Attacks
- [ ] C1. LLMNR/NBT-NS poisoning with Responder `[OSCP]`
- [ ] C2. SMB relay (Responder + ntlmrelayx) `[OSCP]`
- [ ] C3. LDAP relay to dump a domain object or set a shadow credential
- [ ] C4. IPv6 / WPAD-based poisoning (stretch goal)

### D. Kerberos Attacks
- [ ] D1. Pass-the-Hash `[OSCP]`
- [ ] D2. Overpass-the-Hash (NTLM hash → Kerberos TGT) `[OSCP]`
- [ ] D3. Pass-the-Ticket `[OSCP]`
- [ ] D4. Golden Ticket `[OSCP]`
- [ ] D5. Silver Ticket `[OSCP]`
- [ ] D6. Diamond Ticket (stretch goal, more advanced than OSCP scope)

### E. ACL / Object Permission Abuse
- [ ] E1. GenericAll abuse (reset password / add to group) `[OSCP]`
- [ ] E2. GenericWrite abuse (targeted Kerberoasting / shadow creds)
- [ ] E3. WriteDACL abuse (grant yourself GenericAll, then chain)
- [ ] E4. WriteOwner abuse
- [ ] E5. ForceChangePassword abuse `[OSCP]`
- [ ] E6. AddSelf / AddMember to a privileged group `[OSCP]`
- [ ] E7. AdminSDHolder abuse (persistence angle)

### F. Delegation Attacks
- [ ] F1. Unconstrained delegation abuse (capture a TGT via printer bug / coercion) `[OSCP]`
- [ ] F2. Constrained delegation abuse (S4U2Self/S4U2Proxy) `[OSCP]`
- [ ] F3. Resource-Based Constrained Delegation (RBCD) `[OSCP]`
- [ ] F4. Shadow Credentials (msDS-KeyCredentialLink abuse)

### G. Privilege Escalation to Domain/Forest Compromise
- [ ] G1. DCSync `[OSCP]`
- [ ] G2. NTDS.dit extraction (via vssadmin/ntdsutil) `[OSCP]`
- [ ] G3. DNSAdmins group abuse (DLL injection into DNS service)
- [ ] G4. Backup Operators abuse
- [ ] G5. Machine Account Quota abuse (add a computer account, then RBCD)

### H. Lateral Movement
- [ ] H1. PsExec / smbexec / wmiexec `[OSCP]`
- [ ] H2. WinRM-based execution (Evil-WinRM) `[OSCP]`
- [ ] H3. Scheduled task-based remote execution
- [ ] H4. Token impersonation with incognito `[OSCP]`

### I. AD CS (stretch goal — only if you add a CA role)
- [ ] I1. ESC1 (misconfigured template, enrollee supplies SAN)
- [ ] I2. ESC4 (vulnerable template ACL)
- [ ] I3. ESC8 (NTLM relay to AD CS HTTP endpoint)

### J. Detection / Blue-Team Coverage (pair with every red attack above)
- [ ] J1. Kerberoasting detection (4769 with RC4, unusual SPN requests)
- [ ] J2. AS-REP Roasting detection (4768 without pre-auth)
- [ ] J3. DCSync detection (4662 with replication GUIDs by a non-DC)
- [ ] J4. Golden Ticket detection (4768/4769 anomalies, ticket lifetime)
- [ ] J5. Pass-the-Hash detection (4624 logon type 9/3 anomalies)
- [ ] J6. LLMNR/NBT-NS poisoning detection (network-layer, Zeek/Suricata if added later)
- [ ] J7. ACL modification monitoring (4662 on sensitive objects)
- [ ] J8. GPO modification monitoring (5136)

> **Scope note:** Items A–H plus their matching J entries are the realistic 6-month target (~24–28 writeups at a sustainable pace). I and the Diamond Ticket stretch are bonus if time allows.

---

## Part 2 — Misconfiguration Prerequisites per Attack

This is what you need to deliberately configure in **your own lab** to make each attack reproducible. Set these up once, note them in your lab's "misconfigurations" doc, and reference them per writeup.

### A. Enumeration
- **A1–A3:** No misconfiguration required — any domain-joined low-priv user account can enumerate. Create one plain domain user (`jdoe`) with no special rights for this.
- **A4:** On `DC01`, check `dSHeuristics` / anonymous access settings; by default modern AD blocks this, so you'd need to explicitly enable the "Anonymous Logon" pre-Windows 2000 compatible access group (not recommended outside a lab) to demonstrate it.
- **A5:** Create at least one SMB share on `DC01` or a client with `Everyone: Read` or misconfigured NTFS permissions, plus leave the default `ADMIN$`/`C$` shares enabled (default).
- **A6:** No misconfiguration needed — any authenticated user can read password policy.
- **A7:** Register at least one SPN on a service account (see B3 setup below) — this naturally supports A7 too.

### B. Credential Attacks
- **B1 (Password spraying):** Create 3–5 user accounts with a shared weak/seasonal password (e.g. `Welcome2026!`), and ensure account lockout threshold is either disabled or generous (lockout count ≥ 10) so spraying doesn't lock everyone out while you're testing.
- **B2 (AS-REP Roasting):** On one or more user accounts, uncheck **"Do not require Kerberos preauthentication"** is actually checked — i.e., enable "Does not require preauthentication" in the account's Account tab.
- **B3 (Kerberoasting):** Create a service account (e.g. `svc-sql`) and register an SPN on it: `setspn -A MSSQLSvc/dc01.evilcorp.lab:1433 svc-sql`. Give it a weak password so the cracked hash actually breaks.
- **B4 (Targeted Kerberoasting):** Same as B3, but requires you already hold GenericWrite over the target user (see E2) to force a weak-key SPN on demand.
- **B5 (GPP/cpassword):** Create a legacy Group Policy Preference (e.g. a "Drive Maps" or "Local Users and Groups" GPP) that embeds a local admin password — this is how it was done pre-MS14-025 patch. On a modern patched DC the GUI may block new GPP creation with embedded creds, so you may need to manually craft the `Groups.xml`/`Drives.xml` in SYSVOL with an encrypted `cpassword` attribute (the encryption key is public, that's the point of the vuln).
- **B6 (Scripts/LDAP attribute creds):** Put a plaintext password in a user's `description` attribute, and/or drop a logon script in SYSVOL containing a hardcoded credential.

### C. Network-Based Attacks
- **C1 (LLMNR/NBT-NS poisoning):** On `WIN10-A`/`WIN10-B`, confirm LLMNR is enabled (default) and NetBIOS over TCP/IP is not disabled (default in most lab builds). Intentionally mistype a share name from a client to trigger an LLMNR broadcast for Responder to catch.
- **C2 (SMB relay):** Disable SMB signing on at least one target machine (`WIN10-B`): via Local Security Policy → "Microsoft network server: Digitally sign communications (always)" → Disabled. SMB signing is required-by-default on DCs since late 2024-era patches, so relay to a DC itself may not work — relay to a client instead.
- **C3 (LDAP relay):** Ensure LDAP signing/channel binding is NOT enforced on `DC01` (default on older builds, but Server 2019 with recent patches may enforce it — check `ldapenforcechannelbinding` registry value and set to 0 for the lab).
- **C4 (IPv6/WPAD):** Leave IPv6 enabled with no DHCPv6 guard, and don't configure a WPAD exception — mostly a stretch-goal demo, not required for your core 6 months.

### D. Kerberos Attacks
- **D1 (Pass-the-Hash):** Just need a cracked/dumped NTLM hash of a local admin or domain user with local admin rights somewhere — no special misconfig, this is default NTLM behavior.
- **D2 (Overpass-the-Hash):** Same prerequisite as D1 — any valid NTLM hash of a domain account.
- **D3 (Pass-the-Ticket):** Capture a valid TGT/TGS first (e.g. via Mimikatz `sekurlsa::tickets` after any foothold) — no extra misconfig.
- **D4 (Golden Ticket):** Requires you to have already DCSync'd the `krbtgt` hash (see G1) — set that up first.
- **D5 (Silver Ticket):** Requires the NTLM hash of a service account (e.g. the `svc-sql` from B3) and its SPN.
- **D6 (Diamond Ticket):** Same prerequisite as D4, plus a legitimately-requested TGT to modify — advanced, optional.

### E. ACL / Object Permission Abuse
- **E1 (GenericAll):** In ADUC/PowerShell, grant a low-priv user (e.g. `jdoe`) `GenericAll` on another, more interesting user or group object (`Add-DomainObjectAcl` or via ADUC Security tab → Advanced).
- **E2 (GenericWrite):** Grant `jdoe` `GenericWrite` on a service account (ties into B4).
- **E3 (WriteDACL):** Grant `jdoe` `WriteDACL` on an OU or a privileged group.
- **E4 (WriteOwner):** Grant `jdoe` `WriteOwner` on a group object.
- **E5 (ForceChangePassword):** Grant `jdoe` the `ForceChangePassword` extended right on another user.
- **E6 (AddSelf/AddMember):** Grant `jdoe` `WriteProperty` on the `member` attribute of a privileged group (e.g. a custom "IT-Admins" group that itself has elevated rights — don't actually nest into real Domain Admins for your first pass, use a staged group so blast radius stays contained).
- **E7 (AdminSDHolder):** Modify the ACL on the `AdminSDHolder` container itself to grant `jdoe` rights, then wait for (or manually trigger) the SDProp process to propagate it to protected groups.

### F. Delegation Attacks
- **F1 (Unconstrained delegation):** On a computer object (ideally not the DC — stand up a third VM if you can, or reuse `WIN10-B`), enable **"Trust this computer for delegation to any service (Kerberos only)"** in its Delegation tab.
- **F2 (Constrained delegation):** On a service account, set **"Trust this user for delegation to specified services only"** with Kerberos-only, targeting e.g. CIFS on `DC01`.
- **F3 (RBCD):** Grant a computer account (or an account you control) `GenericWrite`/`WriteProperty` on the `msDS-AllowedToActOnBehalfOfOtherIdentity` attribute of a target computer object — or simply have `ms-DS-MachineAccountQuota` left at its default of 10, letting you add your own computer account to stage this.
- **F4 (Shadow Credentials):** Grant `jdoe` `GenericWrite` on a target object's `msDS-KeyCredentialLink` attribute (often bundled with E2's GenericWrite).

### G. Domain/Forest Compromise
- **G1 (DCSync):** Grant a non-DC account (e.g. `jdoe`) the `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All` extended rights at the domain root — this is the single misconfiguration that unlocks D4, D5 downstream, so set it up early and reuse it.
- **G2 (NTDS.dit extraction):** Requires local admin/SYSTEM on `DC01` — no AD misconfig beyond getting there via some other path above.
- **G3 (DNSAdmins):** Add `jdoe` to the built-in `DNSAdmins` group.
- **G4 (Backup Operators):** Add `jdoe` to `Backup Operators`.
- **G5 (Machine Account Quota):** Leave `ms-DS-MachineAccountQuota` at default (10) — no change needed, this is already there in most labs.

### H. Lateral Movement
- **H1–H3:** Just need local admin credentials on a target (from any attack above) — enable PsExec-style remote admin (`ADMIN$` share, default) and WinRM (`Enable-PSRemoting` on clients, often off by default on Win10 — turn it on).
- **H4 (Token impersonation):** Get a session as a user who has an interactively-logged-on privileged token cached on the same box (e.g. have a domain admin RDP into `WIN10-A` once, then compromise it afterward).

### I. AD CS (if you add this later)
- **I1 (ESC1):** Create a certificate template with "Supply in the request" enabled for SAN, and enrollment rights granted to low-priv users.
- **I2 (ESC4):** Grant `jdoe` `WriteDACL`/`WriteOwner` on a certificate template object itself.
- **I3 (ESC8):** Enable the default HTTP (not HTTPS) enrollment endpoint on the CA (`certsrv`), which is a common out-of-box CA install default.

---

## Part 3 — Writeup Template

Copy this into a new `.md` file per attack (e.g. `writeups/B3-kerberoasting.md`), fill every section, and link it from this README's attack table.

```markdown
# [Attack Name] — ADversary_Lab Writeup

**Category:** [A–J from the catalog]
**OSCP-relevant:** [Yes/No]
**Date:** [YYYY-MM-DD]
**Lab hosts involved:** [e.g. KALI → WIN10-A → DC01]

## 1. Concept

[2–4 paragraphs, first-year-engineering-student accessible, explaining what the
attack actually abuses — the protocol/permission/feature, and why it exists in
AD in the first place. No jargon without a one-line definition the first time
it's used.]

## 2. Misconfiguration Set Up

[Exact steps you took in YOUR lab to create the precondition — screenshots or
PowerShell commands. Reference the Part 2 table above but give YOUR actual
values: your domain name, account names, GPO names, etc.]

```powershell
# Example: exact command(s) used to create the misconfiguration
```

## 3. Attack Execution

[Step-by-step, with every command run and its output (trimmed to the relevant
lines). Include the tool and version used.]

```bash
# Example: attack command(s), one block per tool
```

**Result:** [What you obtained — a hash, a ticket, a shell, a password — and
proof it works, e.g. a DC shell, `secretsdump.py` output, a cracked password.]

## 4. Logs Generated

[Which Windows Event IDs fired, on which host, and what the key fields looked
like. Screenshot or paste the raw/relevant JSON from Kibana's Discover view.]

| Event ID | Host | Field(s) of interest | Value seen |
|---|---|---|---|
| | | | |

## 5. Detection Rule

[The Elastic (KQL/EQL) or Sigma rule you wrote or enabled, plus why it keys on
those fields instead of others — what would cause false positives, and how
you tuned around them.]

```yaml
# Sigma or Elastic detection rule here
```

**Tested against:** [Confirm the rule actually fired when you replayed the
attack — screenshot/alert ID from Kibana.]

## 6. Fix / Hardening

[The concrete remediation — e.g. remove the ACL, enable preauth, enforce SMB
signing, rotate krbtgt twice, restrict delegation — plus any trade-off it
introduces (what legitimate functionality might break).]

## 7. MITRE ATT&CK Mapping

- **Tactic:** [e.g. Credential Access]
- **Technique:** [e.g. T1558.003 — Kerberoasting]

## 8. References

- [Tool docs, Microsoft docs, original research the attack is based on]
```

---

## Suggested Repo Structure

```
ADversary_Lab/
├── README.md
├── writeups/
│   ├── A1-ldap-enumeration.md
│   ├── B3-kerberoasting.md
│   └── ...
├── detections/
│   ├── kerberoasting.sigma.yml
│   └── ...
└── lab-setup/
    ├── dc-build-notes.md
    ├── client-build-notes.md
    └── elastic-agent-install.md
```
