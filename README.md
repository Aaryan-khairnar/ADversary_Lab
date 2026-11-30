# ADversary_Lab
Active Directory Attack Simulation &amp; Detection Environment - Red Team and SOC writeups

# Checklist

## **1. Active Directory Fundamentals**

- [Windows Server architecture](1_Active_Directory_Fundamentals/Windows_Server_architecture.md)
- [Active Directory Domain Services (AD DS)](1_Active_Directory_Fundamentals/AD_DS.md)
- [Domain Controllers (DCs)](1_Active_Directory_Fundamentals/DCs.md)
- [Domains, trees and forests](1_Active_Directory_Fundamentals/Domains_trees_forests.md)
- [Organizational Units (OUs)](1_Active_Directory_Fundamentals/OU.md)
- [AD objects and attributes](1_Active_Directory_Fundamentals/AD_objects_attributes.md)
- [Users, computers and groups](1_Active_Directory_Fundamentals/Users_Computers_Groups.md)
- Security Identifiers (SIDs)
- Relative Identifiers (RIDs)
- Group scopes: Domain Local, Global, Universal
- Security descriptors
- Access Control Lists (ACLs)
- Discretionary ACLs (DACLs)
- System ACLs (SACLs)
- Group Policy Objects (GPOs)
- SYSVOL and NETLOGON
- Domain trusts
- Forest trusts
- Active Directory replication
- FSMO roles
- Global Catalog

## **2. Windows and AD Authentication**

- Windows authentication architecture
- NTLM authentication
- NTLM challenge-response
- NTLMv1 vs NTLMv2
- Kerberos authentication
- Kerberos KDC
- Authentication Service (AS)
- Ticket Granting Service (TGS)
- Ticket Granting Ticket (TGT)
- Service Principal Names (SPNs)
- Kerberos pre-authentication
- Kerberos PAC
- Kerberos encryption types
- AES and RC4
- LDAP authentication
- LDAP signing
- LDAP channel binding
- SMB authentication
- Pass-through authentication
- Credential storage in Windows
- LSASS and Windows credential handling
- Windows access tokens

## **3. AD Network Services and Protocols**

- DNS and AD-integrated DNS
- DNS SRV records
- LDAP
- LDAPS
- SMB
- NetBIOS
- RPC
- Kerberos
- NTLM
- Global Catalog
- DHCP and domain networking
- Windows Remote Management (WinRM)
- Windows Management Instrumentation (WMI)
- Remote Desktop Protocol (RDP)
- Active Directory Certificate Services (AD CS)
- Netlogon
- MS-RPRN
- MS-EFSRPC

## **4. AD Enumeration**

- Domain discovery
- Domain Controller discovery
- DNS enumeration
- LDAP RootDSE enumeration
- LDAP base DN discovery
- LDAP search filters
- LDAP object enumeration
- User enumeration
- Group enumeration
- Computer enumeration
- OU enumeration
- SPN enumeration
- Privileged account enumeration
- Nested group enumeration
- Domain password policy enumeration
- Domain trust enumeration
- GPO enumeration
- SYSVOL enumeration
- SMB share enumeration
- SMB permission enumeration
- SMB signing assessment
- Anonymous LDAP access checks
- SMB null session checks
- BloodHound data collection
- PowerView enumeration
- NetExec enumeration
- Impacket enumeration

## **5. Basic Credential Attacks**

- Password spraying
- Password guessing
- Default credential discovery
- Weak password identification
- Password reuse
- Username enumeration
- AS-REP Roasting
- Kerberoasting
- Targeted Kerberoasting
- GPP password extraction
- Password discovery in LDAP attributes
- Password discovery in SYSVOL
- Credential discovery in scripts
- Credential discovery in configuration files
- gMSA password exposure

## **6. NTLM and Network-Based Attacks**

- LLMNR poisoning
- NBT-NS poisoning
- WPAD poisoning
- NTLM hash capture
- NTLM relay fundamentals
- SMB relay
- LDAP relay
- HTTP relay
- SMB signing bypass conditions
- LDAP signing weaknesses
- LDAP channel binding weaknesses
- IPv6 DNS takeover
- Authentication coercion
- PrinterBug
- PetitPotam
- DFSCoerce
- NTLM downgrade
- NTLM relay attack-path analysis

## **7. Kerberos Attacks**

- Kerberoasting
- AS-REP Roasting
- Targeted Kerberoasting
- Pass-the-Ticket
- Pass-the-Hash
- Overpass-the-Hash
- Unconstrained delegation abuse
- Constrained delegation abuse
- Resource-Based Constrained Delegation (RBCD)
- S4U2Self abuse
- S4U2Proxy abuse
- SPN manipulation
- SPN-Jacking
- Golden Ticket
- Silver Ticket
- Diamond Ticket
- Sapphire Ticket
- Bronze Bit attack
- Kerberos encryption downgrade analysis
- Kerberos ticket forgery detection

## **8. AD Privilege Escalation**

- Group membership abuse
- Nested group privilege escalation
- GenericAll abuse
- GenericWrite abuse
- WriteDACL abuse
- WriteOwner abuse
- ForceChangePassword abuse
- AddMember abuse
- ResetPassword permission abuse
- AdminSDHolder abuse
- DCSync
- DCShadow
- SID History abuse
- Machine Account Quota abuse
- Shadow Credentials
- DNSAdmins abuse
- Backup Operators abuse
- Server Operators abuse
- Account Operators abuse
- Print Operators abuse
- Certificate-based privilege escalation
- GPO-based privilege escalation

## **9. Delegation Attacks**

- Kerberos delegation fundamentals
- Unconstrained delegation
- Constrained delegation
- Protocol transition
- Resource-Based Constrained Delegation
- Delegation enumeration
- Delegation misconfiguration discovery
- S4U2Self
- S4U2Proxy
- Delegation abuse through computer accounts
- Delegation abuse through service accounts
- Cross-domain delegation considerations
- Delegation attack-path analysis
- Delegation hardening and detection

## **10. ACL and Object Permission Attacks**

- Security descriptor analysis
- DACL enumeration
- ACE enumeration
- Inherited permissions
- Non-inherited permissions
- GenericAll
- GenericWrite
- WriteDACL
- WriteOwner
- ForceChangePassword
- AddMember
- AllExtendedRights
- Self-Membership
- Validated write permissions
- Computer object ACL abuse
- User object ACL abuse
- Group object ACL abuse
- OU ACL abuse
- GPO ACL abuse
- AdminSDHolder permission abuse
- BloodHound ACL attack paths

## **11. Active Directory Certificate Services (AD CS)**

- AD CS architecture
- Certificate Authorities
- Certificate templates
- Certificate enrollment
- Certificate-based authentication
- SAN manipulation
- Enrollment permissions
- Certificate template permissions
- ESC1
- ESC2
- ESC3
- ESC4
- ESC5
- ESC6
- ESC7
- ESC8
- ESC9
- ESC10
- ESC11
- ESC13
- ESC14
- ESC15
- Certificate theft and reuse
- Certificate persistence
- AD CS attack-path analysis
- AD CS detection and remediation

## **12. Lateral Movement**

- Lateral movement fundamentals
- Pass-the-Hash
- Pass-the-Ticket
- Remote SMB execution
- WinRM execution
- WMI execution
- Remote service creation
- Scheduled task execution
- RDP-based lateral movement
- PsExec
- Windows remote management
- Credential reuse across machines
- Local administrator password reuse
- Remote privilege escalation
- Lateral movement through GPO
- Lateral movement through delegation
- Lateral movement detection

## **13. Domain and Forest Compromise**

- Domain Admin compromise
- Enterprise Admin compromise
- Domain Controller compromise
- NTDS.dit extraction
- SYSTEM hive extraction
- NTDS credential analysis
- DCSync-based credential extraction
- KRBTGT hash compromise
- Golden Ticket creation
- Domain trust abuse
- Child-to-parent domain escalation
- Parent-to-child domain attack paths
- Cross-domain Kerberos attacks
- Forest trust abuse
- SID filtering
- Selective authentication
- Forest-level privilege escalation
- Domain persistence mechanisms

## **14. Advanced Persistence**

- Golden Ticket persistence
- Silver Ticket persistence
- AdminSDHolder persistence
- Skeleton Key
- DCShadow
- Shadow Credentials persistence
- Malicious GPO persistence
- Certificate-based persistence
- SID History persistence
- Rogue domain account persistence
- Delegation-based persistence
- DSRM account abuse
- Service account persistence
- Scheduled task persistence

## **15. Windows and AD Vulnerability Exploitation**

- Zerologon (CVE-2020-1472)
- noPac (CVE-2021-42278 / CVE-2021-42287)
- PrintNightmare (CVE-2021-34527)
- EternalBlue (MS17-010)
- PetitPotam-related attack paths
- AD CS NTLM relay vulnerabilities
- Windows Print Spooler vulnerabilities
- Netlogon vulnerabilities
- Kerberos implementation vulnerabilities
- SMB vulnerabilities
- RPC vulnerabilities
- Patch and version enumeration
- Vulnerability validation
- Exploit precondition analysis

## **16. Additional Enterprise Infrastructure Attacks**

- Microsoft Configuration Manager (SCCM) abuse
- WSUS misconfiguration abuse
- PXE boot credential exposure
- Exchange and AD integration attacks
- Azure AD Connect / Entra Connect credential exposure
- Microsoft Entra hybrid identity attacks
- ADFS misconfiguration
- Federation trust abuse
- Certificate infrastructure compromise
- Enterprise DNS abuse
- Enterprise backup infrastructure abuse
- Service account compromise
- Virtualization infrastructure attack paths

## **17. Active Directory Detection and Defence**

- Windows Security Event Logs
- Domain Controller event analysis
- Kerberos event monitoring
- NTLM event monitoring
- LDAP query monitoring
- Account lockout monitoring
- Password spraying detection
- Kerberoasting detection
- AS-REP Roasting detection
- DCSync detection
- Golden Ticket detection
- Pass-the-Hash detection
- NTLM relay detection
- Lateral movement detection
- GPO modification monitoring
- ACL modification monitoring
- AD CS abuse detection
- Delegation configuration monitoring
- Privileged group modification monitoring
- Sysmon configuration and analysis
- Windows Defender for Identity
- Microsoft Sentinel
- Elastic Security
- Sigma rules for AD attacks
- MITRE ATT&CK mapping

## **18. Python AD Pentesting Framework Development**

- Python networking fundamentals
- Python LDAP programming with ldap3
- Python SMB programming
- Kerberos protocol fundamentals
- Impacket library internals
- LDAP search implementation
- DNS enumeration module
- Domain Controller discovery module
- User enumeration module
- Group enumeration module
- Computer enumeration module
- SPN enumeration module
- Password policy assessment module
- Kerberos misconfiguration detection
- SMB security assessment module
- ACL analysis module
- Delegation assessment module
- AD CS assessment module
- GPO assessment module
- LAPS assessment module
- gMSA assessment module
- Attack-path graph generation
- Finding severity classification
- Evidence collection
- JSON output
- HTML report generation
- Logging and error handling
- Unit testing
- Integration testing
- False-positive testing
- Documentation and installation guide

