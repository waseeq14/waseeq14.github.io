---
title: "The Service Account That Wasn't Sysadmin: Silver Tickets to MSSQL RCE"
date: 2026-12-12
draft: false
categories: ["Proving Grounds"]
tags:
  [
    "active-directory",
    "nagoya",
    "kerberoasting",
    "silver-ticket",
    "mssql",
    "bloodhound",
    "dacl-abuse",
    "password-spraying",
    "seimpersonate",
  ]
description: "My writeup for Offensive Security Proving Grounds' Nagoya, from username harvesting and a themed password spray through a BloodHound DACL reset chain, a Kerberoasted svc_mssql account, and a forged silver ticket to MSSQL sysadmin, all the way to SYSTEM on the domain controller."
showToc: true
---

This is my writeup for **Nagoya**, an Active Directory box from [Offensive Security Proving Grounds](https://www.offsec.com/labs/). It's a great chain to get your hands dirty on, but the part I actually want to talk about is the twist in the middle: I cracked a SQL service account, authenticated to MSSQL with it... and still couldn't run a single command. The account that _runs_ the database isn't automatically an admin _inside_ the database. The way out of that is a **silver ticket**, and understanding why it works is the whole point of this post.

## The chain

Before the walk, here's the full path so you can see where each piece fits:

1. **Recon** : the Kerberos/LDAP/DNS combo gives it away as a DC; port 80 is the only real surface.
2. **Harvest usernames** from the company website, permute them, and validate against Kerberos.
3. **Themed password spray** (not `rockyou`) lands a first credential.
4. **Kerberoast** the service accounts and crack `svc_mssql`.
5. **BloodHound** reveals a `GenericAll` chain; forced password resets walk us to a user who can WinRM in → **foothold**.
6. MSSQL is listening on **localhost only**; tunnel in with ligolo.
7. The service account isn't SQL sysadmin, so **forge a silver ticket** as Administrator → sysadmin → `xp_cmdshell` RCE.
8. The command runs as the service identity, which holds `SeImpersonatePrivilege` → **GodPotato → SYSTEM**.

Six identities, one DC. Let's walk it.

---

## Recon

Like every box, I went in blind, and fired up AutoRecon to do the first sweep. Five minutes later I came back to the results:

![AutoRecon results for the target](image.png)

The port layout told the whole story before I touched anything. **Kerberos (88)** and **kpasswd (464)** open, alongside **LDAP (389)**, **DNS (53)**, and **SMB (445)**, that specific combination only shows up on a **Domain Controller**. The one non-infrastructure port that stood out was **80**. So I set up my environment first (hosts file, variables, the usual):

![Preparing the environment - hosts file and variables](image-1.png)

Before chasing the web, I ruled out the free wins: **anonymous SMB** sessions and **anonymous LDAP binds**. Both failed, so those were off the table for now. I also poked **DNS** on 53 for any extra hosts or domains and came up empty. That left port 80 as the obvious lead.

![Port 80 - the Nagoya Industries website](image-2.png)

## Harvesting and validating usernames

Port 80 served the website for **Nagoya Industries**, a (fictional) fishing company, and crucially, it had a **Team** page:

![The Team page listing employee names](image-3.png)

That page is gold on an AD box. A list of real employee names is a list of probable domain usernames; you just have to guess the format. So I scraped the names, fed them to **`username-anarchy`** to generate every plausible username permutation (`andrea.hayes`, `a.hayes`, `hayesa`, and so on), then ran that list through **`kerbrute userenum`** to find which ones actually exist in the domain:

![kerbrute validating which generated usernames are real domain accounts](image-4.png)

`kerbrute` is perfect here because it validates usernames **without a password**, the KDC responds differently to a real account than a fake one during pre-auth, so you can confirm valid users without ever triggering a failed-logon. I now had a clean list of real accounts.

## The spray that actually worked

My first instinct was the cheapest Kerberos win: check whether any of these accounts have **Kerberos pre-authentication disabled**, which would let me **AS-REP roast** and pull a crackable hash without credentials. I checked — none of them did. Dead end.

That left **password spraying**, and this is where people waste hours. The reflex is to point `rockyou.txt` at the user list, but on these company-themed AD labs that almost never works, ~95% of the time the password is built from words sitting right there on the website.

So instead of a giant wordlist, I built a tiny, targeted one. I pulled the themed words — `Nagoya`, `Japan`, `industries`, the year — and ran them through **`rsmangler`** to generate the realistic mutations an admin actually picks: capitalization plus a trailing year (`Nagoya2023`, `Nagoya2024`, `Japan2023`...). Then I sprayed that small list against the validated users with `netexec` and let it run:

```bash
# scrape site words, then mutate into spray candidates
rsmangler --file words.txt > sprays.txt
nxc smb $DIP -u users.txt -p sprays.txt --continue-on-success
```

About fifteen minutes in, a hit:

```
andrea.hayes:Nagoya2023
```

A capitalized company name and the year. Exactly the pattern, and exactly why the themed list beats `rockyou` every time here.

## Kerberoasting

With a valid credential in hand I re-enumerated SMB and LDAP — still nothing interesting on the shares — except one detail from an authenticated LDAP query: the domain had **three service accounts**.

![LDAP query revealing three service accounts](image-5.png)

Service accounts are a flashing light that says **Kerberoasting**. Any domain user can request a Kerberos service ticket (TGS) for an account that has an SPN, and that ticket is **encrypted with a key derived from the service account's password**. Request it, take it offline, and crack it — no special privileges needed. So I pulled the roastable hashes with Impacket and threw them at hashcat:

![Requesting and cracking the Kerberoast hashes](image-6.png)

One cracked: **`svc_mssql`**.

I enumerated SMB and LDAP yet again with the new account, found nothing new, and arrived at the last resort for an AD box that won't give you an obvious path: map the whole thing with **BloodHound**.

## BloodHound: the DACL reset chain

I ran `bloodhound-python` with `andrea.hayes`' credentials and started looking at relationships. Interestingly, `svc_mssql` led nowhere useful in the graph. But `andrea.hayes` had an **outbound control chain** that walked straight to a shell:

![The BloodHound GenericAll chain from andrea.hayes](image-7.png)

The chain:

```
andrea.hayes ──GenericAll──▶ Iain.White ──GenericAll──▶ Christopher.Lewis ──MemberOf──▶ Remote Management Users
```

This is **DACL abuse**. `GenericAll` over a user object is full control — including the right to **reset that user's password** without knowing the old one. So I don't need Iain's or Christopher's password; I can just _set_ them. And because the chain ends at a member of **Remote Management Users**, the final user can log in over **WinRM**.

Two resets with `bloodyAD`:

```bash
bloodyAD -u andrea.hayes -p Nagoya2023 -i $DIP set password Iain.White 'Passw0rd@123'
bloodyAD -u Iain.White   -p 'Passw0rd@123' -i $DIP set password Christopher.Lewis 'Passw0rd@123'
```

And now `Christopher.Lewis` can WinRM in:

![evil-winrm shell as Christopher.Lewis](image-8.png)

The `local.txt` was sitting in `C:\`:

![local.txt in the C: drive](image-9.png)

Foothold done. Now for SYSTEM and the proof flag.

## Finding MSSQL where I couldn't reach it

On the box as Christopher, I ran the usual privesc checks — privileges, group memberships, a hunt for stray credentials — and found nothing immediately useful. Then something clicked: there's a **`svc_mssql`** account in this domain, which strongly implies a **SQL Server service is actually running on this host**. It never showed up in my external scan, which means it's bound **internally only**. MSSQL's default port is **1433**, so I checked what was listening locally:

![netstat showing 1433 listening on localhost](image-10.png)

There it was — `127.0.0.1:1433`, listening. Invisible from outside, very much alive inside. And I had `svc_mssql`'s cracked password. The plan formed quickly: authenticate to MSSQL, abuse `xp_cmdshell` for RCE as the service account, catch a reverse shell, and since service accounts almost always hold `SeImpersonatePrivilege` — potato my way to SYSTEM.

But to even talk to that localhost-only port from my attack box, I needed a tunnel. So let's setup **ligolo-ng**.

MSSQL is bound to the victim's own loopback, so a normal subnet route won't reach it. ligolo has a dedicated trick for exactly this: the magic IP **`240.0.0.1`**, which maps to the connected agent's own `127.0.0.1`. I started the proxy, created the interface, ran the agent on the victim, and added the loopback route:

```bash
# attacker (proxy console)
interface_create --name ligolo
# ...after the agent connects and session is selected:
interface_add_route --name ligolo --route 240.0.0.1/32
tunnel_start --tun ligolo
```

![ligolo tunnel up with the 240.0.0.1 route](image-11.png)

Now `240.0.0.1:1433` on my machine _is_ the victim's local MSSQL.

## The caveat: authenticated, but not sysadmin

With the tunnel up, I pointed `impacket-mssqlclient` at it using `svc_mssql`'s password and hit the wall:

![Authenticated to MSSQL as svc_mssql, but only guest - no sysadmin](image-12.png)

I was **in**, but I was **not sysadmin**. No sysadmin means no `xp_cmdshell`, which means no RCE. Which felt wrong, isn't this the _SQL service account_?

After some digging (this [RedfoxSec deep dive on exploiting MSSQL](https://www.redfoxsec.com/blog/exploiting-ms-sql-servers-a-penetration-testers-deep-dive) is a great read), the picture cleared up. There are **two different identities that happen to share the name `svc_mssql`**:

- **`svc_mssql` as the local service identity** — the account the `sqlservr.exe` _process_ runs as. SQL Server adds this to the **sysadmin** role by default. But you only _become_ that identity by already having code execution on the host as it.
- **`svc_mssql` as a domain login over the network** — which is what I'm doing with `mssqlclient`. That's just an ordinary SQL login, and here it only had **public/guest**. Nothing.

So knowing the password gets me a _seat_ at the database, not _power_ inside it. The way to turn the seat into power is to stop logging in as the weak account entirely — and instead **present myself to the service as Administrator**. That's a silver ticket.

## The silver ticket to MSSQL sysadmin

Here's the concept, because it's the whole trick.

When a client accesses a Kerberos service, it presents a **service ticket (TGS)** that is **encrypted with the service account's own key** (its NT hash). The service decrypts that ticket with its own key and **trusts whatever is inside it** — specifically the **PAC**, which lists your username and your group SIDs. Crucially, the service does **not** phone the Domain Controller to validate the ticket. It trusts anything it can decrypt.

See the hole? I **already cracked `svc_mssql`'s password**, so I can derive its NT hash — which is the exact key the MSSQL service uses. That means I can **forge my own service ticket offline**, stuff the PAC with **Administrator / Domain Admins**, and the SQL service will accept it and map me to **sysadmin**. No DC involved, no Administrator password needed. That forged TGS is a **silver ticket** (silver = one forged service ticket for one SPN; a golden ticket would be a forged TGT from the `krbtgt` key that works everywhere).

So: NT hash of `svc_mssql` + the domain SID + the `MSSQL/...` SPN, impersonating `Administrator`:

```bash
# forge the ticket as Administrator for the MSSQL SPN
impacket-ticketer -nthash <svc_mssql_nthash> \
  -domain-sid <DOMAIN_SID> \
  -domain nagoya-industries.com \
  -spn MSSQL/nagoya.nagoya-industries.com \
  Administrator
```

![Forging the silver ticket with ticketer](image-13.png)

Kerberos authenticates by **hostname**, not IP, so the SPN name has to resolve to my tunnel. I pointed the DC's name at the magic IP in `/etc/hosts`:

```
240.0.0.1   nagoya.nagoya-industries.com
```

![/etc/hosts pointing the SPN hostname at the magic IP](image-14.png)

Then loaded the forged ticket and connected with Kerberos auth:

```bash
export KRB5CCNAME=Administrator.ccache
impacket-mssqlclient -k -no-pass nagoya.nagoya-industries.com
```

Bingo — this time I came in with **sysadmin**. From there, enabling `xp_cmdshell` turns the database into a command shell on the host.

## SYSTEM on the DC

With sysadmin and `xp_cmdshell`, I fired up **Penelope** as my handler and triggered a reverse shell out of the SQL service:

![Penelope catching the reverse shell](image-15.png)

![Shell established as the SQL service account](image-16.png)

And the shell landed exactly where I expected — running as the **SQL service identity** (`NT AUTHORITY\NETWORK SERVICE`). Checking privileges confirmed the final piece:

![whoami /priv showing SeImpersonatePrivilege enabled](image-17.png)

**`SeImpersonatePrivilege`** was enabled — exactly what I'd been betting on since I saw the service account. This privilege lets a process impersonate the security context of other tokens, and the entire **potato** family (JuicyPotato, PrintSpoofer, GodPotato) abuses it to impersonate the one token that matters: `NT AUTHORITY\SYSTEM`. I uploaded **GodPotato**, ran it inside the Penelope shell, and read the flag as SYSTEM:

```powershell
./GodPotato-NET4.exe -cmd "cmd /c type C:\Users\Administrator\Desktop\proof.txt"
```

![GodPotato impersonating SYSTEM and reading proof.txt](image-18.png)

`proof.txt` as SYSTEM on the Domain Controller. Box done.

## Wrap-up

The full chain, start to finish:

```
website Team page        -> employee names (username-anarchy)
kerbrute userenum        -> valid domain accounts
themed spray (rsmangler) -> andrea.hayes : Nagoya2023
Kerberoast               -> crack svc_mssql
BloodHound GenericAll    -> reset Iain.White -> reset Christopher.Lewis
Christopher.Lewis        -> WinRM foothold -> local.txt
MSSQL on 127.0.0.1:1433  -> ligolo 240.0.0.1 tunnel
svc_mssql login          -> only guest (NOT sysadmin)
silver ticket (as Admin) -> MSSQL sysadmin -> xp_cmdshell
SQL service + SeImperson -> GodPotato -> SYSTEM -> proof.txt
```

The lesson I'm taking from Nagoya is the one hiding in the middle: **owning a service account's password is not the same as owning the service.** The password gets you in the door as a nobody; the account's _hash_ is the real key, because it lets you forge a privileged identity the service will trust blindly. The database never asked the DC whether I was really Administrator — it just trusted a ticket it could decrypt.

**Defensive notes:** this chain is a stack of least-privilege failures, a weak, guessable themed password; service accounts with crackable (non-managed) passwords and SPNs; `GenericAll` DACLs handed out across user objects; and `SeImpersonatePrivilege` on a service account. Group Managed Service Accounts (gMSAs) kill the Kerberoast-and-forge path outright, and tightening object ACLs breaks the BloodHound chain before it starts.
