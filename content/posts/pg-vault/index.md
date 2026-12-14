---
title: "Coercing Auth from a Writable Share"
date: 2026-12-15T00:00:00+05:00
draft: false
categories: ["Proving Grounds"]
tags:
  [
    "active-directory",
    "vault",
    "netntlm",
    "coerced-authentication",
    "slinky",
    "responder",
    "sebackupprivilege",
    "evil-winrm",
    "smb",
  ]
description: "My writeup for Offensive Security Proving Grounds' Vault. Coercing a NetNTLM hash out of a writable SMB share with a malicious .lnk, cracking it to a WinRM shell, then abusing SeBackupPrivilege to read the proof file straight past its ACL."
showToc: true
---

This is my writeup for **Vault**, a Windows box from [Offensive Security Proving Grounds](https://www.offsec.com/labs/). It's an easy one, but it's a clean teaching box for two techniques worth having in muscle memory: **coercing authentication out of a writable share** (where a file nobody ever opens leaks a hash), and abusing **SeBackupPrivilege** to read a protected file without ever being an admin.

## The chain

1. **Recon** finds no web surface at all, so initial access has to come from a misconfiguration.
2. A **writable SMB share** is the door.
3. Plant a malicious **`.lnk`** so that _browsing_ the share coerces a **NetNTLM** hash to my Responder, no click required.
4. Signing is on, so relaying is out. **Crack** the hash instead.
5. The account is in **Remote Management Users**, which gives a **WinRM foothold**.
6. The shell holds **SeBackupPrivilege**, so I read `proof.txt` straight past its ACL.

Let's walk it.

## Recon

Same routine as always. I started blind, grabbed the IP, set up my environment, and kicked off AutoRecon in the background while I did other things, giving it around 5 minutes.

![AutoRecon running against the target](image.png)

Coming back to the results:

![The scan results, SMB open but no web endpoint](image-1.png)

The thing that stood out was what _wasn't_ there: **no web endpoint.** On a Windows box that usually means initial access won't come from a nice obvious web vuln. It's going to come from a **service misconfiguration**, most often something in SMB.

## The writable share

Sure enough, while reading the scan I noticed I could access a share named **`DocumentsShare`** with no credentials. No point overthinking it, so I went straight in.

![Accessing DocumentsShare anonymously](image-2.png)

> **A tip worth internalizing if `nxc` is your primary SMB tool.** Always test access **two ways**: `-u '' -p ''` _and_ `-u 'anyuser' -p ''`. They're not the same door. `-u '' -p ''` is a true **null (anonymous)** session. A real username with a **blank password** instead falls through to the **Guest** account (if it's enabled), or catches any account that literally has no password set. Plenty of boxes deny anonymous null but still allow guest, or the reverse, so checking only one will make you miss an open share. Cheap to test, easy to forget.

`DocumentsShare` turned out to be **empty**, but it was **writable**, and that's the real find. A writable share you can drop files into is a loaded gun.

## Coercing a hash with a malicious .lnk

Here's the technique, and why it works even though no one will ever "open" my file.

A Windows shortcut (`.lnk`) has an **icon location** field. If I set that icon to a **UNC path** pointing at _my_ machine (`\\MY_IP\share\whatever.ico`), then the moment Windows Explorer **renders the folder** containing that shortcut, it tries to fetch the icon over SMB. Fetching it means **authenticating** to my machine. So the victim doesn't have to click anything; simply _viewing_ the folder (which admins and automated processes do) fires off their credentials. What lands on my side is their **NetNTLMv2** response, which I can catch with **Responder**.

I've done a handful of these during CPTS prep, so this was a quick path for me. The fastest way to drop the malicious shortcut is `nxc`'s **`slinky`** module, which builds the `.lnk` with the icon pointing back at me and plants it in the share automatically.

First, Responder listening in another tab:

![Responder listening for incoming authentication](image-3.png)

Then planting the `.lnk` in the writable share with slinky:

![Planting the malicious .lnk with slinky](image-4.png)

Now I just wait for something to browse that folder. Shortly after, Responder caught the hash:

![Responder catching the NetNTLMv2 hash](image-5.png)

(Since I'm reproducing the box after solving it, Responder notes it has already seen this hash on the second run; it only prints a given hash once per session.)

![Responder reporting the hash as already captured on the second run](image-6.png)

## Relay or crack?

With a NetNTLM hash in hand there are two roads: **relay** it to another machine, or **crack** it offline. Relaying is the stronger move when it's available, since you authenticate _as the victim_ to a target without ever knowing the password, **but it only works if the target doesn't enforce SMB signing.** Here, **signing was required**, which slams the door on relaying, so I went with the offline crack:

![Cracking the NetNTLMv2 hash with hashcat](image-7.png)

hashcat chewed through it (NetNTLMv2 is mode `5600`) and gave me the cleartext password.

## Foothold via WinRM

Credentials in hand, I checked what they actually get me:

![The cracked account is a member of Remote Management Users](image-8.png)

The account sits in **Remote Management Users**, which is the group that grants **WinRM** access. That's a direct line to a shell with `evil-winrm`:

![Shell on the box via evil-winrm](image-9.png)

## Privilege check: the backup operator path

First thing on any Windows shell: `whoami /priv`. Vault handed me a few interesting ones:

- **`SeMachineAccountPrivilege`** lets you add machine accounts to the domain (useful for **RBCD** attacks). Not helpful for what I needed here.
- **`SeBackupPrivilege`** and **`SeRestorePrivilege`** are the juicy pair.

These two are the backup operator privileges, and they're powerful because they **bypass file ACLs by design**:

- **`SeBackupPrivilege`** is the right to **read any file on the system**, regardless of its DACL. It exists so backup software can copy files it was never explicitly granted access to. Abused, it lets you read anything you want: the `SAM` and `SYSTEM` registry hives, `NTDS.dit` on a DC, or simply a protected flag file. Common tooling is the `giuliano108` SeBackupPrivilege cmdlets, `robocopy /b`, or `diskshadow` plus copy.
- **`SeRestorePrivilege`** is the mirror image, the right to **write any file** past its DACL. Abused, you can overwrite protected files: swap out a service binary, drop a DLL where a privileged process will load it, or tamper with system files to escalate.

I only needed `proof.txt`, so the quickest route was `SeBackupPrivilege`, a straight **read** of the protected file. (If I'd wanted a full Administrator shell, the heavier path would've been to back up `SAM` plus `SYSTEM` or `NTDS`, extract the hashes, and pass the hash onward, but that's more than the flag requires.)

I pushed the [giuliano108 SeBackupPrivilege POC](https://github.com/giuliano108/SeBackupPrivilege) over using Penelope's web server, then used it to read the flag:

![Reading proof.txt with the SeBackupPrivilege POC](image-10.png)

And that's the box.

## Wrap-up

```
writable DocumentsShare   -> drop malicious .lnk (slinky)
folder browsed            -> NetNTLM coerced to Responder
SMB signing required      -> can't relay, so crack (hashcat)
cracked creds             -> Remote Management Users -> evil-winrm
SeBackupPrivilege         -> read proof.txt past its ACL
```

An easy one, but a tidy pairing of two classics. The lesson worth taking: a **writable share is not a small finding.** It's a coerced authentication primitive, because Windows will happily authenticate outbound to fetch a shortcut's icon. And on the privesc side, **`SeBackupPrivilege` turns "I can't read that file" into "I can read every file,"** no admin shell needed.

**Defensive notes:** don't hand out write access to shares that domain users browse; enforce **SMB signing** everywhere (it's what killed the relay path here, and would make the coercion far less useful); and treat **backup privileges** as the near admin capability they are. `SeBackup` and `SeRestore` on an account that isn't an administrator are effectively a read or write anything primitive.
