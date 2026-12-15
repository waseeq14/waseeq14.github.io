---
title: "From a URL Field to a Readable gMSA"
date: 2026-12-15
draft: false
categories: ["Proving Grounds"]
tags:
  [
    "active-directory",
    "heist",
    "netntlm",
    "winhttp",
    "responder",
    "gmsa",
    "serestoreprivilege",
    "evil-winrm",
  ]
description: "My writeup for Offensive Security Proving Grounds' Heist. A URL input field that fetches with WinHTTP coerces a NetNTLM hash, which cracks to a WinRM foothold; a readable gMSA password then hands over a service account, whose SeRestorePrivilege finishes the box."
showToc: true
---

This is my writeup for **Heist**, a Windows AD box from [Offensive Security Proving Grounds](https://www.offsec.com/labs/). It's a technique rich one, and three things make it a great teaching box: coercing authentication out of a **server side URL fetcher**, reading a **gMSA** password to take over a service account, and finishing with **SeRestorePrivilege**. If you've read my [Vault writeup](/posts/pg-vault/), you'll notice Heist is its sibling, same forced authentication family, same backup operator finish, just a different flavour of each.

## The chain

1. **Recon** points at a web app on port 8080; SMB and LDAP give nothing anonymous.
2. The app has a field that **fetches a URL server side**., it's a coercion primitive.
3. Pointed at my **Responder**, the app authenticates with **WinHTTP** and leaks a **NetNTLM** hash.
4. Signing is on, so relaying is out. **Crack** it to a WinRM foothold as `enox`.
5. A `todo.txt` reveals a **gMSA** for apache; my account can **read its managed password**, giving me `svc_apache`.
6. `svc_apache` holds **SeRestorePrivilege**, which reads `proof.txt` straight past its ACL.

Let's walk it.

## Recon

Usual start: grabbed the IP, set up my environment, ran AutoRecon, and left it for 5 minutes.

![AutoRecon results, with port 8080 open](image.png)

**Port 8080** was the interesting one. Before touching it, I ruled out the cheap wins, enumerating SMB and LDAP for anonymous access and binds. Both were closed, which told me initial access was going to come through that **web endpoint** rather than an open share.

## The URL field

So I pointed Firefox and Burp at the app on 8080.

![The web app on 8080 with a URL input field](image-1.png)

The app has a single field that takes a **URL**, and most likely it makes a request to whatever you give it. Two scenarios came to mind:

1. **SSRF** — if the server fetches my URL, maybe I can make it read internal files or secrets, reach internal only services, or exfiltrate the response to a server I control.
2. **Command injection** — maybe the backend appends the URL straight into a shell command, and I can break out to run my own.

I tried command injection, and I tried SSRF to read internal files (things like `file://` reads, internal service URLs, the usual cloud metadata endpoint). None of it landed. So I kept it simple: fired up a plain `nc` listener and fed the app my own IP to see what actually comes back.

![Starting an nc listener and submitting my IP](image-2.png)

And the request arrived:

![The incoming request captured by nc](image-3.png)

## The WinHTTP tell

Looking at that request, one detail stood out in the user agent:

```
compatible; Win32; WinHttp.WinHttpRequest.5
```

![Looking up the WinHttpRequest user agent](image-4.png)

That string is the giveaway. The server is making its outbound request with **WinHTTP**, the Windows HTTP stack. The important property of WinHTTP is that when the resource it fetches responds with an **authentication challenge** (NTLM or Negotiate), it will happily **authenticate automatically**, using the credentials of the account the service runs as. In other words, this isn't a file leaking SSRF, it's a **coercion primitive**: if I make the app fetch a URL that _demands_ authentication, the server will send me its own NTLM credentials to satisfy the challenge.

This is the exact same idea as the writable share coercion over in my [Vault writeup](/posts/pg-vault/); there, a malicious `.lnk` icon made Explorer authenticate to me. Here it's a web app fetching a URL. Same family, different trigger: **make a Windows component reach out and authenticate to a server you control.**

The tool that presents that challenge is **Responder**. I pointed the app's URL field at my Responder and waited:

![Responder capturing the NetNTLM hash](image-5.png)

Hash captured.

## Relay or crack

Same decision as always with a NetNTLM hash: relay it, or crack it. Relaying needs the target to **not** enforce SMB signing, and here signing was required, so relaying was off the table. I cracked it with hashcat instead (NetNTLMv2 is mode `5600`):

![Cracking the NetNTLMv2 hash with hashcat](image-6.png)

## Foothold via WinRM

With the cracked password I checked what the account (`enox`) can do, and it's a member of **Remote Management Users**, which grants **WinRM**. So `evil-winrm` straight to a shell, and `local.txt` was mine.

On `enox`'s desktop there was a `todo.txt` worth reading:

![todo.txt mentioning a gMSA for apache](image-7.png)

It mentioned a **gMSA** set up for apache, and that was the pointer to the next step.

## Reading the gMSA password

A quick word on what a **gMSA** is, since it's the heart of this box.

A **Group Managed Service Account** is a special AD account built to run services. Its password is managed entirely by Active Directory: it's a long (256 byte) random value, rotated automatically, and no human is ever meant to know it. The managed password lives in the account's `msDS-ManagedPassword` attribute, and only the principals listed in `PrincipalsAllowedToRetrieveManagedPassword` are allowed to read it over LDAP.

See the problem: if the user you've compromised (or a group it belongs to) is on that allowed list, you can simply **read the managed password**, derive the account's NT hash, and authenticate as the gMSA. BloodHound represents this as the `ReadGMSAPassword` edge, so it would have shown up had I collected it, but I didn't bother running it here, the `todo.txt` already told me where to look. Reading it is a one liner with `nxc`:

![Reading the gMSA managed password with nxc ldap](image-8.png)

Just as I thought. That hands me the NT hash for **`svc_apache`**. I used the hash to authenticate (pass the hash) and dropped into a shell as the service account:

![Shell as svc_apache using the gMSA NT hash](image-9.png)

## SeRestorePrivilege to the flag

Service accounts almost always carry juicy privileges, and `svc_apache` was no exception. `whoami /priv` showed **`SeRestorePrivilege`**:

![whoami /priv showing SeRestorePrivilege](image-10.png)

If you read the Vault post, this is the mirror image of the `SeBackupPrivilege` I abused there. `SeBackupPrivilege` is the right to **read any file** past its ACL; `SeRestorePrivilege` is the right to **write any file** past its ACL (plus the ability to take ownership and rewrite DACLs). Abused, the classic path is to **overwrite a binary or DLL that a privileged context executes**, a service binary or something SYSTEM loads, and get code execution as SYSTEM.

I only needed the flag, so I used the [Invoke-SeRestoreAbuse POC](https://github.com/0x4D-5A/Invoke-SeRestoreAbuse) to leverage the privilege and read `proof.txt`:

![Reading proof.txt via the SeRestore abuse POC](image-11.png)

If I'd wanted a full Administrator shell rather than just the flag, the heavier route would've been to overwrite a privileged binary and catch the execution as SYSTEM. For the box, the flag read was enough.

## Wrap-up

```
web app on :8080          -> URL field fetches server-side (WinHTTP)
point it at Responder     -> NetNTLM coerced from the service
SMB signing required      -> can't relay, so crack (hashcat)
cracked creds (enox)      -> Remote Management Users -> evil-winrm
todo.txt                  -> gMSA for apache
read gMSA password        -> svc_apache NT hash -> pass the hash
SeRestorePrivilege        -> read proof.txt past its ACL
```

Heist is a tidy tour of three separate ideas. The one most worth internalizing is the first: **an app that fetches a URL you supply is not automatically an SSRF; on Windows it's often a coercion primitive**, because the fetch can authenticate on your behalf. Pair that with a **readable gMSA** (a managed password is only as safe as the list of principals allowed to read it) and a **backup operator privilege**, and you have a full chain built entirely out of features behaving exactly as designed.

**Defensive notes:** don't let untrusted input drive a WinHTTP fetch against arbitrary hosts, and disable automatic NTLM authentication on outbound requests; tightly scope `PrincipalsAllowedToRetrieveManagedPassword` so only the intended hosts can read a gMSA's password; and treat `SeRestorePrivilege` (like `SeBackupPrivilege`) as the near administrator capability it is, since a write anything primitive on a non administrator account leads straight to SYSTEM.
