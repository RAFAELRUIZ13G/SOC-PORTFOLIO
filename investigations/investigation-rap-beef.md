# Investigation: A Rap Beef (KC7)

A fictional training case from [KC7](https://kc7cyber.com), a free cybersecurity game run by the nonprofit KC7 Foundation. All names, domains, and IP addresses come from the game's data. The analysis and write-up are my own.

## Summary

An attacker used one IP address, 18.66.52.227, in two attacks on Dwake Audrey, an artist at a record label.

**First attack: personal accounts.** On April 10, 2024, that IP submitted answers to both of his password reset security questions, using details he had shared in his lyrics. According to the case story, the attacker took over his personal email and Instagram and posted on his page.

**Second attack: company email.** A domain linked to the same IP was used in 13 phishing emails to 10 employees. Dwake's device opened the link on April 15, and exactly one hour later the attacker's IP logged in to his email. The next day it searched his mailbox for sensitive material, and on April 30 it requested a ZIP download of his drafts. The attacker's activity in the account spanned 15 days, from April 15 to April 30.

## Timeline

| Time (UTC) | What happened | Log |
|---|---|---|
| Apr 10, 2024 | Attacker's IP browses the company website (19 requests that day) | InboundNetworkEvents |
| Apr 10, 2024, 13:02:47 | Attacker's IP submits answers to both of Dwake's security questions (first attack) | InboundNetworkEvents |
| Apr 10, 2024, 14:45:28 | First phishing email is sent, to another employee (ice_blake) | Email |
| Apr 15, 2024, 12:03:12 | Dwake's device (10.10.0.5) opens the link | OutboundNetworkEvents |
| Apr 15, 2024, 13:03:12 | Successful login to Dwake's email from the attacker's IP, exactly one hour after the click | AuthenticationEvents |
| Apr 16, 2024, 09:49:32 to 09:52:41 | Attacker searches the mailbox for words like "confidential" and "secret", then opens drafts and private folders | InboundNetworkEvents |
| Apr 30, 2024, 14:23:02 | Attacker requests a ZIP download of the Drafts folder | InboundNetworkEvents |

## Key searches

**Which domains are tied to the attacker's IP?**

```kql
PassiveDns
| where ip == "18.66.52.227"
```

This turned one IP address into a list of domains I could search for in other logs.

**Who was sent the phishing link?**

```kql
let _targets =
    Email
    | where link has "betterlyrics4u.com"
    | distinct recipient;
Employees
| where email_addr in (_targets)
```

It showed 10 employees were targeted, not just one.

**Did Dwake open it?**

```kql
OutboundNetworkEvents
| where url has "betterlyrics4u.com"
| where src_ip == "10.10.0.5"
```

Receiving a phishing email doesn't prove someone clicked it. This showed that Dwake's device did open the link.

**Did the attacker get in?**

```kql
AuthenticationEvents
| where username == "dwaudrey"
| where src_ip == "18.66.52.227"
```

A successful login from the attacker's IP is the strongest evidence that the account was compromised. The browser details also didn't match: Dwake's device used Chrome, while this login claimed to be Internet Explorer 6, a browser from 2001.

**What did they do once inside?**

```kql
InboundNetworkEvents
| where src_ip == "18.66.52.227"
| where timestamp > datetime("2024-04-12T00:00:00")
| where url has "dwaudrey"
| project timestamp, url
| sort by timestamp asc
```

Nine requests in about three minutes went through the mailbox looking for sensitive material. The tenth, two weeks later, asked for the download.

## MITRE ATT&CK techniques

| Technique | Evidence |
|---|---|
| T1594 Search Victim-Owned Websites | Browsing of the company website from the attacker's IP |
| T1566.002 Spearphishing Link | 13 emails linking to betterlyrics4u[.]com |
| T1078 Valid Accounts | Successful login to Dwake's account from the attacker's IP |
| T1114.002 Remote Email Collection | Mailbox searches and the ZIP download request |

## What I would do next

1. Escalate to Tier 2 as a confirmed account compromise with likely data theft, and attach this timeline.
2. Reset Dwake's password, end his active sessions, and check for new forwarding rules or recovery details.
3. Block the attacker's IP and its related domains.
4. Check whether any of the other targeted employees opened the link, and remove the emails from their inboxes.
5. Recommend replacing security questions with multi-factor authentication, and keeping sensitive data out of URLs.

## What I can't prove

- **Who did it.** The logs show the same IP behind this activity, but not the person using it.
- **How they got the password.** The login came one hour after the click, and it is the only login I found from that IP to this account. That makes phishing the most likely cause. I didn't see a log of Dwake entering his password on the phishing page.
- **That the download finished.** The log shows the request, but not how much data left. I would check the server's response and the bytes sent.

## What I learned

- Timestamps can change the answer. The company email login came exactly one hour after the phishing click, which pointed to phishing rather than the security questions from the first attack.
- Security questions are weak when the answers are public.
- The site put the security answers in the URL, so they were saved in the web logs in plain text. Sensitive data should never be sent that way.
- One indicator can open up a whole case. I followed a single IP address through web, DNS, and login records.
- An email log shows who was targeted. I need the network log to show who clicked.
- Filter before using `take`. `Email | take 10 | where link has "betterlyrics4u.com"` returned nothing because it only searched 10 emails. Without `take`, the same search found 13.
