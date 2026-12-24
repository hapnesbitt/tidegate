# Start here

Tidegate checks the email coming to your school or organization. It holds back viruses, phishing and people pretending to be your director, and marks spam. It is free, and it runs on a computer you control.

## What you need

- **A Linux computer or rented server** with an Intel or AMD processor (not a Raspberry Pi), 4 GB of memory and 10 GB of free disk. Ubuntu 24.04 is a good choice.
- **Docker.** If it is missing, Tidegate tells you the one command that installs it.
- For real mail only: **port 25 open in both directions**, and a **fixed internet address with a reverse DNS name**. Ask the hosting company for both. Many block port 25 until you ask.

## 1. Try it, with made-up mail

```bash
git clone https://github.com/hapnesbitt/tidegate.git
cd tidegate
sudo ./tidegate demo
```

After a few minutes it shows two web addresses and a password. One is a made-up school's inbox. The other is Tidegate's own page. Five sample messages have gone through: see what was delivered, what was held, and why. **This touches no real mail.** Remove it with `sudo ./tidegate demo stop`.

## 2. Set it up for your domain

```bash
sudo ./tidegate
```

It asks three questions: your email domain, the server that holds your mailboxes (it looks this up for you), and a name scammers might borrow. Save the password it shows. **Your mail has not changed yet.**

## 3. Tell your mail server to trust it

| Your mail is at | Do this, using the gateway's internet address |
|---|---|
| **Google Workspace** | Admin console › Apps › Google Workspace › Gmail › Spam, phishing and malware › **Inbound gateway**: add the address. Google says it can take up to a day to start working. |
| **Microsoft 365** | Exchange admin center › Mail flow › **Connectors**: add one from a partner organization to Office 365, recognized by the address. Then turn on **Enhanced Filtering** for that connector in the Microsoft Defender portal. |
| **Your own server** | Allow the address to deliver mail for your domain. |

## 4. Test, then switch

1. Send a test: `sudo ./tidegate test you@yourdomain.org`. It says whether your mail server took the message, and if not, why.
2. When the test is in your inbox, go to the company where you manage your domain name. Add an **A record** for the gateway's name (`gateway.yourdomain.org`) with its internet address.
3. **Write down your current MX record.** Then change it to the gateway's name. Mail moves over within a few hours.

**To undo it at any time,** put the old MX record back. Leave Tidegate running for a day so waiting mail gets through.

## 5. The first two weeks

Spam is only marked, not held. A doubtful message, such as one from `mysch00l.org`, is delivered, and at first **only the Message log says why**. Look there now and then. When the marks look right, open `config/tidegate.toml` and make two changes:

- add `"spam"` to `quarantine_categories`, so spam is held;
- change `banner` to `true`, so people see a warning at the top of doubtful messages. Do step 3 first, or your mail server may distrust the changed messages.

Then run `sudo ./tidegate` again. Held mail is on the **Quarantine** page, where you can release it.

## When something is wrong

| You see | Do this |
|---|---|
| Not sure it is working | `sudo ./tidegate status` |
| Mail is waiting | Nothing is lost. A wrong setting or a stopped server makes mail wait up to five days. Run the test in step 4; it gives the reason. |
| You changed a setting | `sudo ./tidegate` checks the file, then uses it. If the file has a mistake, nothing changes. |
| Forgot the password | `sudo ./tidegate password` |
| Tidegate must stop | Put the old MX record back first, then `sudo ./tidegate stop` |

More detail: [README](../README.md). Questions: [GitHub issues](https://github.com/hapnesbitt/tidegate/issues). Tidegate is young (version 0.1): try it on a spare domain first if you have one.
