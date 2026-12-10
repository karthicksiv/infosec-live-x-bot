# Infosec Live X bot

This bot posts each new [Infosec Live](https://t.me/s/infoseclive) security
alert to X, on [@infoseclivebot](https://x.com/infoseclivebot).

![How the bot works](docs/how-it-works.svg)

GitHub Actions runs `bot.py` every 5 minutes. The script reads the Infosec Live Telegram channel,
skips the alerts that it has already sent, and sends each new alert to an
IFTTT Applet. The Applet posts it to X.

A post looks like this:

```text
🟠 HIGH 8/10: HashiCorp confirms breach of HCP Terraform cloud, service suspended

HashiCorp found unauthorized access inside the HCP Terraform (Terraform Cloud) environment and suspended the service to contain it, days after its Dec 5 CI compromise in which secrets were stolen from 12 repos.

Customer data impact is not yet known.

status.hashicorp.com/incidents/01M9DS6RZCX399J3JDHHHVJ65W
```

Each post has an image, the alert card:

![An alert card](docs/card-example.png)

The headline, the description, the link and the text on the card come from
the alert. The bot posts alerts with a score of 7 or higher: 9 and 10 are
CRITICAL (🚨), 7 and 8 are HIGH (🟠).

To set up the bot or run it yourself, see [SETUP.md](SETUP.md).
