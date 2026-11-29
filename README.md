# TLDers SSL Checker

SSL/TLS certificate validity, chain and expiry checks, plus a daily expiry watchlist with email alerts. Shortcode: [tlders_ssl_checker]

**Requires:** [TLDers Core](https://github.com/tlderscom/tlders-core-wordpress) **0.3.0 or newer**, which must be installed and active first.

**Requirements:** WordPress 6.5+, PHP 8.0+.

## Free and Pro
Everything above is free and complete. [TLDers Pro](https://tlders.com/) adds:
- **TLS grade:** A to F, from protocol versions, cipher and key.
- **Alerts:** Slack, Discord and webhook.
- **Other ports:** any port, including SMTP, IMAP and POP3 with STARTTLS.
- **Monthly report:** a CSV of all certificates.

**Hooks** (version 0.2.0):
- `Checker::describe()` turns any captured TLS handshake into the result format.
- `tlders_ssl_watchlist_checked` runs after the daily check.

## Your data
Deleting the plugin stops the daily check. Settings and results are kept unless **Delete a TLDers plugin's data when the plugin is deleted** is ticked on the TLDers dashboard. See `uninstall.php`.

## Install
Copy this folder to `wp-content/plugins/tlders-ssl-checker/` (the folder must be named `tlders-ssl-checker`), or zip it and upload it in **Plugins → Add New → Upload**. Then activate it.

Settings: **wp-admin → TLDers**.
