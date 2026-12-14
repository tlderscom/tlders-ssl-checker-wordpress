=== TLDers SSL Checker ===
Contributors: tlders
Tags: ssl checker, ssl certificate, tls, https, certificate expiry
Requires at least: 6.5
Tested up to: 7.1
Requires PHP: 8.0
Requires Plugins: tlders-core
Stable tag: 0.2.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Check any website's SSL/TLS certificate (validity, chain, hostname and expiry), and watch your own certificates with daily expiry alerts.

== Description ==

* **Certificate check:** trusted or not (and why), hostname match, subject and SANs, issuer and chain, key type and size, protocol and cipher, and days until expiry.
* **Watchlist:** your hostnames are checked daily, and you get an email when a certificate is untrusted or close to expiry.
* **Safe by design:** only public IP addresses are contacted, so visitors cannot use the tool to probe your network.
* **Shortcode** `[tlders_ssl_checker]` and a block in TLDers Blocks.

= TLDers Pro =

Everything above is free and complete. The optional TLDers Pro add-on adds:
* a TLS configuration grade (A to F) from protocol versions, cipher and key strength
* Slack, Discord and webhook alerts
* checks on any port, including mail servers via STARTTLS
* a monthly certificate report with a CSV attachment

= Your data =

Deleting the plugin stops the daily check. Settings and the last results are kept unless you tick **Delete a TLDers plugin's data when the plugin is deleted** on the TLDers dashboard first.

= External services =

To check a certificate, your server opens a TLS connection to the hostname being checked (port 443) and reads the certificate it presents. No data about your site or visitors is sent to that server beyond a normal TLS handshake.

== Changelog ==

= 0.2.2 =
* Filter and escape output (WordPress.org plugin review).
* Requires TLDers Core 0.4.0.

= 0.2.1 =
* Tested with WordPress 7.1. Code fixes found by Plugin Check.

= 0.2.0 =
* The watchlist table shows ✓ and ✕ as text (WordPress turned ✔ into an image).
* Free vs Pro: Pro feature declarations and hooks for TLDers Pro.
* Requires TLDers Core 0.3.0.

= 0.1.0 =
* First release.
