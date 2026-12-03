=== Sentinel Shield ===
Contributors: gutterwall
Tags: security, firewall, two-factor, brute force, login
Requires at least: 6.4
Tested up to: 7.1
Requires PHP: 8.1
Stable tag: 0.11.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Self-hosted firewall, brute-force protection, two-factor login with passkeys, IP blocklists, login location rules and malware lockdown.

== Description ==

Sentinel Shield is a self-hosted security plugin. It runs on your server, needs no account, and sends nothing about your visitors anywhere unless you set up an integration that does (see "External services" below). It starts in test mode, so you can check what it would block before it blocks anything.

**Firewall and IP rules**

* Spoof-resistant client IP detection: REMOTE_ADDR by default, forwarding headers only from trusted proxies (presets for Cloudflare, load balancers and custom ranges).
* Allowlist and blocklist for IPs and CIDR ranges (IPv4 and IPv6) with reasons, expiry and hit counts; progressive lockouts (for example 15 minutes, 1 hour, 24 hours, permanent).
* Eight optional public blocklists, each off until you enable it, updated politely and never overriding your allowlist. Each list's licence is shown next to it; some are for non-commercial use only.
* Early firewall: refuses blocked IPs before WordPress loads (auto_prepend_file) or before other plugins (a must-use plugin), from a snapshot kept in a private folder outside the web root.
* The same policy (block rules minus the allowlist) can be written as nginx and Apache deny files and synced to a Cloudflare IP list, so blocked IPs can be stopped before PHP or at the edge.

**Login protection**

* Failed logins are counted per IP and per account. IPs over the limit are locked out; accounts attacked from many IPs accept password logins only from IPs they used before, so attackers cannot lock out the real user. Limits apply to wp-login.php, XML-RPC and REST API application passwords, and are checked before the password is hashed.
* Two-factor authentication: passkeys and security keys (WebAuthn), authenticator apps, email codes and backup codes. Optional, or required for administrators or everyone. Changing a method needs a fresh confirmation with the second factor; wrong confirmations are limited.
* Login location rules: allow or deny logins by country, using Cloudflare's country header, a server variable or the optional free DB-IP database.
* Application password controls, a username enumeration guard, and an option to turn off XML-RPC logins.

**Malware lockdown**

* A read-only scan, twice a day, of the places takeover malware such as "SC" hides: prepend loaders, drop-ins, must-use plugins, hidden plugins and administrators, database triggers, PHP in uploads, encoded payloads, suspicious scheduled tasks and hooks.
* A daily file integrity check of WordPress core and WordPress.org plugins against the checksums WordPress.org publishes.
* Checks for incidents being exploited right now (October and November 2026: the Rank Math PRO 3.0.123 backdoor, backdoor plugins installed through stolen UpdraftCentral keys, the PHP2Shell flaws in PHP, the WordPress update-folder installer race CVE-2026-119977, the Quick Page/Post Redirect backdoor, and a short list of plugins whose flaws are being exploited): their files, options, accounts and settings are reported by the scan, their trigger requests and malware servers are refused, the update folder is kept off the web, and plugin installs are logged with an alert when one looks like a takeover.
* Opt-in measures: an administrator lock (only approved accounts keep admin rights, optionally fixed in wp-config.php), file editor and installs off, PHP blocked in uploads, and alerts on new administrators.

**Monitoring and tools**

* Events log, dashboard, enforcement health card (also `wp sentinel health` for monitoring), and a Scheduled Tasks page that shows every WP-Cron task and lets you pause or run it.
* Alerts by email with a record of whether the mail system accepted each one, an hourly heartbeat for uptime monitors, and an optional remote audit log (signed, hash-chained webhook and syslog) that survives a wiped database.
* Test mode per module, decision and IP simulators, and a full WP-CLI command set (`wp sentinel`).
* Multisite support with network-wide rules.

**Safety**

Your own IP is allowlisted on activation and when you save settings, rules that would block you are refused, WP-CLI and the server's own cron requests are never blocked, and `define( 'SENTINEL_SHIELD_DISABLE', true );` in wp-config.php switches everything off in an emergency. The FAQ lists every way back in.

**Documentation**

Settings → Documentation in the plugin explains every feature and setting with its current value. The same reference is in the source repository: docs/SETTINGS.md (every setting) and docs/ADMINISTRATORS.md (the administrator lock).

== Scope ==

Sentinel Shield blocks by IP address, account and country, hardens logins and detects tampering. It does not include:

* a vulnerability database: it does not warn about known holes in installed plugins and themes, and has no virtual patches for them (except the short list of actively exploited incidents on Settings → Documentation, whose traces it looks for);
* request payload inspection: it does not look for SQL injection, cross-site scripting or similar attacks inside requests, so an exploit sent from an address that is not blocked reaches WordPress;
* DDoS protection: volumetric attacks have to be stopped upstream by your host or a CDN;
* backups or malware removal.

Use it alongside updates, off-site backups and, where you need them, services that provide those.

== External services ==

Nothing below is contacted unless stated as a default or you switch it on.

* **WordPress.org** (on by default, file integrity check): requests the published checksums for your WordPress version and locale (api.wordpress.org) and for each installed plugin and version (downloads.wordpress.org), daily, cached 30 days. Switch off on Settings → Malware Lockdown. Terms: https://wordpress.org/about/privacy/
* **Blocklist providers** (each list off by default): your server downloads each list you enable from its provider (spamhaus.org, iplists.firehol.org, rules.emergingthreats.net, lists.blocklist.de, cinsscore.com, feeds.dshield.org, check.torproject.org) with a generic "SentinelShield" user agent and no site address. The provider sees your server's IP address. Each list's terms are linked on Settings → Blocklists.
* **DB-IP** (off by default): the country database is downloaded from download.db-ip.com, checked weekly. DB-IP sees your server's IP; lookups happen locally. The data is licensed CC BY 4.0: by switching it on you agree that visitors whose login is refused because of a DB-IP lookup see an "IP Geolocation by DB-IP" credit link. Terms: https://db-ip.com/db/lite.php
* **Cloudflare** (only with the Cloudflare preset or sync): Cloudflare's address ranges are fetched weekly from api.cloudflare.com/client/v4/ips. Cloudflare list sync (off by default) sends the addresses and ranges of your block policy to your own Cloudflare account with your API token. Terms: https://www.cloudflare.com/website-terms/ and https://www.cloudflare.com/privacypolicy/
* **Your webhook** (off by default): each event is sent as JSON with the fields id, time, event, module, ip, reason, uri (path and query, with reset keys, nonces, passwords and tokens masked), agent (user agent), user_id, test, context (event details such as the username tried, a country code or a file path), seq, prev and hash, plus the site address.
* **Syslog** (off by default): one line per event with site (host name), id, event, module, ip and reason, written to the server's system log.
* **Your heartbeat URL** (off by default): a plain request every hour, without data.
* **Email**: alerts go to the site admin address, two-factor codes and unlock links to the account's address, through WordPress's mailer.
* **Your own site**: to confirm the private folder cannot be downloaded, the site may request a test file from itself.

== Installation ==

1. In WordPress go to Plugins → Add New → Upload Plugin and choose `sentinel-shield-0.11.0.zip` (or unzip it into `/wp-content/plugins/`).
2. Activate it (on multisite: Network Activate). The plugin starts in **test mode**; nothing is blocked yet and your IP is allowlisted.
3. Go to Sentinel Shield → Settings → IP Detection and confirm "Detected IP" matches your real public IP. If your site is behind Cloudflare or a load balancer, choose the matching preset.
4. Review Sentinel Shield → Events for "would block" entries.
5. Turn off test mode on Settings → General & Test Mode.
6. Set up two-factor authentication for your own account under Users → Two-Factor Authentication, then consider requiring it for administrators on Settings → Login Security.
7. Go to Sentinel Shield → Malware Lockdown, run a scan, check the Administrators list, then switch on the lockdown measures you want on Settings → Malware Lockdown.

The early firewall and the server blocklist files use a private folder, `sentinel-shield-data` next to the WordPress folder. If PHP cannot create it there, or your host serves that folder over the web, set another folder outside the web root with `define( 'SENTINEL_SHIELD_DATA_DIR', '/path/outside/the/web/root' );` in wp-config.php. Settings → Server & CDN shows whether the folder is confirmed private.

Each release zip contains `checksums.sha256` (SHA-256 of every file) and `build.json` (version, git commit and build date). To check an installed copy, run `sha256sum -c checksums.sha256` inside the plugin folder.

== Frequently Asked Questions ==

= I locked myself out. What now? =

Any one of these works:

* Add `define( 'SENTINEL_SHIELD_DISABLE', true );` to wp-config.php, log in, fix the rule, then remove the line.
* Run `wp sentinel unblock <your-ip> --allow-hours=24`.
* Use "Send unlock link" on the block page (403 mode only) with your administrator email address. Unlock emails are limited to one per account every 5 minutes (3 per account and 10 per site per hour), so if nothing arrives, wait or use WP-CLI.

= I am locked out after too many failed logins. What now? =

Wait for the lockout to end (15 minutes the first time by default), or:

* `wp sentinel unblock <your-ip>` lifts the lockout, and `wp sentinel login-attempts --clear --ip=<your-ip>` resets the count.
* If your account is protected after a distributed attack, log in from an IP you used before, or run `wp sentinel login-attempts --clear --account=<your-login>`.
* Add your IP to the allowlist (`wp sentinel allow <your-ip>`): allowlisted IPs are never counted or locked out.

= I lost the phone with my authenticator app. What now? =

Use one of your backup codes, or "Email me a code" if email codes are allowed. Otherwise ask another administrator to tick "Reset two-factor authentication" on your profile, or run `wp sentinel 2fa <your-login> --reset`. As a last resort, the `SENTINEL_SHIELD_DISABLE` constant in wp-config.php turns two-factor off until you remove it. Then set up your app again and create new backup codes.

= Why does XML-RPC or the REST API refuse my password? =

Your account uses two-factor authentication, and those interfaces cannot ask for a code. Create an application password under Users → Profile and use it instead of your normal password. If "Turn off logins over XML-RPC" is on, XML-RPC logins are refused for everyone.

= My administrator rights are suspended. What now? =

The administrator lock is on and your account is not approved. Ask an approved administrator to approve you on Sentinel Shield → Malware Lockdown, or run `wp sentinel approve-admin <your-login>`. If `SENTINEL_SHIELD_ADMINS` is defined in wp-config.php, add your `login#ID` there instead. Without WP-CLI, add the SENTINEL_SHIELD_DISABLE constant, approve yourself on the Malware Lockdown page, then remove the constant.

= My login is refused because of my location. What now? =

The login location restriction does not allow your country, or your country could not be determined and unknown locations are denied. Any one of these works:

* `wp sentinel allow <your-ip>` (allowlisted IPs are never denied by location).
* `wp sentinel settings-set geo.countries "US, CA"` to add your country, or `wp sentinel settings-set geo.mode off`.
* The `SENTINEL_SHIELD_DISABLE` constant in wp-config.php.

`wp sentinel geo <ip>` shows which country an IP is in and why a login would be allowed or denied. Mobile networks and VPNs can appear in another country.

= How accurate is the country lookup? =

Country-level IP databases are about 98-99% accurate. Satellite, mobile and VPN connections are the usual exceptions. Treat the location restriction as one layer of protection alongside strong passwords and two-factor authentication, and use "Applies to: administrator-level accounts only" if customers log in from anywhere.

= What does DB-IP learn about my site? =

Your server downloads the country database from db-ip.com about once a month (with a weekly check whether it changed), so DB-IP sees your server's IP address. Lookups happen on your server; nothing about visitors is sent. The free database is licensed CC BY 4.0, which requires a link back to DB-IP where its results are used. Switching the download on is your consent to that: a visitor whose login is refused because of a DB-IP lookup sees "IP Geolocation by DB-IP" under the message. No credit appears anywhere else on the public site. Use Cloudflare's country header or a server variable instead if you do not want it.

= I cannot install a plugin or theme =

"Block installing and uploading plugins and themes" is on. Untick it on Settings → Malware Lockdown, install, then tick it again, or install with WP-CLI. Updates are never blocked.

= The malware scan found something. Is my site infected? =

Not necessarily: drop-ins, must-use plugins and scheduled tasks are often legitimate. Items marked Critical matched known malware traits and need a close look. If you recognize an item, approve it and you will only be warned again if it changes. If the scan finds SC, follow the cleanup order on the Malware Lockdown page: the order matters, because the copies rebuild each other.

= What does the file integrity check send to WordPress.org? =

Only requests for the published checksums of your WordPress version and locale and of each installed plugin and version, the same information WordPress's own update checks send. Nothing about visitors is sent. Checksums are cached for 30 days. Switch the check off with "Verify core and plugin files against WordPress.org checksums" on the Malware Lockdown tab.

= The file integrity check says files were saved under cut-off names =

WordPress was unpacked by a tool that shortens paths longer than 100 characters (wp core download does this on some systems), so some core files exist only under shortened names and WordPress cannot load them. Reinstall WordPress from Dashboard → Updates → Re-install (or from the official zip from wordpress.org), then delete the shortened copies listed in the finding and run the check again.

= The file integrity check reports a changed plugin file I edited myself =

Approve it on the Malware Lockdown page. You are warned again only if the file changes. Better still, keep custom code in a separate plugin, so updates do not overwrite it.

= The Enforcement health card says "Degraded" or "Problem". What do I do? =

Each row says what is wrong. The most common on new sites: test mode is still on with no end date (turn it off on the General tab once the detected IP is right), or scheduled jobs have not run yet (they need up to a day; if they never run, check WP-Cron on the Scheduled Tasks page). "Concurrency locks: degraded" means your database (often through a proxy such as ProxySQL, or a cluster) gives no named locks; Sentinel Shield uses lock rows instead, which works but is slower.

= Does an automatic allowlist entry exempt my office from login limits? =

No. Entries added automatically when an administrator saves settings only keep that IP from being blocked, so the administrator can always get back in. Everyone else behind the same address still has to stay within the login limits and location rules. Add the address yourself on the IP Rules page if you want to exempt it from those too.

= How do I set up the early firewall? =

On Settings → Server & CDN choose "Before other plugins" (installed automatically as a must-use plugin) or "Before WordPress" and add the auto_prepend_file line shown there to your PHP configuration. The tab and the health card show whether it is running. Its snapshot lives in the private folder (sentinel-shield-data next to the WordPress folder, or SENTINEL_SHIELD_DATA_DIR); the tab shows whether that folder is confirmed private. If the early firewall ever gets in the way, create an empty file named gate.disabled in that folder.

= Do passkeys replace passwords? =

Not yet: a passkey is used as the second step after the password, as the strongest of the two-factor methods. Keep backup codes in case you lose the device; an administrator can reset two-factor for an account.

= What should my webhook receiver do? =

Check the X-Sentinel-Shield-Signature header (HMAC-SHA256 of "<time>.<body>" with the secret shown on the Alerts & Audit Log tab), reject old timestamps, and store the events. To detect tampering, check that seq has no gaps and each event's prev equals the previous event's hash. Answer with any 2xx status; anything else is retried later.

= Why does every visitor have the same IP? =

Your site is behind a proxy and Trusted Proxy is set to None. Pick the matching preset on the IP Detection tab and use the IP resolution simulator on the Tools page to check it.

= What do blocklist providers learn about my site? =

Your server downloads each enabled list directly from its provider (FireHOL Level 1 and IPsum from iplists.firehol.org), so the provider sees your server's IP address and when it checks for updates. Sentinel Shield sends a generic "SentinelShield" user agent without your site address, asks whether the list changed before downloading it again, and sends nothing about your visitors.

= Can I use every list on a commercial site? =

No. As checked in October 2026 (terms can change; each list links to its own on the Blocklists tab):

* Non-commercial only: DShield (CC BY-NC-SA) and FireHOL Level 1, which includes DShield data.
* Free to use: the Spamhaus DROP lists (free of charge under Spamhaus's terms, which forbid using the Spamhaus name in marketing), IPsum (public domain), CINS Army (the provider says "use in any way you see fit") and the Tor exit list (CC0).
* No licence published: Emerging Threats compromised hosts and blocklist.de are offered as free downloads ("as is, at your own risk") without stated terms; decide yourself whether that is enough for your site.

= Does test mode protect anything? =

No. Test mode only records what would have been blocked. Use it to validate settings, then turn it off. Malware Lockdown measures are the exception: they are always enforced once switched on.

== Changelog ==

= 0.11.0 =
One new setting on the Login tab, off by default: "Block xmlrpc.php entirely".
* With it on, every request to xmlrpc.php gets a 403 before WordPress handles it, so password guessing and pingback abuse through XML-RPC stop there. XML-RPC is also turned off, its methods emptied, and the X-Pingback header and RSD link removed from pages.
* Allowlisted addresses and the safety bypass still get through, for the Jetpack or app connections you trust.
* Refused requests are logged as "XML-RPC request refused", at most once a minute per address.
Testing (not shipped): integration tests for the block, an XML-RPC section in bin/smoke-test.sh, and 0.10.0 added to the upgrade matrix.

= 0.10.0 =
Detection and prevention for the incidents exploited against WordPress sites between 23 October and 21 November 2026. One new setting on the Malware Lockdown tab, on by default (it only refuses requests no visitor needs).
* WordPress core update-folder race (CVE-2026-119977, in CISA's exploited list since 3 November): during a core update the installer sits in wp-content/upgrade/ and anyone who reaches it can take the site over. These requests never load WordPress, so no plugin firewall sees them. New setting "Refuse web access to the update folder" (on): on Apache and LiteSpeed, rules in wp-content/.htaccess answer 403 for wp-content/upgrade/ (with or without mod_alias); on nginx the Malware Lockdown page and docs/NGINX.md show the rule to add. Sites updating from 0.9.0 get the rules without a settings save.
* The scan reports a WordPress version older than its branch's fixed release (7.1.4, 7.0.8, 6.9.11 … 6.4.14; critical), a wp-config.php inside wp-content/upgrade/ (critical: no release contains one, the attack writes it), other leftover PHP files there (warning), and an update folder the web can still reach (a request from the site itself; warning, approvable where the host cannot be changed). The health card has a "WordPress security fixes" row.
* Quick Page/Post Redirect Plugin backdoor (CVE-2026-126697): the scan reports versions 5.2.1 to 5.2.3, its hidden updater folder and the tampered 5.2.3 main file (critical); anadnet.com in any code is a new critical signature, and "Block known malware servers" refuses requests to it.
* Exploited plugins: the scan reports installed versions of about twenty plugins whose flaws were labelled as exploited between 30 October and 16 November (Contact Form 7 6.2 to 6.2.3, Gravity Forms, WP Project Manager, FunnelKit Automations, Uncanny Toolkit, WP Social, LatePoint, WP Data Access, Amelia Pro, SliceWP, ACF Extended PRO, s2Member, Ultra Addons for Contact Form 7, Checkout Files Upload, BuddyBoss App, AutomatorWP Webhooks, wpForo, Bricksforge, Elementor, and WP Libre Form and WP Duplicate, which have no fix), with the version that fixes them. This is the short incident list, not a vulnerability database.
* PHP: the 19 November releases (8.2.36, 8.3.37, 8.4.28, 8.5.13) fix CVE-2026-115560 in session upload progress; on upstream builds older than these the scan suggests the update and the stopgap setting.
* Settings → Documentation lists the three new incidents with their sources.
* Fix: a request refused by "Block known malware servers" was reported by the scan as a blockchain gateway attempt; the finding now names both kinds.
Testing (not shipped): integration tests for each check, 6 more mutants, the update-folder rules on real nginx and Apache (with and without mod_alias) in bin/server-config-test.sh, smoke-test checks, and 0.9.0 added to the upgrade matrix.

Earlier releases: https://github.com/gutterwall/sentinel-shield/blob/main/CHANGELOG.md

== Upgrade Notice ==

= 0.11.0 =
Adds an optional full block of xmlrpc.php (Login tab, off by default). No action needed.

= 0.10.0 =
Keeps wp-content/upgrade/ off the web (WordPress core CVE-2026-119977) and detects the Quick Page/Post Redirect backdoor and plugins exploited in November 2026. On nginx, add the rule shown on the Malware Lockdown page. Update WordPress itself to 7.1.4 or later.

= 0.9.0 =
Detects and blocks the Rank Math PRO backdoor, the UpdraftCentral backdoor plugins and PHP2Shell probes (October 2026), and alerts on suspicious plugin installs. Turn on the Malware Lockdown module if it is off, then run the scan.

= 0.8.6 =
Housekeeping keeps to its time budget, work that lost its lock stops safely, and Cloudflare list updates run one at a time. No settings change.

= 0.8.5 =
No plugin changes since 0.8.4; release tooling and CI only.

= 0.8.4 =
New passkey verification setting, durable background policy publication, storage limits, full-disk and crash safety, and a much larger test suite. Uninstall now removes all data it should. No action needed.

= 0.8.2 =
Deletes 0.8.0 runtime files left in public uploads, confirms Cloudflare cleanup before reporting it, and approves a private folder only on positive evidence. If you included the old uploads server files in nginx or Apache, switch to the new path shown on Server & CDN.

= 0.8.1 =
Fixes allowlist precedence at the web server and Cloudflare, empties external blocklists when protection is off, and moves runtime files to a private folder outside the web root. If the Server & CDN tab reports a folder problem, set SENTINEL_SHIELD_DATA_DIR.

= 0.8.0 =
Adds passkeys, a fresh password confirmation before changing two-factor methods, an early firewall that runs before WordPress, nginx/Apache/Cloudflare blocking, a signed and hash-chained remote audit log, and alert email status. New features are off until you switch them on.

= 0.7.0 =
Login limits for REST application passwords and before password hashing, revoked trusted browsers on password changes, and a health card. Automatic admin allowlist entries no longer exempt an IP from login limits. Trusted browsers must be trusted again once.

= 0.6.1 =
Clearer file integrity results for WordPress installs damaged by unpacking tools that shorten long file names.

= 0.6.0 =
Adds a daily check of core and plugin files against WordPress.org checksums, scan coverage reporting with a resumable uploads walk, and expiring automatic administrator allowlist entries (30 days, renewed while used; existing automatic entries get 30 days).

= 0.5.1 =
Security fixes: trusted proxy fallback, header country variables, unlock link limits, required two-factor without a method, concurrent logins. If you require two-factor with email codes off, check the Login Security tab for accounts that can no longer log in.

= 0.5.0 =
Adds login brute-force protection (on by default: 5 failed logins in 15 minutes lock an IP out, allowlisted IPs excepted) and two-factor authentication (optional until you require it on Settings → Login Security).

= 0.4.0 =
Adds the login location (GeoIP) restriction. It is off until you choose a mode and countries on Settings → Login Location.

= 0.3.0 =
Adds the optional SENTINEL_SHIELD_ADMINS wp-config.php constant for a file-based administrator list. Nothing changes unless you define it.

= 0.2.0 =
Adds Malware Lockdown (SC malware scan and opt-in hardening), blocklist feeds, the Scheduled Tasks page and a Documentation tab. All new protections are off until you switch them on.
