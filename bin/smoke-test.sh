#!/usr/bin/env bash
# End-to-end smoke test of a real WordPress site with Sentinel Shield active:
# the plugin boots, the firewall, brute-force protection, generic login errors,
# two-factor redirect, the scans and every admin page work over HTTP.
#
# Usage: bin/smoke-test.sh <wordpress-path> <site-url> [--offline]
#   --offline  skip the WordPress.org checksum check (needs internet otherwise)
#
# The site must reach PHP directly from 127.0.0.1, with several workers for the
# concurrency check (e.g. PHP_CLI_SERVER_WORKERS=8 php -S 127.0.0.1:8099), and
# allow application passwords over HTTP (define WP_ENVIRONMENT_TYPE as local).
# DESTRUCTIVE: it changes settings, creates users and blocks test IPs. Use a
# throwaway site only (CI creates one per run). Needs wp-cli and curl.
set -euo pipefail

[ $# -ge 2 ] || { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
WP_PATH=$1
URL=${2%/}
OFFLINE=0
[ "${3:-}" = --offline ] && OFFLINE=1

WP=(wp --path="$WP_PATH")
JAR=$(mktemp)
OUT=$(mktemp)
trap 'rm -f "$JAR" "$OUT"' EXIT
PASSED=0
pass() { PASSED=$((PASSED + 1)); echo "  ok   $*"; }
fail() { echo "  FAIL $*" >&2; [ -s "$OUT" ] && sed 's/<[^>]*>//g' "$OUT" | grep -v '^\s*$' | head -20 >&2; exit 1; }
# Requests appear to come from the given IP: the site trusts X-Forwarded-For from 127.0.0.1.
get() { local ip=$1; shift; curl -s -o "$OUT" -w '%{http_code}' -H "X-Forwarded-For: $ip" "$@"; }
login() { # ip user pass -> HTTP code; response headers in $OUT.h
	curl -s -o "$OUT" -D "$OUT.h" -w '%{http_code}' -H "X-Forwarded-For: $1" -b 'wordpress_test_cookie=WP%20Cookie%20check' \
		--data-urlencode "log=$2" --data-urlencode "pwd=$3" -d 'wp-submit=Log+In&testcookie=1' "$SITE_URL/wp-login.php"
}
login_error() { sed -n 's/.*<div [^>]*id="login_error"[^>]*>\(.*\)/\1/p' "$OUT" | sed 's/<[^>]*>//g' | head -c 200; }

# Addresses as this site has them (WordPress in a subdirectory, a custom
# content folder), on the origin given.
ORIGIN=$(sed -E 's#^(https?://[^/]+).*#\1#' <<< "$URL")
path_of() { "${WP[@]}" eval "echo rtrim( (string) wp_parse_url( $1, PHP_URL_PATH ), '/' );" 2>/dev/null; }
HOME_URL=$ORIGIN$(path_of 'home_url()')
SITE_URL=$ORIGIN$(path_of 'site_url()')
PLUGINS_URL=$ORIGIN$(path_of 'plugins_url()')
echo "Sentinel Shield smoke test: $URL"
[ "$HOME_URL" = "$SITE_URL" ] || echo "  (home $HOME_URL, WordPress $SITE_URL, plugins $PLUGINS_URL)"

echo "Setup"
"${WP[@]}" plugin is-active sentinel-shield || fail "the plugin is not active"
"${WP[@]}" sentinel test-mode off >/dev/null
"${WP[@]}" sentinel settings-set proxy.mode custom >/dev/null
"${WP[@]}" sentinel settings-set proxy.header X-Forwarded-For >/dev/null
"${WP[@]}" sentinel settings-set proxy.trusted_cidrs 127.0.0.1 >/dev/null
"${WP[@]}" sentinel settings-set twofa.required none >/dev/null
"${WP[@]}" sentinel login-attempts --clear >/dev/null
SMOKE_PASS="Smoke-$(date +%s)-pass"
"${WP[@]}" user delete smoke_admin smoke_user --yes >/dev/null 2>&1 || true
"${WP[@]}" user create smoke_admin smoke_admin@example.org --role=administrator --user_pass="$SMOKE_PASS" >/dev/null
"${WP[@]}" user create smoke_user smoke_user@example.org --role=subscriber --user_pass="$SMOKE_PASS" >/dev/null
"${WP[@]}" sentinel status >/dev/null && pass "plugin active, wp sentinel status works"

echo "Firewall and brute force"
[ "$(get 198.51.100.10 "$HOME_URL/")" = 200 ] && pass "home page loads" || fail "home page did not load"
[ "$(get 127.0.0.1 "$HOME_URL/")" = 200 ] || fail "home page without a forwarding header"
login 198.51.100.11 nobody-here wrong >/dev/null; UNKNOWN=$(login_error)
login 198.51.100.12 smoke_user wrong >/dev/null; WRONG=$(login_error)
[ -n "$UNKNOWN" ] && [ "$UNKNOWN" = "$WRONG" ] && pass "same message for unknown user and wrong password" || fail "login errors differ: '$UNKNOWN' / '$WRONG'"
for i in 1 2 3 4 5; do login 198.51.100.66 smoke_user "wrong$i" >/dev/null; done
login 198.51.100.66 smoke_user "$SMOKE_PASS" >/dev/null
login_error | grep -q 'Too many' || [ "$(get 198.51.100.66 "$HOME_URL/")" = 403 ] || fail "6th login after 5 failures was not refused"
pass "5 failed logins: the right password is refused too"
[ "$(get 198.51.100.66 "$HOME_URL/")" = 403 ] && pass "the IP is locked out of the site" || fail "locked-out IP still reaches the site"
[ "$(get 198.51.100.67 "$HOME_URL/")" = 200 ] && pass "other IPs are unaffected" || fail "another IP was blocked"
"${WP[@]}" sentinel unblock 198.51.100.66 >/dev/null
[ "$(get 198.51.100.66 "$HOME_URL/")" = 200 ] && pass "wp sentinel unblock lifts it" || fail "unblock did not work"

echo "REST API application passwords"
APP=$("${WP[@]}" user application-password create smoke_user smoke --porcelain 2>/dev/null || true)
if [ -n "$APP" ]; then
	rest() { curl -s -o "$OUT" -w '%{http_code}' -H "X-Forwarded-For: $1" -u "smoke_user:$2" "$HOME_URL/?rest_route=/wp/v2/users/me&context=edit"; }
	[ "$(rest 198.51.100.50 "$APP")" = 200 ] && grep -q '"smoke_user"' "$OUT" && pass "a correct application password works" || fail "application password login failed"
	for i in 1 2 3 4 5; do rest 198.51.100.51 "wrong wrong wrong $i" >/dev/null; done
	CODE=$(rest 198.51.100.51 "$APP")
	[ "$CODE" = 429 ] || [ "$CODE" = 403 ] && pass "5 wrong application passwords: the right one is refused too (HTTP $CODE)" || fail "REST guesses were not limited (HTTP $CODE)"
	"${WP[@]}" sentinel unblock 198.51.100.51 >/dev/null
else
	echo "  skip application passwords are not available (set WP_ENVIRONMENT_TYPE to local)"
fi

echo "Concurrency"
"${WP[@]}" sentinel login-attempts --clear >/dev/null
seq 1 20 | xargs -P 20 -I{} curl -s -o /dev/null -H 'X-Forwarded-For: 198.51.100.77' -b 'wordpress_test_cookie=WP%20Cookie%20check' \
	--data-urlencode 'log=smoke_user' --data-urlencode 'pwd=parallel{}' -d 'wp-submit=Log+In&testcookie=1' "$SITE_URL/wp-login.php"
TRIED=$("${WP[@]}" db query "SELECT COUNT(*) FROM $("${WP[@]}" db prefix)sentinel_login_attempts WHERE ip = INET6_ATON('198.51.100.77')" --skip-column-names 2>/dev/null | tr -d '[:space:]')
[ -n "$TRIED" ] && [ "$TRIED" -le 5 ] && pass "20 simultaneous wrong logins from one IP: $TRIED checked, never more than the limit" || fail "concurrent logins got past the limit ($TRIED checked)"
"${WP[@]}" sentinel unblock 198.51.100.77 >/dev/null

if [ "${SMOKE_EARLY_GATE:-0}" = 1 ]; then
	# The server must run with auto_prepend_file=.../early-gate.php (and SENTINEL_SHIELD_GATE_CONFIG if needed).
	echo "Early firewall (auto_prepend_file)"
	"${WP[@]}" sentinel settings-set firewall.early_gate prepend >/dev/null
	"${WP[@]}" sentinel block 198.51.100.88 --reason=smoke >/dev/null
	"${WP[@]}" sentinel early-gate rebuild >/dev/null
	CODE=$(curl -s -o "$OUT" -D "$OUT.h" -w '%{http_code}' -H 'X-Forwarded-For: 198.51.100.88' "$HOME_URL/")
	[ "$CODE" = 403 ] && grep -qi '^x-sentinel-shield-gate: early' "$OUT.h" && pass "a blocked IP is refused before WordPress loads" || fail "the early firewall did not block (HTTP $CODE)"
	CODE=$(curl -s -o "$OUT" -D "$OUT.h" -w '%{http_code}' -H 'X-Forwarded-For: 198.51.100.89' "$HOME_URL/")
	[ "$CODE" = 200 ] && ! grep -qi '^x-sentinel-shield-gate' "$OUT.h" && pass "other visitors pass through to WordPress" || fail "the early firewall blocked another visitor (HTTP $CODE)"
	DATA=$(dirname "$(cd "$WP_PATH" && pwd -P)")/sentinel-shield-data
	[ -s "$DATA/gate.json" ] && [ ! -e "$WP_PATH/wp-content/uploads/sentinel-shield/gate.json" ] && pass "the snapshot is kept outside the web root ($DATA)" || fail "the snapshot is not in $DATA"
	CODE=$(curl -s -o "$OUT" -w '%{http_code}' -H 'X-Forwarded-For: 198.51.100.88' "$PLUGINS_URL/sentinel-shield/early-gate.php")
	[ "$CODE" = 200 ] && [ ! -s "$OUT" ] && pass "early-gate.php requested directly does nothing" || fail "early-gate.php answered a direct request (HTTP $CODE)"
	"${WP[@]}" sentinel unblock 198.51.100.88 >/dev/null
	"${WP[@]}" sentinel early-gate rebuild >/dev/null
	[ "$(get 198.51.100.88 "$HOME_URL/")" = 200 ] && pass "unblocking takes effect in the early firewall" || fail "still blocked after unblock"
	"${WP[@]}" sentinel settings-set firewall.early_gate off >/dev/null
	rm -f "$OUT.h"
fi

echo "Two-factor"
"${WP[@]}" sentinel settings-set twofa.required all >/dev/null
CODE=$(login 198.51.100.20 smoke_user "$SMOKE_PASS")
grep -qi '^location:.*action=sentinel_shield_2fa' "$OUT.h" && ! grep -qi 'set-cookie: wordpress_logged_in' "$OUT.h" \
	&& pass "correct password goes to the code screen without a login cookie" || fail "no two-factor step (HTTP $CODE)"
"${WP[@]}" sentinel settings-set twofa.email false >/dev/null
login 198.51.100.21 smoke_user "$SMOKE_PASS" >/dev/null
login_error | grep -q 'two-factor' && ! grep -qi 'set-cookie: wordpress_logged_in' "$OUT.h" \
	&& pass "required account without any method is refused" || fail "required account without a method got in"
"${WP[@]}" sentinel settings-set twofa.email true >/dev/null
"${WP[@]}" sentinel settings-set twofa.required none >/dev/null
rm -f "$OUT.h"

echo "XML-RPC"
XMLRPC='<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>'
xmlrpc() { curl -s -o "$OUT" -w '%{http_code}' -H "X-Forwarded-For: $1" -H 'Content-Type: text/xml' --data "$XMLRPC" "$SITE_URL/xmlrpc.php"; }
CODE=$(xmlrpc 198.51.100.50)
[ "$CODE" = 200 ] && grep -q 'system.listMethods' "$OUT" && pass "xmlrpc.php answers by default" || fail "xmlrpc.php by default: HTTP $CODE"
"${WP[@]}" sentinel settings-set login.block_xmlrpc true >/dev/null
CODE=$(xmlrpc 198.51.100.50)
[ "$CODE" = 403 ] && ! grep -q 'methodResponse' "$OUT" && pass "Block xmlrpc.php entirely refuses it" || fail "blocked xmlrpc.php: HTTP $CODE"
CODE=$(get 198.51.100.50 "$HOME_URL/")
[ "$CODE" = 200 ] && ! grep -q 'application/rsd+xml' "$OUT" && pass "pages still load and no longer link to xmlrpc.php" || fail "home page with xmlrpc.php blocked: HTTP $CODE"
"${WP[@]}" sentinel settings-set login.block_xmlrpc false >/dev/null
[ "$(xmlrpc 198.51.100.50)" = 200 ] && pass "turning it off reopens xmlrpc.php" || fail "xmlrpc.php still refused after turning the setting off"

echo "Incident markers (October and November 2026)"
LOCKDOWN_WAS=$("${WP[@]}" sentinel settings-get modules.lockdown.enabled 2>/dev/null || echo false)
"${WP[@]}" sentinel settings-set modules.lockdown.enabled true >/dev/null
CODE=$(get 198.51.100.40 "$HOME_URL/?_9f5696=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')")
[ "$CODE" = 403 ] && pass "UpdraftCentral backdoor trigger parameter refused" || fail "trigger parameter: HTTP $CODE"
CODE=$(get 198.51.100.40 "$HOME_URL/")
[ "$CODE" = 200 ] && pass "the same address still gets normal pages" || fail "home page after a refused request: HTTP $CODE"
CODE=$(get 198.51.100.41 -b "PHPSESSID=$(printf 'A%.0s' $(seq 1 300))" "$HOME_URL/")
[ "$CODE" = 403 ] && pass "malformed PHPSESSID (PHP2Shell probe) refused" || fail "oversized PHPSESSID: HTTP $CODE"
CODE=$(get 198.51.100.41 -b 'PHPSESSID=abc123,def-456' "$HOME_URL/")
[ "$CODE" = 200 ] && pass "a normal PHPSESSID passes" || fail "normal PHPSESSID: HTTP $CODE"
CODE=$(get 43.250.53.42 "$HOME_URL/")
[ "$CODE" = 403 ] && pass "UpdraftCentral campaign address refused" || fail "campaign address: HTTP $CODE"
CODE=$(get 198.51.100.42 -d 'udrpc_message=x' "$HOME_URL/")
[ "$CODE" != 403 ] && pass "UpdraftCentral commands pass while not refused by setting (HTTP $CODE)" || fail "UpdraftCentral command refused without the setting"
"${WP[@]}" sentinel settings-set lockdown.block_updraftcentral true >/dev/null
CODE=$(get 198.51.100.42 -d 'udrpc_message=x' "$HOME_URL/")
[ "$CODE" = 403 ] && pass "UpdraftCentral commands refused by setting" || fail "UpdraftCentral command with the setting: HTTP $CODE"
"${WP[@]}" sentinel settings-set lockdown.block_updraftcentral false >/dev/null
"${WP[@]}" sentinel events --event=lockdown_request --format=csv > "$OUT" 2>&1
[ "$(grep -c 'lockdown_request' "$OUT")" -ge 4 ] && pass "refusals are in the event log" || fail "refusals missing from the event log"
"${WP[@]}" option add _uf6qdn2hmm x >/dev/null
if "${WP[@]}" sentinel scan --format=csv > "$OUT" 2>&1; then fail "scan missed the Rank Math PRO backdoor option"; fi
grep -q 'Rank Math PRO backdoor' "$OUT" && pass "scan reports the Rank Math PRO backdoor option" || fail "scan output lacks the Rank Math PRO finding"
"${WP[@]}" option delete _uf6qdn2hmm >/dev/null
UPGRADE_DIR=$("${WP[@]}" eval 'echo WP_CONTENT_DIR;')/upgrade
UPGRADE_EXISTED=$([ -d "$UPGRADE_DIR" ] && echo 1 || echo 0)
mkdir -p "$UPGRADE_DIR/wordpress-smoke/wordpress"
echo '<?php // smoke test' > "$UPGRADE_DIR/wordpress-smoke/wordpress/wp-config.php"
if "${WP[@]}" sentinel scan --format=csv > "$OUT" 2>&1; then fail "scan missed a wp-config.php in the update folder"; fi
grep -q 'wp-config.php inside the update folder' "$OUT" && pass "scan reports a wp-config.php staged in wp-content/upgrade/ (CVE-2026-119977)" || fail "scan output lacks the update folder finding"
rm -rf "$UPGRADE_DIR/wordpress-smoke"
[ "$UPGRADE_EXISTED" = 1 ] || rmdir "$UPGRADE_DIR" 2>/dev/null || true
CODE=$("${WP[@]}" eval '$r = wp_remote_get( "https://w.anad" . "net.com/bro/3/" ); echo is_wp_error( $r ) ? $r->get_error_code() : "sent";')
[ "$CODE" = sentinel_shield_blocked_outbound ] && pass "requests to anadnet.com (Quick Page/Post Redirect backdoor) are refused" || fail "anadnet.com request: $CODE"
# The refusal is logged, and the scan would rightly flag it for 7 days: remove the test's own event.
"${WP[@]}" eval 'global $wpdb; $r = SentinelShield\Plugin::instance()->container()->get( SentinelShield\Repository\EventRepository::class ); $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE event = %s AND reason LIKE %s", $r->table(), "lockdown_outbound", "%anad" . "net.com%" ) );' >/dev/null
"${WP[@]}" sentinel settings-set modules.lockdown.enabled "$LOCKDOWN_WAS" >/dev/null

echo "Health"
"${WP[@]}" sentinel health --format=csv > "$OUT" 2>&1 || true
grep -q '^state,label,detail' "$OUT" && pass "wp sentinel health reports" || fail "wp sentinel health failed"

echo "Scans"
# This server's PHP may lack the PHP2Shell fix or come from a distribution package
# (its version does not show backports). That finding is about the host, not the site: approve it.
"${WP[@]}" sentinel scan --format=csv > "$OUT" 2>&1 || true
PHP_FINDING=$(grep 'PHP2Shell' "$OUT" | grep -oE '[0-9a-f]{32}' | tail -1 || true)
if [ -n "$PHP_FINDING" ]; then
	"${WP[@]}" sentinel approve-finding "$PHP_FINDING" >/dev/null && echo "  note this server's PHP is not confirmed fixed for PHP2Shell; finding approved for the test"
fi
# Same for a PHP release newer than this server's, and for PHP's built-in server, which has no server rules.
for HOST_FINDING in $(grep -E 'security update [0-9.]+ is available|can be reached from the web' "$OUT" | grep -oE '[0-9a-f]{32}' || true); do
	"${WP[@]}" sentinel approve-finding "$HOST_FINDING" >/dev/null && echo "  note host finding approved for the test: $(grep "$HOST_FINDING" "$OUT" | cut -c1-100)"
done
"${WP[@]}" sentinel scan > "$OUT" 2>&1 && pass "malware scan: clean" || fail "malware scan reported problems"
if [ "$OFFLINE" = 0 ]; then
	"${WP[@]}" sentinel verify > "$OUT" 2>&1 && pass "core and plugins match WordPress.org checksums" || fail "checksum verification reported problems"
fi

echo "Admin pages"
curl -s -o /dev/null -c "$JAR" -H 'X-Forwarded-For: 198.51.100.30' -b 'wordpress_test_cookie=WP%20Cookie%20check' \
	--data-urlencode 'log=smoke_admin' --data-urlencode "pwd=$SMOKE_PASS" -d 'wp-submit=Log+In&testcookie=1' "$SITE_URL/wp-login.php"
SMOKE_USER_ID=$("${WP[@]}" user get smoke_user --field=ID)
PAGES="sentinel-shield sentinel-shield-rules sentinel-shield-events sentinel-shield-lockdown sentinel-shield-users sentinel-shield-users&user_id=$SMOKE_USER_ID sentinel-shield-cron sentinel-shield-tools"
for tab in general ip_detection lockout login geo blocklists server alerts lockdown modules docs; do PAGES="$PAGES sentinel-shield-settings&tab=$tab"; done
for page in $PAGES; do
	CODE=$(curl -s -o "$OUT" -w '%{http_code}' -b "$JAR" -H 'X-Forwarded-For: 198.51.100.30' "$SITE_URL/wp-admin/admin.php?page=$page")
	[ "$CODE" = 200 ] || fail "admin page $page: HTTP $CODE"
	grep -qE '(Fatal error|Warning|Notice|Deprecated)</b>:|Fatal error:' "$OUT" && fail "PHP error on admin page $page"
	grep -q 'id="wpbody-content"' "$OUT" || fail "admin page $page did not render (not logged in?)"
done
CODE=$(curl -s -o "$OUT" -w '%{http_code}' -b "$JAR" -H 'X-Forwarded-For: 198.51.100.30' "$SITE_URL/wp-admin/users.php?page=sentinel-shield-2fa")
[ "$CODE" = 200 ] && grep -q '<svg' "$OUT" || fail "two-factor setup page (HTTP $CODE)"
pass "all admin pages render without PHP errors"

echo "User permissions"
EDITOR="$SITE_URL/wp-admin/admin.php?page=sentinel-shield-users&user_id=$SMOKE_USER_ID"
admin_get() { curl -s -o "$OUT" -w '%{http_code}' -b "$JAR" -H 'X-Forwarded-For: 198.51.100.30' "$1"; }
admin_post() { curl -s -o /dev/null -D "$OUT.h" -w '%{http_code}' -b "$JAR" -H 'X-Forwarded-For: 198.51.100.30' "$@" "$SITE_URL/wp-admin/admin-post.php"; }
form_nonce() { grep -oE "$1"'[^>]*><input type="hidden" id="_wpnonce" name="_wpnonce" value="[0-9a-f]+"' "$OUT" | head -1 | grep -oE '[0-9a-f]+"$' | tr -d '"'; }
has_cap() { local caps; caps=$("${WP[@]}" user list-caps smoke_user 2>/dev/null); grep -qx "$1" <<< "$caps"; }
admin_get "$EDITOR" >/dev/null
grep -q 'name="caps\[list_users\]"' "$OUT" && grep -q 'id="ss-reauth"' "$OUT" && pass "the editor lists every capability and asks to confirm it is you first" || fail "permissions editor did not render as expected"
PERM_NONCE=$(form_nonce 'value="sentinel_shield_user_permissions"')
REAUTH_NONCE=$(form_nonce 'value="reauth"><input type="hidden" name="back" value="[^"]*"')
[ -n "$PERM_NONCE" ] && [ -n "$REAUTH_NONCE" ] || fail "permissions editor: forms without nonces"
admin_post -d action=sentinel_shield_user_permissions -d "_wpnonce=$PERM_NONCE" -d "user_id=$SMOKE_USER_ID" -d 'roles[]=subscriber' -d 'caps[list_users]=grant' >/dev/null
! has_cap list_users && pass "without a fresh confirmation nothing is saved" || fail "permissions saved without a confirmation"
CODE=$(admin_post -d action=sentinel_shield_2fa_user -d op=reauth -d "_wpnonce=$REAUTH_NONCE" --data-urlencode "back=$EDITOR" --data-urlencode "password=$SMOKE_PASS")
[ "$CODE" = 302 ] && grep -qi "^location: .*page=sentinel-shield-users" "$OUT.h" && pass "confirming it is you returns to the editor" || fail "confirmation did not return to the editor (HTTP $CODE)"
admin_get "$EDITOR" >/dev/null
PERM_NONCE=$(form_nonce 'value="sentinel_shield_user_permissions"')
admin_post -d action=sentinel_shield_user_permissions -d "_wpnonce=$PERM_NONCE" -d "user_id=$SMOKE_USER_ID" -d 'roles[]=subscriber' -d 'caps[list_users]=grant' -d 'caps[read]=inherit' >/dev/null
has_cap list_users && pass "a confirmed administrator grants a capability" || fail "the grant was not saved"
admin_post -d action=sentinel_shield_user_permissions -d "_wpnonce=$PERM_NONCE" -d "user_id=$SMOKE_USER_ID" -d 'roles[]=subscriber' -d 'caps[administrator]=grant' >/dev/null
! has_cap manage_options && pass "a role name posted as a capability is refused" || fail "a role was granted through the capability list"
PERM_EVENTS=$("${WP[@]}" sentinel events --event=user_permissions_changed --limit=5 2>/dev/null)
grep -q 'granted: list_users' <<< "$PERM_EVENTS" && pass "the change is in the event log" || fail "the permissions change was not logged"
admin_post -d action=sentinel_shield_user_permissions -d "_wpnonce=$PERM_NONCE" -d "user_id=$SMOKE_USER_ID" -d 'roles[]=subscriber' -d 'caps[list_users]=inherit' >/dev/null
! has_cap list_users || fail "the grant could not be taken back"
admin_get "$SITE_URL/wp-admin/users.php" >/dev/null
grep -qE 'page=sentinel-shield-users(&|&amp;|&#038;)user_id=' "$OUT" && pass "the Users screen links to each account's permissions" || fail "no Permissions link on the Users screen"

echo "Cleanup"
"${WP[@]}" user delete smoke_admin smoke_user --yes >/dev/null
"${WP[@]}" sentinel login-attempts --clear >/dev/null
echo "Smoke test passed: $PASSED checks."
