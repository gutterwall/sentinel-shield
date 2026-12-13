<?php
/**
 * Runtime lockdown measures against the SC malware and similar takeovers.
 *
 * @package SentinelShield
 */

declare(strict_types=1);

namespace SentinelShield\Lockdown;

use SentinelShield\Admin\Admin;
use SentinelShield\Repository\EventRepository;
use SentinelShield\Settings;
use SentinelShield\Support\Throttle;
use SentinelShield\Support\Mailer;

defined( 'ABSPATH' ) || exit;

/**
 * Each measure is a separate setting under lockdown.*. They are enforced with
 * WordPress filters, so they hold against anything that goes through WordPress
 * (including malware calling WordPress functions) but not against code that
 * edits files or the database directly; the scanner covers that side.
 */
final class Hardening {

	public const EDITOR_CAPS  = array( 'edit_plugins', 'edit_themes', 'edit_files' );
	public const INSTALL_CAPS = array( 'install_plugins', 'upload_plugins', 'install_themes', 'upload_themes' );

	/**
	 * Admin status before a capabilities change, per user (for change alerts).
	 *
	 * @var array<int, bool>
	 */
	private array $was_privileged = array();

	/**
	 * Users already alerted about in this request.
	 *
	 * @var array<int, true>
	 */
	private array $alerted = array();

	/**
	 * Hooks already added (register() and register_admin_lock() may both run).
	 *
	 * @var array<string, true>
	 */
	private array $hooked = array();

	/**
	 * Constructor.
	 *
	 * @param Settings        $settings Settings.
	 * @param AdminRegistry   $admins   Administrator registry.
	 * @param EventRepository $events   Event log.
	 * @param \Closure        $ip       Returns the client IP.
	 */
	public function __construct( private Settings $settings, private AdminRegistry $admins, private EventRepository $events, private \Closure $ip ) {}

	/**
	 * Hooks the enabled measures.
	 */
	public function register(): void {
		$on = fn( string $key ): bool => (bool) $this->settings->get( 'lockdown.' . $key, false );

		if ( $on( 'disable_file_editor' ) || $on( 'block_installs' ) ) {
			$this->hook_caps();
		}
		if ( $on( 'admin_lock' ) || $this->admins->is_fixed() ) {
			$this->register_admin_lock();
		}
		if ( $on( 'block_php_uploads' ) ) {
			add_filter( 'wp_handle_upload_prefilter', array( UploadGuard::class, 'filter' ) );
			add_filter( 'wp_handle_sideload_prefilter', array( UploadGuard::class, 'filter' ) );
			add_action( 'sentinel_shield_upload_blocked', array( $this, 'log_upload' ), 10, 2 );
		}
		if ( $on( 'block_chain_rpc' ) || $on( 'block_malware_hosts' ) ) {
			add_filter( 'pre_http_request', array( $this, 'filter_http' ), 0, 3 );
		}
		if ( $on( 'alert_plugin_changes' ) ) {
			add_action( 'upgrader_process_complete', array( $this, 'on_upgrader' ), 10, 2 );
			add_action( 'activated_plugin', array( $this, 'on_activated' ), 10, 2 );
		}
		if ( $on( 'protect_self' ) ) {
			add_filter( 'pre_update_option_active_plugins', array( $this, 'keep_active' ), 10, 2 );
			add_filter( 'pre_update_site_option_active_sitewide_plugins', array( $this, 'keep_active_network' ), 10, 2 );
			add_action( 'deactivate_plugin', array( $this, 'guard_deactivate' ), 0 );
			add_action( 'delete_plugin', array( $this, 'guard_delete' ), 0 );
		}
		if ( $on( 'alert_admin_changes' ) ) {
			add_action( 'update_user_meta', array( $this, 'before_caps_change' ), 10, 3 );
			add_action( 'updated_user_meta', array( $this, 'after_caps_change' ), 10, 3 );
			add_action( 'added_user_meta', array( $this, 'after_caps_change' ), 10, 3 );
			add_action( 'granted_super_admin', array( $this, 'on_super_admin' ) );
		}
	}

	/**
	 * Hooks the administrator lock. Also called on its own when SENTINEL_SHIELD_ADMINS
	 * is defined, so the wp-config.php list holds even if protection or this module
	 * is switched off in the database.
	 */
	public function register_admin_lock(): void {
		if ( isset( $this->hooked['lock'] ) ) {
			return;
		}
		$this->hooked['lock'] = true;
		$this->hook_caps();
		add_action( 'admin_init', array( $this, 'log_locked_user' ) );
		add_action( is_multisite() ? 'network_admin_notices' : 'admin_notices', array( $this, 'lock_notices' ) );
		if ( is_multisite() ) {
			add_action( 'admin_notices', array( $this, 'lock_notices' ) );
		}
	}

	/**
	 * Adds the capability filter once.
	 */
	private function hook_caps(): void {
		if ( ! isset( $this->hooked['caps'] ) ) {
			$this->hooked['caps'] = true;
			add_filter( 'map_meta_cap', array( $this, 'map_meta_cap' ), PHP_INT_MAX, 4 );
		}
	}

	/**
	 * Whether the administrator lock applies (setting on, or a wp-config.php list).
	 */
	private function lock_on(): bool {
		return $this->admins->is_fixed() || (bool) $this->settings->get( 'lockdown.admin_lock', false );
	}

	/**
	 * Removes file editing, installs and (for unapproved admins) every capability.
	 *
	 * @param list<string> $caps    Primitive caps required.
	 * @param string       $cap     Capability checked.
	 * @param int          $user_id User.
	 * @param array<mixed> $args    Extra args.
	 * @return list<string>
	 */
	public function map_meta_cap( array $caps, string $cap, int $user_id, array $args ): array {
		// A locked account keeps the dashboard and its own profile (where it sees why it is locked).
		$own_profile = 'edit_user' === $cap && isset( $args[0] ) && (int) $args[0] === $user_id;
		if ( $this->lock_on() && ! $own_profile && ! in_array( $cap, array( 'read', 'exist' ), true ) && $this->admins->is_locked( $user_id ) ) {
			return array( 'do_not_allow' );
		}
		if ( $this->settings->get( 'lockdown.disable_file_editor', false ) && in_array( $cap, self::EDITOR_CAPS, true ) ) {
			$caps[] = 'do_not_allow';
		}
		if ( $this->settings->get( 'lockdown.block_installs', false ) && in_array( $cap, self::INSTALL_CAPS, true ) ) {
			$caps[] = 'do_not_allow';
		}
		return $caps;
	}

	/**
	 * Logs (hourly) when a locked account uses the admin.
	 */
	public function log_locked_user(): void {
		$user_id = get_current_user_id();
		if ( $this->lock_on() && $this->admins->is_locked( $user_id ) && Throttle::once( 'lockdown_denied_' . $user_id, HOUR_IN_SECONDS ) ) {
			$user = wp_get_current_user();
			$this->log(
				'lockdown_admin_denied',
				/* translators: 1: login, 2: user ID. */
				sprintf( __( 'Unapproved administrator %1$s (ID %2$d) was denied admin rights', 'sentinel-shield' ), $user->user_login, $user_id ),
				array( 'target' => $user_id )
			);
		}
	}

	/**
	 * Explains the lock to a locked user; tells approved admins about pending accounts.
	 */
	public function lock_notices(): void {
		$user_id = get_current_user_id();
		if ( $this->lock_on() && $this->admins->is_locked( $user_id ) ) {
			echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Sentinel Shield:', 'sentinel-shield' ) . '</strong> ';
			if ( $this->admins->is_fixed() ) {
				printf(
					/* translators: %s: login. */
					esc_html__( 'Your administrator rights are suspended: the administrator list is fixed in wp-config.php (SENTINEL_SHIELD_ADMINS) and does not include %s. Ask whoever manages the site\'s files to add this account.', 'sentinel-shield' ),
					esc_html( wp_get_current_user()->user_login )
				);
			} else {
				printf(
					/* translators: %d: user ID. */
					esc_html__( 'Your administrator rights are suspended by the administrator lock until an approved administrator approves this account on Sentinel Shield → Malware Lockdown (or runs: wp sentinel approve-admin %d).', 'sentinel-shield' ),
					(int) $user_id
				);
			}
			echo '</p></div>';
			return;
		}
		if ( ! current_user_can( Admin::cap() ) ) {
			return;
		}
		$risky = array_filter( $this->admins->fixed_report(), static fn( array $e ): bool => in_array( $e['state'], array( 'missing', 'id_mismatch' ), true ) );
		if ( $risky ) {
			echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Sentinel Shield:', 'sentinel-shield' ) . '</strong> ';
			/* translators: %s: list of entries. */
			echo esc_html( sprintf( __( 'SENTINEL_SHIELD_ADMINS in wp-config.php has entries that match no account: %s. Anyone who creates an account with that login would become an approved administrator. Remove them, or pin each entry to its user ID (login#ID).', 'sentinel-shield' ), implode( ', ', array_column( $risky, 'entry' ) ) ) );
			echo '</p></div>';
		}
		$screen = get_current_screen();
		if ( $screen && str_contains( (string) $screen->id, 'sentinel-shield-lockdown' ) ) {
			return;
		}
		$pending = count( $this->admins->pending() );
		if ( $pending > 0 ) {
			echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Sentinel Shield:', 'sentinel-shield' ) . '</strong> ';
			/* translators: %d: number of accounts. */
			echo esc_html( sprintf( _n( '%d administrator account is waiting for approval and has no admin rights until then.', '%d administrator accounts are waiting for approval and have no admin rights until then.', $pending, 'sentinel-shield' ), $pending ) );
			echo ' <a href="' . esc_url( Admin::url( 'sentinel-shield-lockdown' ) . '#ss-admins' ) . '">' . esc_html__( 'Review', 'sentinel-shield' ) . '</a></p></div>';
		}
	}

	/**
	 * Logs a rejected upload.
	 *
	 * @param string $name   File name.
	 * @param string $reason Why.
	 */
	public function log_upload( string $name, string $reason ): void {
		$name = sanitize_text_field( $name );
		$this->log( 'lockdown_upload', $name . ': ' . $reason, array( 'file' => $name ) );
	}

	/**
	 * Blocks WordPress HTTP API requests to known malware hosts and blockchain RPC gateways.
	 *
	 * @param false|array<mixed>|\WP_Error $pre  Short-circuit value.
	 * @param array<string, mixed>         $args Request arguments.
	 * @param string                       $url  URL.
	 * @return false|array<mixed>|\WP_Error
	 */
	public function filter_http( mixed $pre, array $args, string $url ): mixed {
		if ( false !== $pre ) {
			return $pre;
		}
		$malware = $this->settings->get( 'lockdown.block_malware_hosts', false ) ? Advisories::outbound_match( $url ) : null;
		$why     = $malware ?? ( $this->settings->get( 'lockdown.block_chain_rpc', false ) ? OutboundGuard::match( $url, $args ) : null );
		if ( null === $why ) {
			return $pre;
		}
		$host = (string) wp_parse_url( $url, PHP_URL_HOST );
		if ( Throttle::once_within_budget( 'lockdown_out_' . md5( $host . $why ), 5 * MINUTE_IN_SECONDS, 'lockdown_out', 30, 5 * MINUTE_IN_SECONDS ) ) {
			$caller = self::caller();
			$this->log(
				'lockdown_outbound',
				/* translators: 1: host, 2: match reason, 3: file. */
				sprintf( __( 'Blocked request to %1$s (%2$s) from %3$s', 'sentinel-shield' ), $host, $why, '' !== $caller ? $caller : '?' ),
				array(
					'url'    => strtok( $url, '?' ),
					'match'  => $why,
					'caller' => $caller,
				)
			);
		}
		return new \WP_Error(
			'sentinel_shield_blocked_outbound',
			null !== $malware
				? __( 'Blocked by Sentinel Shield: this host is known to serve malware.', 'sentinel-shield' )
				: __( 'Blocked by Sentinel Shield: requests to blockchain gateways are disabled on this site.', 'sentinel-shield' )
		);
	}

	/**
	 * Logs plugin installs (and alerts on suspicious ones).
	 *
	 * @param mixed                $upgrader WP_Upgrader instance.
	 * @param array<string, mixed> $extra    What was done.
	 */
	public function on_upgrader( mixed $upgrader, array $extra ): void {
		if ( 'plugin' !== ( $extra['type'] ?? '' ) || 'install' !== ( $extra['action'] ?? '' ) || ! is_object( $upgrader ) || ! method_exists( $upgrader, 'plugin_info' ) ) {
			return;
		}
		$file = (string) $upgrader->plugin_info();
		if ( '' !== $file ) {
			$this->plugin_changed( $file, 'installed' );
		}
	}

	/**
	 * Logs plugin activations (and alerts on suspicious ones).
	 *
	 * @param string $plugin  Plugin file.
	 * @param bool   $network Network-wide.
	 */
	public function on_activated( string $plugin, bool $network = false ): void {
		$this->plugin_changed( $plugin, $network ? 'network-activated' : 'activated' );
	}

	/**
	 * Through which channel the current request changes the site.
	 */
	public static function channel(): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Presence check only.
		if ( RequestGuard::is_updraftcentral( $_POST ) ) {
			return 'updraftcentral';
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return 'rest';
		}
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
		}
		if ( wp_doing_cron() ) {
			return 'cron';
		}
		return 'web';
	}

	/**
	 * Logs a plugin install or activation; emails when it looks like a takeover.
	 *
	 * @param string $file   Plugin file relative to the plugins folder.
	 * @param string $action installed|activated|network-activated.
	 */
	private function plugin_changed( string $file, string $action ): void {
		$path = WP_PLUGIN_DIR . '/' . $file;
		$code = is_file( $path ) ? (string) file_get_contents( $path, false, null, 0, 262144 ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file inspection.
		$name = '';
		if ( is_file( $path ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
			$name = (string) ( get_plugin_data( $path, false, false )['Name'] ?? '' );
		}
		$markers = array_values( array_filter( Advisories::code_markers(), static fn( array $m ): bool => 'critical' === $m[1] && (bool) preg_match( $m[0], $code ) ) );
		$channel = self::channel();
		$user    = wp_get_current_user();
		$labels  = array(
			'updraftcentral' => __( 'an UpdraftCentral remote command', 'sentinel-shield' ),
			'cli'            => __( 'WP-CLI', 'sentinel-shield' ),
			'rest'           => __( 'the REST API', 'sentinel-shield' ),
			'xmlrpc'         => __( 'XML-RPC', 'sentinel-shield' ),
			'cron'           => __( 'a scheduled task', 'sentinel-shield' ),
			'web'            => __( 'the dashboard or a web request', 'sentinel-shield' ),
		);
		$by      = $user->exists()
			/* translators: 1: login, 2: user ID, 3: channel. */
			? sprintf( __( '%1$s (ID %2$d) through %3$s', 'sentinel-shield' ), $user->user_login, $user->ID, $labels[ $channel ] )
			/* translators: %s: channel. */
			: sprintf( __( 'no logged-in user, through %s', 'sentinel-shield' ), $labels[ $channel ] );
		$why = array();
		if ( $markers ) {
			$why[] = implode( '; ', array_column( $markers, 2 ) );
		}
		if ( 'updraftcentral' === $channel ) {
			$why[] = __( 'sent as an UpdraftCentral remote command, the way the backdoors of 18 and 19 October 2026 were installed', 'sentinel-shield' );
		}
		if ( ! $user->exists() && 'cli' !== $channel ) {
			$why[] = __( 'no logged-in user did this', 'sentinel-shield' );
		}
		$this->log(
			'lockdown_plugin_change',
			/* translators: 1: action, 2: plugin name, 3: file, 4: who. */
			mb_substr( sprintf( __( 'Plugin %1$s: %2$s (%3$s), by %4$s', 'sentinel-shield' ), $action, '' !== $name ? $name : $file, $file, $by ) . ( $why ? ' — ' . implode( '; ', $why ) : '' ), 0, 255 ),
			array(
				'plugin'  => $file,
				'action'  => $action,
				'channel' => $channel,
				'risky'   => (bool) $why,
			)
		);
		if ( ! $why || ! Throttle::once( 'lockdown_plugin_mail_' . md5( $file . $action ), HOUR_IN_SECONDS ) ) {
			return;
		}
		$lines = array(
			/* translators: 1: action, 2: site URL. */
			sprintf( __( 'A plugin was %1$s on %2$s in a way that looks like a takeover.', 'sentinel-shield' ), $action, home_url( '/' ) ),
			'',
			/* translators: %s: plugin name and file. */
			sprintf( __( 'Plugin: %s', 'sentinel-shield' ), ( '' !== $name ? $name . ' ' : '' ) . '(' . $file . ')' ),
			/* translators: %s: who. */
			sprintf( __( 'By: %s', 'sentinel-shield' ), $by ),
			/* translators: %s: IP address. */
			sprintf( __( 'From IP: %s', 'sentinel-shield' ), ( $this->ip )() ),
			/* translators: %s: reasons. */
			sprintf( __( 'Why this alert: %s', 'sentinel-shield' ), implode( '; ', $why ) ),
			'',
			__( 'If you did not do this, delete the plugin, check the Users screen for new accounts, change administrator passwords, and run the malware scan:', 'sentinel-shield' ),
			Admin::url( 'sentinel-shield-lockdown' ),
		);
		Mailer::send(
			(string) get_site_option( 'admin_email' ),
			/* translators: %s: site name. */
			sprintf( __( '[%s] Suspicious plugin install', 'sentinel-shield' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
			implode( "\n", $lines ),
			'alert'
		);
	}

	/**
	 * Keeps Sentinel Shield in active_plugins unless an administrator deactivated it.
	 *
	 * @param mixed $value     New value.
	 * @param mixed $old_value Old value.
	 * @return mixed
	 */
	public function keep_active( mixed $value, mixed $old_value ): mixed {
		$base = plugin_basename( SENTINEL_SHIELD_FILE );
		if ( is_array( $value ) && in_array( $base, (array) $old_value, true ) && ! in_array( $base, $value, true ) && ! $this->change_allowed() ) {
			$value[] = $base;
			$this->log_tamper( __( 'Blocked an attempt to deactivate Sentinel Shield', 'sentinel-shield' ) );
		}
		return $value;
	}

	/**
	 * Network-activation counterpart of keep_active().
	 *
	 * @param mixed $value     New value.
	 * @param mixed $old_value Old value.
	 * @return mixed
	 */
	public function keep_active_network( mixed $value, mixed $old_value ): mixed {
		$base = plugin_basename( SENTINEL_SHIELD_FILE );
		if ( is_array( $value ) && is_array( $old_value ) && isset( $old_value[ $base ] ) && ! isset( $value[ $base ] ) && ! $this->change_allowed() ) {
			$value[ $base ] = $old_value[ $base ];
			$this->log_tamper( __( 'Blocked an attempt to network-deactivate Sentinel Shield', 'sentinel-shield' ) );
		}
		return $value;
	}

	/**
	 * Stops a (non-silent) deactivation before its hooks run.
	 *
	 * @param string $plugin Plugin basename.
	 */
	public function guard_deactivate( string $plugin ): void {
		if ( plugin_basename( SENTINEL_SHIELD_FILE ) === $plugin && ! $this->change_allowed() ) {
			$this->log_tamper( __( 'Blocked an attempt to deactivate Sentinel Shield', 'sentinel-shield' ) );
			wp_die( esc_html__( 'Sentinel Shield can only be deactivated by an administrator from the Plugins screen or WP-CLI.', 'sentinel-shield' ), '', array( 'response' => 403 ) );
		}
	}

	/**
	 * Stops deletion of the plugin files unless an administrator asked for it.
	 *
	 * @param string $plugin Plugin basename.
	 */
	public function guard_delete( string $plugin ): void {
		if ( plugin_basename( SENTINEL_SHIELD_FILE ) === $plugin && ! $this->change_allowed() ) {
			$this->log_tamper( __( 'Blocked an attempt to delete Sentinel Shield', 'sentinel-shield' ) );
			wp_die( esc_html__( 'Sentinel Shield can only be deleted by an administrator from the Plugins screen or WP-CLI.', 'sentinel-shield' ), '', array( 'response' => 403 ) );
		}
	}

	/**
	 * Whether the current request may deactivate or delete this plugin: WP-CLI, or
	 * an administrator acting through the Plugins screen or an update (valid nonce).
	 */
	public function change_allowed(): bool {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ! file_exists( SENTINEL_SHIELD_FILE ) ) {
			return true;
		}
		if ( ! is_user_logged_in() || ! current_user_can( 'activate_plugins' ) ) {
			return false;
		}
		if ( doing_action( 'upgrader_pre_install' ) ) {
			return current_user_can( 'update_plugins' );
		}
		$base   = plugin_basename( SENTINEL_SHIELD_FILE );
		$nonces = array();
		foreach ( array( '_wpnonce', '_ajax_nonce' ) as $field ) {
			if ( isset( $_REQUEST[ $field ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Verified below.
				$nonces[] = sanitize_text_field( wp_unslash( $_REQUEST[ $field ] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Verified below.
			}
		}
		foreach ( $nonces as $nonce ) {
			foreach ( array( 'deactivate-plugin_' . $base, 'bulk-plugins', 'updates', 'upgrade-plugin_' . $base, 'bulk-update-plugins' ) as $action ) {
				if ( wp_verify_nonce( $nonce, $action ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Remembers whether a user was an admin before their capabilities change.
	 *
	 * @param int    $meta_id   Meta ID.
	 * @param int    $user_id   User.
	 * @param string $meta_key  Key.
	 */
	public function before_caps_change( int $meta_id, int $user_id, string $meta_key ): void {
		unset( $meta_id );
		if ( self::is_caps_key( $meta_key ) ) {
			$user                             = get_userdata( $user_id );
			$this->was_privileged[ $user_id ] = $user instanceof \WP_User && AdminRegistry::is_privileged( $user );
		}
	}

	/**
	 * Alerts when a capabilities change makes a user an admin.
	 *
	 * @param int    $meta_id  Meta ID.
	 * @param int    $user_id  User.
	 * @param string $meta_key Key.
	 */
	public function after_caps_change( int $meta_id, int $user_id, string $meta_key ): void {
		unset( $meta_id );
		if ( ! self::is_caps_key( $meta_key ) || ! empty( $this->was_privileged[ $user_id ] ) ) {
			return;
		}
		$user = new \WP_User( $user_id );
		if ( $user->exists() && AdminRegistry::is_privileged( $user ) ) {
			$this->admin_added( $user );
		}
	}

	/**
	 * Alerts on a new super admin.
	 *
	 * @param int $user_id User.
	 */
	public function on_super_admin( int $user_id ): void {
		$user = get_userdata( $user_id );
		if ( $user instanceof \WP_User ) {
			$this->admin_added( $user );
		}
	}

	/**
	 * Logs and emails a new administrator account.
	 *
	 * @param \WP_User $user New admin.
	 */
	private function admin_added( \WP_User $user ): void {
		if ( isset( $this->alerted[ $user->ID ] ) ) {
			return;
		}
		$this->alerted[ $user->ID ] = true;
		$actor                      = wp_get_current_user();
		$by                         = $actor->exists()
			/* translators: 1: login, 2: user ID. */
			? sprintf( __( '%1$s (ID %2$d)', 'sentinel-shield' ), $actor->user_login, $actor->ID )
			: ( defined( 'WP_CLI' ) && WP_CLI ? __( 'WP-CLI', 'sentinel-shield' ) : __( 'no logged-in user (code, WP-CLI or a scheduled task)', 'sentinel-shield' ) );
		$this->log(
			'lockdown_admin_added',
			/* translators: 1: login, 2: user ID, 3: who. */
			sprintf( __( 'New administrator %1$s (ID %2$d), by %3$s', 'sentinel-shield' ), $user->user_login, $user->ID, $by ),
			array( 'target' => $user->ID )
		);
		if ( ! Throttle::once( 'lockdown_admin_mail_' . $user->ID, HOUR_IN_SECONDS ) ) {
			return;
		}
		$locked = $this->lock_on() && $this->admins->has_list() && ! $this->admins->is_approved( $user );
		if ( ! $locked ) {
			$advice = __( 'If you did not expect this, remove the account and change all administrator passwords:', 'sentinel-shield' );
		} elseif ( $this->admins->is_fixed() ) {
			$advice = __( 'The administrator list is fixed in wp-config.php (SENTINEL_SHIELD_ADMINS) and does not include this account, so it has no admin rights. If you expected it, add it there; otherwise remove the account:', 'sentinel-shield' );
		} else {
			$advice = __( 'The administrator lock is on, so this account has no admin rights until you approve it:', 'sentinel-shield' );
		}
		$lines = array(
			/* translators: %s: site URL. */
			sprintf( __( 'A new administrator account was created or promoted on %s.', 'sentinel-shield' ), home_url( '/' ) ),
			'',
			/* translators: %s: login. */
			sprintf( __( 'Account: %s', 'sentinel-shield' ), $user->user_login ),
			/* translators: %s: email. */
			sprintf( __( 'Email: %s', 'sentinel-shield' ), $user->user_email ),
			/* translators: %s: who. */
			sprintf( __( 'Changed by: %s', 'sentinel-shield' ), $by ),
			/* translators: %s: IP address. */
			sprintf( __( 'From IP: %s', 'sentinel-shield' ), ( $this->ip )() ),
			'',
			$advice,
			Admin::url( 'sentinel-shield-lockdown' ),
		);
		Mailer::send(
			(string) get_site_option( 'admin_email' ),
			/* translators: %s: site name. */
			sprintf( __( '[%s] New administrator account', 'sentinel-shield' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
			implode( "\n", $lines ),
			'alert'
		);
	}

	/**
	 * Logs a blocked deactivation or deletion.
	 *
	 * @param string $what Description.
	 */
	private function log_tamper( string $what ): void {
		$caller = self::caller();
		$this->log( 'lockdown_tamper', $what . ( '' !== $caller ? ' (' . $caller . ')' : '' ), array( 'caller' => $caller ) );
	}

	/**
	 * Writes an event.
	 *
	 * @param string               $event   Event type.
	 * @param string               $reason  Description.
	 * @param array<string, mixed> $context Extra data.
	 */
	private function log( string $event, string $reason, array $context = array() ): void {
		$this->events->log(
			$event,
			array(
				'ip'         => ( $this->ip )(),
				'module'     => 'lockdown',
				'reason'     => $reason,
				'uri'        => isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '',
				'user_agent' => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '',
				'user_id'    => get_current_user_id(),
				'context'    => $context,
			)
		);
	}

	/**
	 * The first file in the call stack outside WordPress core and this plugin,
	 * which shows where a blocked request or deactivation came from.
	 */
	public static function caller(): string {
		$own  = wp_normalize_path( dirname( SENTINEL_SHIELD_FILE ) ) . '/src/';
		$core = array( wp_normalize_path( ABSPATH . WPINC ) . '/', wp_normalize_path( ABSPATH . 'wp-admin' ) . '/' );
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 30 ) as $frame ) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Needed to name the responsible file.
			$file = wp_normalize_path( (string) ( $frame['file'] ?? '' ) );
			if ( '' === $file || str_starts_with( $file, $own ) || str_starts_with( $file, $core[0] ) || str_starts_with( $file, $core[1] ) ) {
				continue;
			}
			$root = wp_normalize_path( ABSPATH );
			return ( str_starts_with( $file, $root ) ? substr( $file, strlen( $root ) ) : $file ) . ':' . (int) ( $frame['line'] ?? 0 );
		}
		return '';
	}

	/**
	 * Whether a user meta key holds capabilities: this site's, or on multisite
	 * any site's, since an administrator of any site is administrator-level there.
	 *
	 * @param string $meta_key Key.
	 */
	private static function is_caps_key( string $meta_key ): bool {
		global $wpdb;
		return is_multisite() ? null !== AdminRegistry::caps_site( $meta_key ) : $wpdb->get_blog_prefix() . 'capabilities' === $meta_key;
	}
}
