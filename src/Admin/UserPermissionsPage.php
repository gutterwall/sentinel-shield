<?php
/**
 * User Permissions: every account's roles and capabilities, editable one by one.
 *
 * @package SentinelShield
 */

declare(strict_types=1);

namespace SentinelShield\Admin;

use SentinelShield\Container;
use SentinelShield\Lockdown\AdminRegistry;
use SentinelShield\Repository\EventRepository;
use SentinelShield\Settings;
use SentinelShield\TwoFactor\UserTwoFactor;
use SentinelShield\Users\Permissions;

defined( 'ABSPATH' ) || exit;

/**
 * A list of accounts, and for one account: its roles, and every capability the
 * site knows (WordPress's own, grouped by what they control, and each plugin's
 * under the plugin's name) set to "from roles", "grant" or "deny", next to what
 * the account can do right now.
 *
 * Saving needs full administration rights (manage_options; on multisite the
 * network screen and manage_network_options), a valid nonce, WordPress's own
 * edit_user and promote_user checks for the account, and a fresh "confirm it is
 * you" in this login session, as adding a way to log in does: a stolen login
 * cookie alone cannot hand out capabilities. Permissions::plan() refuses
 * escalation and self-lockout. Every change is logged, and the administrator
 * lock and new-administrator alert apply as to any other change.
 */
final class UserPermissionsPage {

	public const SLUG = 'sentinel-shield-users';

	public const ACTION = 'user_permissions';

	private const PER_PAGE = 50;

	/**
	 * Constructor.
	 *
	 * @param Container $c Services.
	 */
	public function __construct( private Container $c ) {}

	/**
	 * Hooks the Users screen links.
	 */
	public function register(): void {
		add_filter( 'user_row_actions', array( $this, 'row_action' ), 10, 2 );
		add_filter( 'ms_user_row_actions', array( $this, 'row_action' ), 10, 2 );
	}

	/**
	 * Adds a "Permissions" link to each account on the Users screens.
	 *
	 * @param array<string, string> $actions Row actions.
	 * @param \WP_User              $user    Account.
	 * @return array<string, string>
	 */
	public function row_action( array $actions, \WP_User $user ): array {
		if ( current_user_can( Admin::cap() ) ) {
			$args = array( 'user_id' => $user->ID );
			if ( is_multisite() ) {
				$args['site'] = is_network_admin() ? get_main_site_id() : get_current_blog_id();
			}
			$actions['sentinel_shield_permissions'] = '<a href="' . esc_url( Admin::url( self::SLUG, $args ) ) . '">' . esc_html__( 'Permissions', 'sentinel-shield' ) . '</a>';
		}
		return $actions;
	}

	/**
	 * The site being edited (multisite: from the request, default the main site).
	 */
	private static function site(): int {
		if ( ! is_multisite() ) {
			return get_current_blog_id();
		}
		$site = isset( $_REQUEST['site'] ) ? absint( $_REQUEST['site'] ) : get_main_site_id(); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation; saving checks the nonce.
		return get_site( $site ) ? $site : get_main_site_id();
	}

	/**
	 * Page URL.
	 *
	 * @param array<string, mixed> $args Query args.
	 */
	public static function url( array $args = array() ): string {
		if ( is_multisite() && ! isset( $args['site'] ) ) {
			$args['site'] = self::site();
		}
		return Admin::url( self::SLUG, $args );
	}

	/**
	 * Renders the list or one account's editor.
	 */
	public function render(): void {
		if ( ! current_user_can( Admin::cap() ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'sentinel-shield' ), '', array( 'response' => 403 ) );
		}
		$site    = self::site();
		$user_id = isset( $_GET['user_id'] ) ? absint( $_GET['user_id'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation.
		if ( is_multisite() ) {
			switch_to_blog( $site );
		}
		try {
			echo '<div class="wrap ss-wrap ss-permissions"><h1>' . esc_html__( 'Sentinel Shield: User Permissions', 'sentinel-shield' ) . '</h1>';
			if ( is_multisite() ) {
				$this->site_picker( $site, $user_id );
			}
			$user = $user_id ? get_userdata( $user_id ) : false;
			if ( $user instanceof \WP_User ) {
				$this->editor( new \WP_User( $user->ID ), $site );
			} else {
				if ( $user_id ) {
					echo '<div class="notice notice-error inline"><p>' . esc_html__( 'That account does not exist.', 'sentinel-shield' ) . '</p></div>';
				}
				$this->list( $site );
			}
			echo '</div>';
		} finally {
			if ( is_multisite() ) {
				restore_current_blog();
			}
		}
	}

	/**
	 * Site picker (multisite): roles and capabilities are per site.
	 *
	 * @param int $site    Current site.
	 * @param int $user_id Account being edited (0 for the list).
	 */
	private function site_picker( int $site, int $user_id ): void {
		echo '<form method="get" class="ss-inline-form"><input type="hidden" name="page" value="' . esc_attr( self::SLUG ) . '">';
		if ( $user_id ) {
			echo '<input type="hidden" name="user_id" value="' . esc_attr( (string) $user_id ) . '">';
		}
		echo '<label>' . esc_html__( 'Site:', 'sentinel-shield' ) . ' <select name="site">';
		foreach ( get_sites( array( 'number' => 500 ) ) as $s ) {
			echo '<option value="' . esc_attr( (string) $s->blog_id ) . '"' . selected( (int) $s->blog_id, $site, false ) . '>' . esc_html( $s->domain . $s->path ) . '</option>';
		}
		echo '</select></label> ';
		submit_button( __( 'Show', 'sentinel-shield' ), 'secondary', '', false );
		echo '<p class="description">' . esc_html__( 'Roles and capabilities belong to each site. Super admins have every capability on every site, whatever is set here.', 'sentinel-shield' ) . '</p></form>';
	}

	/**
	 * Whether the administrator lock is enforced.
	 */
	private function lock_enforced(): bool {
		return $this->c->get( AdminRegistry::class )->enforced( (bool) $this->c->get( Settings::class )->get( 'lockdown.admin_lock', false ) );
	}

	/**
	 * The account list.
	 *
	 * @param int $site Site.
	 */
	private function list( int $site ): void {
		$search = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Search.
		$paged  = max( 1, isset( $_GET['paged'] ) ? absint( $_GET['paged'] ) : 1 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Paging.
		$args   = array(
			'blog_id' => $site,
			'number'  => self::PER_PAGE,
			'paged'   => $paged,
			'orderby' => 'login',
		);
		if ( '' !== $search ) {
			$args['search']         = '*' . $search . '*';
			$args['search_columns'] = array( 'user_login', 'user_email', 'display_name' );
		}
		$query  = new \WP_User_Query( $args );
		$admins = $this->c->get( AdminRegistry::class );
		$locked = $this->lock_enforced();

		echo '<p>' . esc_html__( 'Choose an account to see and change exactly what it may do: its roles, and any capability granted or denied on top of them, including the ones plugins add.', 'sentinel-shield' ) . '</p>';
		echo '<form method="get"><input type="hidden" name="page" value="' . esc_attr( self::SLUG ) . '">';
		if ( is_multisite() ) {
			echo '<input type="hidden" name="site" value="' . esc_attr( (string) $site ) . '">';
		}
		echo '<p class="search-box"><label class="screen-reader-text" for="ss-user-search">' . esc_html__( 'Search accounts', 'sentinel-shield' ) . '</label><input type="search" id="ss-user-search" name="s" value="' . esc_attr( $search ) . '"> ';
		submit_button( __( 'Search accounts', 'sentinel-shield' ), 'secondary', '', false );
		echo '</p></form>';

		echo '<table class="widefat striped ss-users"><thead><tr><th>' . esc_html__( 'Account', 'sentinel-shield' ) . '</th><th>' . esc_html__( 'Roles', 'sentinel-shield' ) . '</th><th>' . esc_html__( 'Own grants and denials', 'sentinel-shield' ) . '</th><th>' . esc_html__( 'Administrator powers', 'sentinel-shield' ) . '</th><th></th></tr></thead><tbody>';
		$names = wp_roles()->get_names();
		foreach ( $query->get_results() as $user ) {
			if ( ! $user instanceof \WP_User ) {
				continue;
			}
			$roles     = array_map( static fn( string $r ): string => translate_user_role( $names[ $r ] ?? $r ), Permissions::roles( $user ) );
			$overrides = Permissions::overrides( $user );
			$granted   = count( array_filter( $overrides ) );
			$denied    = count( $overrides ) - $granted;
			$power     = AdminRegistry::is_privileged( $user );
			echo '<tr><td><strong>' . esc_html( $user->user_login ) . '</strong> <span class="description">(ID ' . esc_html( (string) $user->ID ) . ')</span><br>' . esc_html( $user->display_name ) . ' &middot; ' . esc_html( $user->user_email ) . '</td>';
			echo '<td>' . esc_html( $roles ? implode( ', ', $roles ) : __( 'None', 'sentinel-shield' ) ) . '</td>';
			/* translators: 1: number granted, 2: number denied. */
			echo '<td>' . esc_html( $overrides ? sprintf( __( '%1$d granted, %2$d denied', 'sentinel-shield' ), $granted, $denied ) : '—' ) . '</td><td>';
			if ( is_multisite() && is_super_admin( $user->ID ) ) {
				echo View::pill( __( 'Super admin', 'sentinel-shield' ), 'warn' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
			} elseif ( $power ) {
				echo View::pill( __( 'Yes', 'sentinel-shield' ), 'warn' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
			} else {
				echo esc_html__( 'No', 'sentinel-shield' );
			}
			if ( $power && $locked && ! $admins->is_approved( $user ) ) {
				echo ' ' . View::pill( __( 'Locked: not approved', 'sentinel-shield' ), 'bad' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
			}
			echo '</td><td><a class="button" href="' . esc_url( self::url( array( 'user_id' => $user->ID ) ) ) . '">' . esc_html__( 'Edit permissions', 'sentinel-shield' ) . '</a></td></tr>';
		}
		if ( ! $query->get_results() ) {
			echo '<tr><td colspan="5">' . esc_html__( 'No accounts found.', 'sentinel-shield' ) . '</td></tr>';
		}
		echo '</tbody></table>';
		$pages = (int) ceil( $query->get_total() / self::PER_PAGE );
		if ( $pages > 1 ) {
			echo '<p class="ss-pages">';
			for ( $p = 1; $p <= $pages; $p++ ) {
				echo $p === $paged
					? '<strong>' . esc_html( (string) $p ) . '</strong> '
					: '<a href="' . esc_url(
						self::url(
							array_filter(
								array(
									's'     => $search,
									'paged' => $p,
								)
							)
						)
					) . '">' . esc_html( (string) $p ) . '</a> ';
			}
			echo '</p>';
		}
	}

	/**
	 * Whether the current user confirmed it is them in this session recently.
	 */
	private function fresh(): bool {
		return $this->c->get( UserTwoFactor::class )->recently_confirmed( get_current_user_id(), (string) wp_get_session_token(), time() );
	}

	/**
	 * One account's roles and capabilities.
	 *
	 * @param \WP_User $user Account.
	 * @param int      $site Site.
	 */
	private function editor( \WP_User $user, int $site ): void {
		$actor = wp_get_current_user();
		echo '<p><a href="' . esc_url( self::url() ) . '">&larr; ' . esc_html__( 'All accounts', 'sentinel-shield' ) . '</a></p>';
		/* translators: 1: login, 2: user ID, 3: display name. */
		echo '<h2>' . esc_html( sprintf( __( '%1$s (ID %2$d), %3$s', 'sentinel-shield' ), $user->user_login, $user->ID, $user->display_name ) ) . '</h2>';

		if ( is_multisite() && ! is_user_member_of_blog( $user->ID, $site ) ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'This account is not a member of this site. Add it to the site on the Users screen first, or choose another site above.', 'sentinel-shield' ) . '</p></div>';
			return;
		}
		if ( ! current_user_can( 'promote_user', $user->ID ) || ! current_user_can( 'edit_user', $user->ID ) ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'You may not change this account.', 'sentinel-shield' ) . '</p></div>';
			return;
		}
		if ( is_multisite() && is_super_admin( $user->ID ) ) {
			echo '<div class="notice notice-info inline"><p>' . esc_html__( 'This account is a super admin: it has every capability on every site, whatever is set below.', 'sentinel-shield' ) . '</p></div>';
		}
		if ( $this->lock_enforced() && AdminRegistry::is_privileged( $user ) && ! $this->c->get( AdminRegistry::class )->is_approved( $user ) ) {
			echo '<div class="notice notice-error inline"><p>' . esc_html__( 'The administrator lock is on and this account is not approved, so it has no capabilities at all until it is approved on the Malware Lockdown page.', 'sentinel-shield' ) . ' <a href="' . esc_url( Admin::url( 'sentinel-shield-lockdown' ) ) . '">' . esc_html__( 'Administrators', 'sentinel-shield' ) . '</a></p></div>';
		}
		if ( $actor->ID === $user->ID ) {
			echo '<div class="notice notice-info inline"><p>' . esc_html__( 'This is your own account. Changes that would take away your administration rights are refused.', 'sentinel-shield' ) . '</p></div>';
		}

		$fresh = $this->fresh();
		if ( ! $fresh ) {
			wp_enqueue_script( 'sentinel-shield-passkeys', plugins_url( 'assets/passkeys.js', SENTINEL_SHIELD_FILE ), array(), SENTINEL_SHIELD_VERSION, true );
			( new TwoFactorPage( $this->c ) )->reauth_card( $actor, self::url( array( 'user_id' => $user->ID ) ), __( 'To change an account\'s permissions, confirm your password (or use a passkey) first. The confirmation lasts 10 minutes in this browser session.', 'sentinel-shield' ) );
		}

		if ( ! function_exists( 'get_editable_roles' ) ) {
			require_once ABSPATH . 'wp-admin/includes/user.php';
		}
		$editable  = get_editable_roles();
		$names     = wp_roles()->get_names();
		$roles     = Permissions::roles( $user );
		$overrides = Permissions::overrides( $user );
		$from_role = Permissions::role_caps( $roles );
		$stored    = Permissions::resulting( $roles, $overrides );
		$groups    = Permissions::grouped( Permissions::known( $user ), Permissions::plugin_tokens() );

		View::form_open( self::ACTION );
		echo '<input type="hidden" name="user_id" value="' . esc_attr( (string) $user->ID ) . '">';
		if ( is_multisite() ) {
			echo '<input type="hidden" name="site" value="' . esc_attr( (string) $site ) . '">';
		}

		echo '<div class="ss-card"><h3>' . esc_html__( 'Roles', 'sentinel-shield' ) . '</h3><p class="description">' . esc_html__( 'An account can have more than one role; it gets every capability any of them gives.', 'sentinel-shield' ) . '</p><p>';
		foreach ( $names as $key => $label ) {
			$has = in_array( $key, $roles, true );
			if ( ! isset( $editable[ $key ] ) ) {
				if ( $has ) {
					// Kept as it is: the editor may not take it away.
					echo '<label class="ss-role"><input type="checkbox" checked disabled> ' . esc_html( translate_user_role( $label ) ) . ' <span class="description">(' . esc_html__( 'you cannot change this role', 'sentinel-shield' ) . ')</span></label><input type="hidden" name="roles[]" value="' . esc_attr( $key ) . '"> ';
				}
				continue;
			}
			echo '<label class="ss-role"><input type="checkbox" name="roles[]" value="' . esc_attr( $key ) . '"' . checked( $has, true, false ) . '> ' . esc_html( translate_user_role( $label ) ) . '</label> ';
		}
		echo '</p></div>';

		echo '<div class="ss-card"><h3>' . esc_html__( 'Capabilities', 'sentinel-shield' ) . '</h3>';
		echo '<p class="description">' . esc_html__( '"From roles" follows the roles above. "Grant" gives the capability even if no role does; "Deny" takes it away even if a role gives it. "Can now" is what the account can do at this moment, after WordPress\'s own rules and Sentinel Shield\'s settings (such as a disabled file editor or the administrator lock).', 'sentinel-shield' ) . '</p>';
		echo '<p><label>' . esc_html__( 'Find a capability:', 'sentinel-shield' ) . ' <input type="search" data-ss-cap-filter placeholder="edit_posts"></label></p>';
		foreach ( $groups as $key => $group ) {
			$set  = count( array_intersect( $group['caps'], array_keys( $overrides ) ) );
			$open = 'basic' !== $key || $set > 0;
			echo '<details class="ss-cap-group"' . ( $open ? ' open' : '' ) . '><summary><strong>' . esc_html( $group['label'] ) . '</strong>';
			if ( $set ) {
				/* translators: %d: number of capabilities with their own setting. */
				echo ' <span class="description">' . esc_html( sprintf( _n( '(%d set for this account)', '(%d set for this account)', $set, 'sentinel-shield' ), $set ) ) . '</span>';
			}
			echo '</summary><table class="widefat striped ss-caps"><thead><tr><th>' . esc_html__( 'Capability', 'sentinel-shield' ) . '</th><th>' . esc_html__( 'Roles give it', 'sentinel-shield' ) . '</th><th>' . esc_html__( 'Setting for this account', 'sentinel-shield' ) . '</th><th>' . esc_html__( 'Can now', 'sentinel-shield' ) . '</th></tr></thead><tbody>';
			foreach ( $group['caps'] as $cap ) {
				$state = array_key_exists( $cap, $overrides ) ? ( $overrides[ $cap ] ? 'grant' : 'deny' ) : 'inherit';
				$mine  = Permissions::holds( $actor, $cap );
				echo '<tr data-ss-cap="' . esc_attr( $cap ) . '"><td><code>' . esc_html( $cap ) . '</code></td><td>';
				if ( ! array_key_exists( $cap, $from_role ) ) {
					echo '—';
				} else {
					echo $from_role[ $cap ] ? esc_html__( 'Yes', 'sentinel-shield' ) : esc_html__( 'No (a role denies it)', 'sentinel-shield' );
				}
				echo '</td><td><select name="caps[' . esc_attr( $cap ) . ']" aria-label="' . esc_attr( $cap ) . '">';
				echo '<option value="inherit"' . selected( $state, 'inherit', false ) . '>' . esc_html__( 'From roles', 'sentinel-shield' ) . '</option>';
				// Offering a grant the editor could not make would only end in a refusal.
				if ( $mine || 'grant' === $state ) {
					echo '<option value="grant"' . selected( $state, 'grant', false ) . '>' . esc_html__( 'Grant', 'sentinel-shield' ) . '</option>';
				}
				echo '<option value="deny"' . selected( $state, 'deny', false ) . '>' . esc_html__( 'Deny', 'sentinel-shield' ) . '</option></select>';
				if ( ! $mine ) {
					echo ' <span class="description">' . esc_html__( 'you do not have this', 'sentinel-shield' ) . '</span>';
				}
				echo '</td><td>';
				$can = user_can( $user, $cap );
				echo $can ? View::pill( __( 'Yes', 'sentinel-shield' ), 'ok' ) : esc_html__( 'No', 'sentinel-shield' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
				if ( ! $can && ! empty( $stored[ $cap ] ) ) {
					echo ' <span class="description">' . esc_html__( '(switched off by a site setting or the administrator lock)', 'sentinel-shield' ) . '</span>';
				}
				echo '</td></tr>';
			}
			echo '</tbody></table></details>';
		}
		echo '<h3>' . esc_html__( 'Add a capability', 'sentinel-shield' ) . '</h3><p class="description">' . esc_html__( 'For a capability a plugin checks but no role has yet. Letters, digits, dashes and underscores; not a role name.', 'sentinel-shield' ) . '</p>';
		echo '<p><label>' . esc_html__( 'Name:', 'sentinel-shield' ) . ' <input type="text" name="new_cap" class="regular-text" pattern="[A-Za-z0-9_\-]{1,100}"></label> <select name="new_cap_state" aria-label="' . esc_attr__( 'Setting for the new capability', 'sentinel-shield' ) . '"><option value="grant">' . esc_html__( 'Grant', 'sentinel-shield' ) . '</option><option value="deny">' . esc_html__( 'Deny', 'sentinel-shield' ) . '</option></select></p>';
		echo '</div>';

		if ( $fresh ) {
			submit_button( __( 'Save permissions', 'sentinel-shield' ) );
		} else {
			submit_button( __( 'Save permissions', 'sentinel-shield' ), 'primary', 'submit', true, array( 'disabled' => 'disabled' ) );
			echo '<p class="description">' . esc_html__( 'Confirm it is you (above) to save.', 'sentinel-shield' ) . '</p>';
		}
		echo '</form>';
	}

	/**
	 * Saves one account's roles and capabilities (admin-post handler).
	 */
	public function save(): void {
		View::guard( 'sentinel_shield_' . self::ACTION );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- View::guard() above checked the capability and nonce; WPCS can't see it in a helper.
		$id   = isset( $_POST['user_id'] ) ? absint( $_POST['user_id'] ) : 0;
		$site = self::site();
		$back = self::url( array( 'user_id' => $id ) );

		// A stolen login cookie alone must not be able to hand out capabilities.
		if ( ! $this->fresh() ) {
			View::flash( 'error', __( 'Please confirm it is you (password or passkey) first. Nothing was changed.', 'sentinel-shield' ) );
			View::redirect( $back );
		}

		$roles = array();
		foreach ( isset( $_POST['roles'] ) && is_array( $_POST['roles'] ) ? wp_unslash( $_POST['roles'] ) : array() as $role ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Each value is sanitized and then checked against the roles.
			$roles[] = sanitize_text_field( (string) $role );
		}
		$states = array();
		foreach ( isset( $_POST['caps'] ) && is_array( $_POST['caps'] ) ? wp_unslash( $_POST['caps'] ) : array() as $cap => $state ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Names and states are checked by Permissions::plan().
			$states[ sanitize_text_field( (string) $cap ) ] = sanitize_key( is_scalar( $state ) ? (string) $state : '' );
		}
		$new = isset( $_POST['new_cap'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['new_cap'] ) ) ) : '';
		if ( '' !== $new ) {
			$states[ $new ] = isset( $_POST['new_cap_state'] ) && 'deny' === sanitize_key( wp_unslash( $_POST['new_cap_state'] ) ) ? 'deny' : 'grant';
		}

		// phpcs:enable WordPress.Security.NonceVerification.Missing
		if ( is_multisite() ) {
			switch_to_blog( $site );
		}
		try {
			$this->save_in_site( $id, $roles, $states );
		} finally {
			if ( is_multisite() ) {
				restore_current_blog();
			}
		}
		View::redirect( $back );
	}

	/**
	 * Checks and applies a change inside the site being edited; queues the notices.
	 *
	 * @param int                   $id     Account.
	 * @param list<string>          $roles  Roles.
	 * @param array<string, string> $states Capability settings.
	 */
	private function save_in_site( int $id, array $roles, array $states ): void {
		$target = new \WP_User( $id );
		if ( ! $target->exists() || ! current_user_can( 'promote_user', $id ) || ! current_user_can( 'edit_user', $id ) ) {
			View::flash( 'error', __( 'You may not change this account. Nothing was changed.', 'sentinel-shield' ) );
			return;
		}
		$actor = wp_get_current_user();
		$plan  = Permissions::plan( $actor, $target, $roles, $states );
		if ( is_wp_error( $plan ) ) {
			View::flash( 'error', $plan->get_error_message() . ' ' . __( 'Nothing was changed.', 'sentinel-shield' ) );
			return;
		}
		if ( Permissions::is_empty( $plan ) ) {
			View::flash( 'info', __( 'Nothing to change.', 'sentinel-shield' ) );
			return;
		}
		Permissions::apply( $target, $plan );
		$summary = Permissions::describe( $plan );
		$this->c->get( EventRepository::class )->log(
			'user_permissions_changed',
			array(
				'ip'      => (string) $this->c->get( 'client_ip' ),
				'module'  => 'users',
				/* translators: 1: login, 2: user ID, 3: changes. */
				'reason'  => sprintf( __( 'Permissions of %1$s (ID %2$d) changed: %3$s', 'sentinel-shield' ), $target->user_login, $target->ID, $summary ),
				'user_id' => $target->ID,
				'context' => array(
					'user' => $target->user_login,
					'by'   => $actor->ID,
					'site' => get_current_blog_id(),
					'plan' => $plan,
				),
			)
		);
		/* translators: 1: login, 2: changes. */
		View::flash( 'success', sprintf( __( 'Saved the permissions of %1$s: %2$s.', 'sentinel-shield' ), $target->user_login, $summary ) );

		$after = new \WP_User( $id );
		if ( AdminRegistry::is_privileged( $after ) && $this->lock_enforced() && ! $this->c->get( AdminRegistry::class )->is_approved( $after ) ) {
			View::flash( 'warning', __( 'This account now has administrator powers, but the administrator lock is on and it is not approved, so it has no capabilities until you approve it on the Malware Lockdown page.', 'sentinel-shield' ) );
		}
	}
}
