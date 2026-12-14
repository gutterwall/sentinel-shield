<?php
/**
 * Per-user roles and capabilities: what exists, what a user has, and safe changes.
 *
 * @package SentinelShield
 */

declare(strict_types=1);

namespace SentinelShield\Users;

use SentinelShield\Admin\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * WordPress keeps a user's roles and their own capabilities in one array
 * (wp_capabilities): a role name set to true gives the role, any other name
 * set to true or false grants or denies that one capability over what the
 * roles give. This class reads that array, lists every capability the site
 * knows (grouped by what it controls and, for plugins, by the plugin), and
 * turns an edit into a checked plan before anything is written.
 *
 * The checks are what make a capability editor safe to have:
 * - nobody grants a capability or role they do not hold themselves;
 * - a role name cannot be smuggled in as a "capability" (it would grant the role);
 * - roles the editor may not assign (editable_roles) cannot be added or removed;
 * - an administrator cannot take their own administration rights away;
 * - on multisite the account must belong to the site being edited.
 *
 * Run everything here inside the site being edited (switch_to_blog on multisite).
 */
final class Permissions {

	/**
	 * Names that are never stored as a user's own capability.
	 */
	public const FORBIDDEN = array( 'do_not_allow', 'exist' );

	/**
	 * Core capabilities by what they control, in display order. Only ones a
	 * role or account can store: WordPress works out meta capabilities such as
	 * add_users, install_languages or view_site_health_checks from these, so
	 * granting or denying them by name would do nothing.
	 */
	public const CORE = array(
		'basic'      => array( 'read' ),
		'posts'      => array( 'edit_posts', 'edit_others_posts', 'edit_published_posts', 'edit_private_posts', 'publish_posts', 'read_private_posts', 'delete_posts', 'delete_others_posts', 'delete_published_posts', 'delete_private_posts' ),
		'pages'      => array( 'edit_pages', 'edit_others_pages', 'edit_published_pages', 'edit_private_pages', 'publish_pages', 'read_private_pages', 'delete_pages', 'delete_others_pages', 'delete_published_pages', 'delete_private_pages' ),
		'content'    => array( 'upload_files', 'unfiltered_html', 'unfiltered_upload', 'moderate_comments', 'manage_categories', 'manage_links', 'edit_dashboard' ),
		'users'      => array( 'list_users', 'create_users', 'edit_users', 'promote_users', 'remove_users', 'delete_users' ),
		'appearance' => array( 'switch_themes', 'edit_theme_options', 'install_themes', 'update_themes', 'delete_themes', 'edit_themes' ),
		'plugins'    => array( 'activate_plugins', 'install_plugins', 'update_plugins', 'delete_plugins', 'edit_plugins' ),
		'site'       => array( 'manage_options', 'update_core', 'edit_files', 'import', 'export' ),
	);

	/**
	 * Network capabilities: only super admins have them, whatever a site's
	 * capability list says, so they are not offered per site.
	 */
	public const NETWORK = array( 'manage_network', 'manage_sites', 'manage_network_users', 'manage_network_plugins', 'manage_network_themes', 'manage_network_options', 'upgrade_network', 'setup_network', 'create_sites', 'delete_sites' );

	/**
	 * Labels of the core groups.
	 *
	 * @return array<string, string>
	 */
	public static function group_labels(): array {
		return array(
			'basic'      => __( 'Basic access', 'sentinel-shield' ),
			'posts'      => __( 'Posts', 'sentinel-shield' ),
			'pages'      => __( 'Pages', 'sentinel-shield' ),
			'content'    => __( 'Media, comments and content', 'sentinel-shield' ),
			'users'      => __( 'Users', 'sentinel-shield' ),
			'appearance' => __( 'Themes and appearance', 'sentinel-shield' ),
			'plugins'    => __( 'Plugins', 'sentinel-shield' ),
			'site'       => __( 'Settings, updates and tools', 'sentinel-shield' ),
		);
	}

	/**
	 * Whether a name may be stored as a user's own capability: letters, digits,
	 * dashes and underscores, not a role (that would grant the role), not one of
	 * WordPress's special names, not a legacy user level.
	 *
	 * @param string $cap Capability.
	 */
	public static function valid_cap( string $cap ): bool {
		return 1 === preg_match( '/^[A-Za-z0-9_\-]{1,100}$/', $cap )
			&& ! in_array( $cap, self::FORBIDDEN, true )
			&& ! wp_roles()->is_role( $cap )
			&& 1 !== preg_match( '/^level_\d+$/', $cap );
	}

	/**
	 * Every capability the site knows: core, every role's, the user's own, and
	 * any a plugin adds with the sentinel_shield_known_capabilities filter.
	 *
	 * @param \WP_User|null $user Include this user's own capabilities.
	 * @return list<string>
	 */
	public static function known( ?\WP_User $user = null ): array {
		$caps = array_merge( ...array_values( self::CORE ) );
		foreach ( wp_roles()->roles as $role ) {
			$caps = array_merge( $caps, array_keys( (array) ( $role['capabilities'] ?? array() ) ) );
		}
		if ( $user ) {
			$caps = array_merge( $caps, array_keys( self::overrides( $user ) ) );
		}
		/**
		 * Filters the capabilities offered by the user permissions editor, so a
		 * plugin can list capabilities that no role has yet.
		 *
		 * @param list<string> $caps Capability names.
		 */
		$caps = (array) apply_filters( 'sentinel_shield_known_capabilities', $caps );
		$out  = array();
		foreach ( $caps as $cap ) {
			$cap = is_string( $cap ) ? $cap : '';
			if ( self::valid_cap( $cap ) && ! in_array( $cap, self::NETWORK, true ) ) {
				$out[ $cap ] = true;
			}
		}
		return array_keys( $out );
	}

	/**
	 * Capabilities grouped for display: the core groups in order, then one group
	 * per plugin that owns capabilities, then the rest.
	 *
	 * @param list<string>          $caps    Capabilities.
	 * @param array<string, string> $plugins Token => plugin name (plugin_tokens()).
	 * @return array<string, array{label:string, caps:list<string>}>
	 */
	public static function grouped( array $caps, array $plugins ): array {
		$labels = self::group_labels();
		$groups = array();
		foreach ( self::CORE as $key => $core ) {
			$groups[ $key ] = array(
				'label' => $labels[ $key ],
				'caps'  => array_values( array_intersect( $core, $caps ) ),
			);
		}
		$core  = array_merge( ...array_values( self::CORE ) );
		$extra = array();
		foreach ( array_diff( $caps, $core ) as $cap ) {
			$owner = self::plugin_owner( $cap, $plugins );
			$key   = null === $owner ? 'other' : 'plugin:' . $owner;
			if ( ! isset( $extra[ $key ] ) ) {
				$extra[ $key ] = array(
					/* translators: %s: plugin name. */
					'label' => null === $owner ? __( 'Other capabilities (added by plugins, themes or by hand)', 'sentinel-shield' ) : sprintf( __( 'Plugin: %s', 'sentinel-shield' ), $plugins[ $owner ] ),
					'caps'  => array(),
				);
			}
			$extra[ $key ]['caps'][] = $cap;
		}
		// Plugins by name, "other" last.
		uksort( $extra, static fn( string $a, string $b ): int => array( 'other' === $a, $a ) <=> array( 'other' === $b, $b ) );
		foreach ( $extra as &$group ) {
			sort( $group['caps'] );
		}
		unset( $group );
		return array_filter( array_merge( $groups, $extra ), static fn( array $g ): bool => array() !== $g['caps'] );
	}

	/**
	 * Name fragments that identify installed plugins in capability names: each
	 * plugin's folder (its file name for a single-file plugin) and text domain,
	 * with dashes as underscores.
	 *
	 * @return array<string, string> Token => plugin name.
	 */
	public static function plugin_tokens(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out = array();
		foreach ( get_plugins() as $file => $data ) {
			$name   = (string) ( $data['Name'] ?? $file );
			$folder = dirname( $file );
			foreach ( array( '.' === $folder ? basename( $file, '.php' ) : $folder, (string) ( $data['TextDomain'] ?? '' ) ) as $token ) {
				$token = strtolower( str_replace( array( '-', ' ' ), '_', $token ) );
				if ( strlen( $token ) >= 3 ) {
					$out[ $token ] = $name;
				}
			}
		}
		return $out;
	}

	/**
	 * The plugin whose token appears in a capability name (the longest match), or null.
	 *
	 * @param string                $cap     Capability.
	 * @param array<string, string> $plugins Token => plugin name.
	 */
	public static function plugin_owner( string $cap, array $plugins ): ?string {
		$best = null;
		$cap  = strtolower( $cap );
		foreach ( array_keys( $plugins ) as $token ) {
			$token = (string) $token;
			if ( str_contains( $cap, $token ) && ( null === $best || strlen( $token ) > strlen( $best ) ) ) {
				$best = $token;
			}
		}
		return $best;
	}

	/**
	 * The user's roles on the current site (as stored, valid roles only).
	 *
	 * @param \WP_User $user User.
	 * @return list<string>
	 */
	public static function roles( \WP_User $user ): array {
		$roles = array();
		foreach ( (array) $user->caps as $name => $on ) {
			if ( $on && wp_roles()->is_role( (string) $name ) ) {
				$roles[] = (string) $name;
			}
		}
		return $roles;
	}

	/**
	 * The user's own grants (true) and denials (false), without the roles.
	 *
	 * @param \WP_User $user User.
	 * @return array<string, bool>
	 */
	public static function overrides( \WP_User $user ): array {
		$out = array();
		foreach ( (array) $user->caps as $name => $on ) {
			if ( ! wp_roles()->is_role( (string) $name ) ) {
				$out[ (string) $name ] = (bool) $on;
			}
		}
		return $out;
	}

	/**
	 * What a set of roles gives, merged as WordPress merges them (a later role's
	 * false does not take away an earlier role's true; WP_User::get_role_caps).
	 *
	 * @param list<string> $roles Roles.
	 * @return array<string, bool>
	 */
	public static function role_caps( array $roles ): array {
		$caps = array();
		foreach ( $roles as $name ) {
			$role = get_role( $name );
			if ( $role ) {
				$caps = array_merge( $caps, array_map( 'boolval', (array) $role->capabilities ) );
			}
		}
		return $caps;
	}

	/**
	 * The capabilities stored data gives (before WordPress's meta capability
	 * mapping and plugin filters): roles, then the user's own grants and denials.
	 *
	 * @param list<string>        $roles     Roles.
	 * @param array<string, bool> $overrides Own grants and denials.
	 * @return array<string, bool>
	 */
	public static function resulting( array $roles, array $overrides ): array {
		return array_merge( self::role_caps( $roles ), $overrides );
	}

	/**
	 * Checks an edit and works out what to write.
	 *
	 * @param \WP_User              $actor  Account making the change.
	 * @param \WP_User              $target Account being changed.
	 * @param list<string>          $roles  Roles the account should have.
	 * @param array<string, string> $states Capability => inherit, grant or deny (capabilities not listed keep their setting).
	 * @return array{roles_add:list<string>, roles_remove:list<string>, grant:list<string>, deny:list<string>, reset:list<string>, gains:list<string>}|\WP_Error
	 */
	public static function plan( \WP_User $actor, \WP_User $target, array $roles, array $states ): array|\WP_Error {
		if ( ! $target->exists() ) {
			return new \WP_Error( 'no_user', __( 'That account does not exist.', 'sentinel-shield' ) );
		}
		if ( is_multisite() && ! is_user_member_of_blog( $target->ID, get_current_blog_id() ) ) {
			return new \WP_Error( 'not_member', __( 'That account is not a member of this site.', 'sentinel-shield' ) );
		}
		if ( ! function_exists( 'get_editable_roles' ) ) {
			require_once ABSPATH . 'wp-admin/includes/user.php';
		}
		$editable = array_keys( get_editable_roles() );
		$current  = self::roles( $target );
		$roles    = array_values( array_unique( array_map( 'strval', $roles ) ) );
		foreach ( $roles as $role ) {
			if ( ! wp_roles()->is_role( $role ) ) {
				/* translators: %s: role name. */
				return new \WP_Error( 'invalid_role', sprintf( __( 'There is no role called %s.', 'sentinel-shield' ), $role ) );
			}
		}
		$add    = array_values( array_diff( $roles, $current ) );
		$remove = array_values( array_diff( $current, $roles ) );
		foreach ( array_merge( $add, $remove ) as $role ) {
			if ( ! in_array( $role, $editable, true ) ) {
				/* translators: %s: role name. */
				return new \WP_Error( 'role_not_editable', sprintf( __( 'You may not give or take away the role %s.', 'sentinel-shield' ), $role ) );
			}
		}

		$before    = self::overrides( $target );
		$overrides = $before;
		$grant     = array();
		$deny      = array();
		$reset     = array();
		foreach ( $states as $cap => $state ) {
			$cap = (string) $cap;
			if ( ! self::valid_cap( $cap ) ) {
				/* translators: %s: capability name. */
				return new \WP_Error( 'invalid_capability', sprintf( __( '"%s" cannot be set as a capability.', 'sentinel-shield' ), $cap ) );
			}
			if ( 'grant' === $state || 'deny' === $state ) {
				$on = 'grant' === $state;
				if ( ( $before[ $cap ] ?? null ) !== $on && $on ) {
					$grant[] = $cap;
				} elseif ( ( $before[ $cap ] ?? null ) !== $on ) {
					$deny[] = $cap;
				}
				$overrides[ $cap ] = $on;
			} elseif ( 'inherit' === $state ) {
				if ( array_key_exists( $cap, $before ) ) {
					$reset[] = $cap;
				}
				unset( $overrides[ $cap ] );
			} else {
				return new \WP_Error( 'invalid_state', __( 'Each capability must be "from roles", "grant" or "deny".', 'sentinel-shield' ) );
			}
		}

		// No escalation: every capability the account gains, the editor must hold.
		$was   = self::resulting( $current, $before );
		$will  = self::resulting( $roles, $overrides );
		$gains = array();
		foreach ( $will as $cap => $on ) {
			if ( $on && empty( $was[ $cap ] ) ) {
				$gains[] = (string) $cap;
			}
		}
		$missing = array_values( array_filter( $gains, static fn( string $cap ): bool => ! self::holds( $actor, $cap ) ) );
		if ( $missing ) {
			/* translators: %s: capability names. */
			return new \WP_Error( 'escalation', sprintf( __( 'You cannot give capabilities you do not have yourself: %s.', 'sentinel-shield' ), implode( ', ', $missing ) ) );
		}

		// No self-lockout: the editor keeps the right to administer.
		if ( $actor->ID === $target->ID && ! self::is_network_admin( $actor ) && empty( $will[ Admin::cap() ] ) ) {
			/* translators: %s: capability name. */
			return new \WP_Error( 'self_lockout', sprintf( __( 'This would take away your own administration rights (%s). Ask another administrator to make that change.', 'sentinel-shield' ), Admin::cap() ) );
		}

		return array(
			'roles_add'    => $add,
			'roles_remove' => $remove,
			'grant'        => $grant,
			'deny'         => $deny,
			'reset'        => $reset,
			'gains'        => $gains,
		);
	}

	/**
	 * Whether an account may hand out a capability: it holds it in its stored
	 * data on this site (multisite super admins hold all), or it is a full
	 * administrator and the capability is one that neither WordPress nor any
	 * role defines (a plugin's own, granted by hand) and was not denied to it.
	 *
	 * Deliberately not current_user_can(): settings that switch a capability off
	 * for everyone (DISALLOW_FILE_EDIT, Sentinel Shield's "disable the file
	 * editor") must not stop an administrator from making someone else an
	 * administrator. Core and role capabilities must be held, so an administrator
	 * who was denied one cannot pass it to an account they control.
	 *
	 * @param \WP_User $user Account.
	 * @param string   $cap  Capability.
	 */
	public static function holds( \WP_User $user, string $cap ): bool {
		if ( self::is_network_admin( $user ) || ! empty( $user->allcaps[ $cap ] ) ) {
			return true;
		}
		return ! empty( $user->allcaps[ Admin::cap() ] )
			&& ! array_key_exists( $cap, (array) $user->allcaps )
			&& ! in_array( $cap, array_merge( ...array_values( self::CORE ) ), true )
			&& ! self::any_role_gives( $cap );
	}

	/**
	 * Whether any role on this site gives a capability.
	 *
	 * @param string $cap Capability.
	 */
	public static function any_role_gives( string $cap ): bool {
		foreach ( wp_roles()->roles as $role ) {
			if ( ! empty( $role['capabilities'][ $cap ] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether an account is a multisite super admin. Not is_super_admin() alone:
	 * on a single site that is true for anyone who can delete users, which would
	 * exempt every administrator from the checks above.
	 *
	 * @param \WP_User $user Account.
	 */
	private static function is_network_admin( \WP_User $user ): bool {
		return is_multisite() && is_super_admin( $user->ID );
	}

	/**
	 * Whether a plan changes nothing.
	 *
	 * @param array<string, list<string>> $plan plan() result.
	 */
	public static function is_empty( array $plan ): bool {
		return array() === array_merge( $plan['roles_add'], $plan['roles_remove'], $plan['grant'], $plan['deny'], $plan['reset'] );
	}

	/**
	 * Writes a plan through WordPress's own user API, so its hooks
	 * (add_user_role, remove_user_role, set_user_role) and Sentinel Shield's
	 * new-administrator alert run as for any other change.
	 *
	 * @param \WP_User                    $target Account.
	 * @param array<string, list<string>> $plan   plan() result.
	 */
	public static function apply( \WP_User $target, array $plan ): void {
		foreach ( $plan['roles_remove'] as $role ) {
			$target->remove_role( $role );
		}
		foreach ( $plan['roles_add'] as $role ) {
			$target->add_role( $role );
		}
		foreach ( $plan['grant'] as $cap ) {
			$target->add_cap( $cap, true );
		}
		foreach ( $plan['deny'] as $cap ) {
			$target->add_cap( $cap, false );
		}
		foreach ( $plan['reset'] as $cap ) {
			$target->remove_cap( $cap );
		}
	}

	/**
	 * One line describing a plan, for the event log.
	 *
	 * @param array<string, list<string>> $plan plan() result.
	 */
	public static function describe( array $plan ): string {
		$parts = array();
		$what  = array(
			/* translators: %s: list. */
			'roles_add'    => __( 'roles added: %s', 'sentinel-shield' ),
			/* translators: %s: list. */
			'roles_remove' => __( 'roles removed: %s', 'sentinel-shield' ),
			/* translators: %s: list. */
			'grant'        => __( 'granted: %s', 'sentinel-shield' ),
			/* translators: %s: list. */
			'deny'         => __( 'denied: %s', 'sentinel-shield' ),
			/* translators: %s: list. */
			'reset'        => __( 'back to roles: %s', 'sentinel-shield' ),
		);
		foreach ( $what as $key => $format ) {
			if ( $plan[ $key ] ) {
				$parts[] = sprintf( $format, implode( ', ', $plan[ $key ] ) );
			}
		}
		return implode( '; ', $parts );
	}
}
