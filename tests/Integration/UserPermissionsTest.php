<?php
/**
 * User Permissions: the capability catalogue, the safety checks, the screen and its save handler.
 *
 * @package SentinelShield
 */

declare(strict_types=1);

namespace SentinelShield\Tests\Integration;

use SentinelShield\Admin\Actions;
use SentinelShield\Admin\TwoFactorPage;
use SentinelShield\Admin\UserPermissionsPage;
use SentinelShield\Lockdown\AdminRegistry;
use SentinelShield\Plugin;
use SentinelShield\Repository\EventRepository;
use SentinelShield\Settings;
use SentinelShield\TwoFactor\UserTwoFactor;
use SentinelShield\Users\Permissions;

/**
 * An editor of capabilities is a way to hand out power, so most of these tests
 * are about what it refuses: escalation, role names posing as capabilities,
 * roles the editor may not assign, self-lockout, accounts of another site, a
 * missing confirmation, and requests from anyone but a full administrator.
 */
final class UserPermissionsTest extends \WP_UnitTestCase {

	use AdminUsers;

	private int $admin = 0;

	public function set_up(): void {
		parent::set_up();
		$this->admin = self::create_admin( array( 'user_pass' => 'right-pass' ) );
		$this->login( $this->admin );
		( new Actions( Plugin::instance()->container() ) )->register();
		( new TwoFactorPage( Plugin::instance()->container() ) )->register();
		add_filter( 'wp_redirect', array( AdminActionsTest::class, 'stop' ) );
	}

	public function tear_down(): void {
		remove_filter( 'wp_redirect', array( AdminActionsTest::class, 'stop' ) );
		remove_all_actions( 'admin_post_sentinel_shield_user_permissions' );
		remove_all_actions( 'admin_post_' . TwoFactorPage::ACTION );
		remove_all_filters( 'sentinel_shield_known_capabilities' );
		remove_all_filters( 'editable_roles' );
		delete_site_option( AdminRegistry::OPTION );
		delete_site_option( Settings::OPTION );
		Plugin::instance()->container()->get( Settings::class )->refresh();
		$_POST    = array();
		$_GET     = array();
		$_REQUEST = array();
		unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		wp_set_current_user( 0 );
		parent::tear_down();
	}

	/**
	 * Logs in with a real session (confirmations are per session).
	 *
	 * @param int $id User.
	 */
	private function login( int $id ): void {
		wp_set_current_user( $id );
		$token                       = \WP_Session_Tokens::get_instance( $id )->create( time() + HOUR_IN_SECONDS );
		$_COOKIE[ LOGGED_IN_COOKIE ] = wp_generate_auth_cookie( $id, time() + HOUR_IN_SECONDS, 'logged_in', $token );
	}

	/**
	 * "Confirm it is you" for the current session.
	 */
	private function confirm(): void {
		Plugin::instance()->container()->get( UserTwoFactor::class )->confirm( get_current_user_id(), (string) wp_get_session_token(), time() );
	}

	/**
	 * Runs the save handler; returns the redirect and queued notices.
	 *
	 * @param array<string, mixed> $post Fields.
	 * @return array{0:string, 1:list<array{0:string, 1:string}>}
	 */
	private function save( array $post ): array {
		$_POST             = $post;
		$_POST['_wpnonce'] = wp_create_nonce( 'sentinel_shield_user_permissions' );
		$_REQUEST          = $_POST;
		delete_site_transient( 'sentinel_shield_flash_' . get_current_user_id() );
		$where = '';
		try {
			do_action( 'admin_post_sentinel_shield_user_permissions' );
		} catch ( RedirectedTo $e ) {
			$where = $e->getMessage();
		} finally {
			$_POST    = array();
			$_REQUEST = array();
		}
		$flash = get_site_transient( 'sentinel_shield_flash_' . get_current_user_id() );
		return array( $where, is_array( $flash ) ? $flash : array() );
	}

	/**
	 * Renders the page with the given query.
	 *
	 * @param array<string, mixed> $get Query.
	 */
	private function render( array $get = array() ): string {
		$_GET     = $get;
		$_REQUEST = $get;
		ob_start();
		try {
			( new UserPermissionsPage( Plugin::instance()->container() ) )->render();
		} finally {
			$html     = (string) ob_get_clean();
			$_GET     = array();
			$_REQUEST = array();
		}
		return $html;
	}

	/**
	 * A fresh user object (capabilities reloaded).
	 *
	 * @param int $id User.
	 */
	private static function fresh_user( int $id ): \WP_User {
		clean_user_cache( $id );
		return new \WP_User( $id );
	}

	public function test_the_catalogue_lists_every_capability_once_and_never_a_role_or_special_name(): void {
		add_filter( 'sentinel_shield_known_capabilities', static fn( array $caps ): array => array_merge( $caps, array( 'acme_reports_view', 'editor', 'do_not_allow', 'level_10', 'bad name!', 'manage_network', 5 ) ) );
		$user = self::fresh_user( self::factory()->user->create( array( 'role' => 'author' ) ) );
		$user->add_cap( 'own_custom_cap' );
		$caps = Permissions::known( self::fresh_user( $user->ID ) );

		$this->assertSame( count( $caps ), count( array_unique( $caps ) ) );
		foreach ( array( 'read', 'edit_posts', 'manage_options', 'activate_plugins', 'acme_reports_view', 'own_custom_cap' ) as $cap ) {
			$this->assertContains( $cap, $caps );
		}
		foreach ( array( 'editor', 'administrator', 'do_not_allow', 'exist', 'level_10', 'level_0', 'bad name!', 'manage_network', 'add_users', 'install_languages', 'view_site_health_checks' ) as $cap ) {
			$this->assertNotContains( $cap, $caps, "$cap is not offered" );
		}
	}

	public function test_every_core_capability_offered_is_one_an_administrator_stores(): void {
		if ( is_multisite() ) {
			$this->markTestSkipped( 'Single site: on multisite some are kept for super admins.' );
		}
		// unfiltered_upload is the one core capability no role stores (ALLOW_UNFILTERED_UPLOADS).
		$admin = get_role( 'administrator' );
		foreach ( Permissions::CORE as $group => $caps ) {
			foreach ( array_diff( $caps, array( 'unfiltered_upload' ) ) as $cap ) {
				$this->assertTrue( $admin->has_cap( $cap ), "$group: $cap is stored by the administrator role" );
			}
		}
	}

	public function test_capabilities_are_grouped_by_area_and_by_the_plugin_that_owns_them(): void {
		$plugins = array(
			'acme'          => 'Acme',
			'acme_reports'  => 'Acme Reports',
			'woocommerce'   => 'WooCommerce',
		);
		$this->assertSame( 'acme_reports', Permissions::plugin_owner( 'view_acme_reports', $plugins ), 'the longest match wins' );
		$this->assertSame( 'woocommerce', Permissions::plugin_owner( 'manage_WooCommerce', $plugins ) );
		$this->assertNull( Permissions::plugin_owner( 'edit_widgets', $plugins ) );

		$groups = Permissions::grouped( array( 'read', 'edit_posts', 'activate_plugins', 'manage_woocommerce', 'acme_go', 'zeta_cap', 'alpha_cap' ), $plugins );
		$this->assertSame( array( 'basic', 'posts', 'plugins', 'plugin:acme', 'plugin:woocommerce', 'other' ), array_keys( $groups ), 'core first, plugins by name, the rest last; empty groups left out' );
		$this->assertSame( array( 'activate_plugins' ), $groups['plugins']['caps'] );
		$this->assertSame( 'Plugin: WooCommerce', $groups['plugin:woocommerce']['label'] );
		$this->assertSame( array( 'alpha_cap', 'zeta_cap' ), $groups['other']['caps'] );
	}

	public function test_installed_plugins_give_their_folder_file_and_text_domain_as_tokens(): void {
		$dir    = WP_PLUGIN_DIR . '/acme-reports-ss-test';
		$single = WP_PLUGIN_DIR . '/acme-single-ss-test.php';
		wp_mkdir_p( $dir );
		file_put_contents( "$dir/acme-reports.php", "<?php\n/*\nPlugin Name: Acme Reports (test)\nText Domain: acme-rep\n*/\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- Test fixture.
		file_put_contents( $single, "<?php\n/*\nPlugin Name: Acme Single (test)\n*/\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- Test fixture.
		wp_cache_delete( 'plugins', 'plugins' );
		try {
			$tokens = Permissions::plugin_tokens();
		} finally {
			unlink( "$dir/acme-reports.php" ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- Test fixture.
			rmdir( $dir ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- Test fixture.
			unlink( $single ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- Test fixture.
			wp_cache_delete( 'plugins', 'plugins' );
		}
		$this->assertSame( 'Acme Reports (test)', $tokens['acme_reports_ss_test'] ?? null, 'the folder' );
		$this->assertSame( 'Acme Reports (test)', $tokens['acme_rep'] ?? null, 'the text domain' );
		$this->assertSame( 'Acme Single (test)', $tokens['acme_single_ss_test'] ?? null, 'a single-file plugin: its file name' );
		$this->assertArrayNotHasKey( '.', $tokens );
		foreach ( array_keys( $tokens ) as $token ) {
			$this->assertMatchesRegularExpression( '/^[a-z0-9_.]{3,}$/', (string) $token );
		}
	}

	public function test_a_capability_name_must_not_be_a_role_or_special(): void {
		$this->assertTrue( Permissions::valid_cap( 'edit_posts' ) );
		$this->assertTrue( Permissions::valid_cap( 'Acme-Reports_2' ) );
		foreach ( array( '', 'administrator', 'editor', 'do_not_allow', 'exist', 'level_7', 'has space', 'semi;colon', str_repeat( 'a', 101 ) ) as $bad ) {
			$this->assertFalse( Permissions::valid_cap( $bad ), "'$bad' is refused" );
		}
	}

	public function test_grant_deny_and_back_to_roles_are_planned_and_written(): void {
		$actor  = self::fresh_user( $this->admin );
		$target = self::fresh_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$plan   = Permissions::plan( $actor, $target, array( 'editor' ), array( 'list_users' => 'grant', 'publish_posts' => 'deny', 'read' => 'inherit' ) );
		$this->assertIsArray( $plan );
		$this->assertSame( array( 'list_users' ), $plan['grant'] );
		$this->assertSame( array( 'publish_posts' ), $plan['deny'] );
		$this->assertSame( array(), $plan['reset'], 'read had no own setting' );
		$this->assertSame( array( 'list_users' ), $plan['gains'] );
		Permissions::apply( $target, $plan );

		$target = self::fresh_user( $target->ID );
		$this->assertTrue( user_can( $target, 'list_users' ) );
		$this->assertFalse( user_can( $target, 'publish_posts' ), 'a denial beats the role' );
		$this->assertTrue( user_can( $target, 'edit_posts' ), 'the rest of the role is untouched' );
		$this->assertSame( array( 'list_users' => true, 'publish_posts' => false ), Permissions::overrides( $target ) );
		$this->assertSame( array( 'editor' ), Permissions::roles( $target ) );

		$plan = Permissions::plan( $actor, $target, array( 'editor' ), array( 'publish_posts' => 'inherit', 'list_users' => 'grant' ) );
		$this->assertIsArray( $plan );
		$this->assertSame( array( 'publish_posts' ), $plan['reset'] );
		$this->assertSame( array(), $plan['grant'], 'unchanged settings are not rewritten' );
		Permissions::apply( $target, $plan );
		$target = self::fresh_user( $target->ID );
		$this->assertTrue( user_can( $target, 'publish_posts' ) );
		$this->assertTrue( Permissions::is_empty( (array) Permissions::plan( $actor, $target, array( 'editor' ), array( 'list_users' => 'grant' ) ) ) );
	}

	public function test_roles_are_added_and_removed_and_capabilities_not_in_the_form_keep_their_setting(): void {
		$actor  = self::fresh_user( $this->admin );
		$target = self::fresh_user( self::factory()->user->create( array( 'role' => 'subscriber' ) ) );
		$target->add_cap( 'acme_hidden', false );
		$plan = Permissions::plan( self::fresh_user( $actor->ID ), self::fresh_user( $target->ID ), array( 'author', 'contributor' ), array() );
		$this->assertIsArray( $plan );
		$this->assertSame( array( 'author', 'contributor' ), $plan['roles_add'] );
		$this->assertSame( array( 'subscriber' ), $plan['roles_remove'] );
		Permissions::apply( self::fresh_user( $target->ID ), $plan );
		$target = self::fresh_user( $target->ID );
		$this->assertEqualsCanonicalizing( array( 'author', 'contributor' ), Permissions::roles( $target ) );
		$this->assertSame( array( 'acme_hidden' => false ), Permissions::overrides( $target ) );
		$this->assertStringContainsString( 'roles added: author, contributor', Permissions::describe( $plan ) );
		$this->assertStringContainsString( 'roles removed: subscriber', Permissions::describe( $plan ) );
	}

	public function test_a_role_name_cannot_be_smuggled_in_as_a_capability(): void {
		$target = self::fresh_user( self::factory()->user->create( array( 'role' => 'subscriber' ) ) );
		foreach ( array( 'administrator', 'editor', 'do_not_allow', 'level_10', 'x y' ) as $cap ) {
			$plan = Permissions::plan( self::fresh_user( $this->admin ), $target, array( 'subscriber' ), array( $cap => 'grant' ) );
			$this->assertWPError( $plan, $cap );
			$this->assertSame( 'invalid_capability', $plan->get_error_code() );
		}
		$this->assertSame( 'invalid_state', Permissions::plan( self::fresh_user( $this->admin ), $target, array( 'subscriber' ), array( 'read' => 'maybe' ) )->get_error_code() );
		$this->assertSame( 'invalid_role', Permissions::plan( self::fresh_user( $this->admin ), $target, array( 'overlord' ), array() )->get_error_code() );
		$this->assertSame( array( 'subscriber' ), Permissions::roles( self::fresh_user( $target->ID ) ) );
	}

	public function test_nobody_gives_a_capability_or_role_they_do_not_hold(): void {
		$editor = self::fresh_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$target = self::fresh_user( self::factory()->user->create( array( 'role' => 'author' ) ) );
		$plan   = Permissions::plan( $editor, $target, array( 'author' ), array( 'manage_options' => 'grant' ) );
		$this->assertWPError( $plan );
		$this->assertSame( 'escalation', $plan->get_error_code() );
		$this->assertStringContainsString( 'manage_options', $plan->get_error_message() );

		add_filter( 'editable_roles', static fn( array $roles ): array => $roles ); // All roles stay editable: the capability check alone refuses.
		$plan = Permissions::plan( $editor, $target, array( 'author', 'administrator' ), array() );
		$this->assertWPError( $plan );
		$this->assertSame( 'escalation', $plan->get_error_code(), 'a role is as much as its capabilities' );

		// What the editor holds, they may give; and taking away is never escalation.
		$this->assertIsArray( Permissions::plan( $editor, $target, array( 'author' ), array( 'moderate_comments' => 'grant', 'upload_files' => 'deny' ) ) );
	}

	public function test_an_administrator_may_grant_a_plugin_capability_no_role_has_but_not_one_denied_to_them(): void {
		$actor  = self::fresh_user( $this->admin );
		$target = self::fresh_user( self::factory()->user->create( array( 'role' => 'author' ) ) );
		$this->assertIsArray( Permissions::plan( $actor, $target, array( 'author' ), array( 'acme_reports_view' => 'grant' ) ), 'nobody holds it yet' );

		$actor->add_cap( 'acme_reports_view', false );
		$plan = Permissions::plan( self::fresh_user( $this->admin ), $target, array( 'author' ), array( 'acme_reports_view' => 'grant' ) );
		if ( is_multisite() ) {
			$this->assertIsArray( $plan, 'a super admin holds everything' );
		} else {
			$this->assertSame( 'escalation', $plan->get_error_code(), 'denied to the administrator' );
		}

		get_role( 'editor' )->add_cap( 'acme_role_cap' );
		try {
			$plan = Permissions::plan( self::fresh_user( $this->admin ), $target, array( 'author' ), array( 'acme_role_cap' => 'grant' ) );
			if ( is_multisite() ) {
				$this->assertIsArray( $plan );
			} else {
				$this->assertSame( 'escalation', $plan->get_error_code(), 'a role gives it and the administrator lacks it' );
			}
		} finally {
			get_role( 'editor' )->remove_cap( 'acme_role_cap' );
		}

		$editor = self::fresh_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->assertSame( 'escalation', Permissions::plan( $editor, $target, array( 'author' ), array( 'acme_other' => 'grant' ) )->get_error_code(), 'only full administrators' );
	}

	public function test_settings_that_switch_a_capability_off_do_not_stop_making_an_administrator(): void {
		$off = static fn( array $caps, string $cap ): array => in_array( $cap, array( 'edit_plugins', 'edit_themes', 'edit_files' ), true ) ? array( 'do_not_allow' ) : $caps;
		add_filter( 'map_meta_cap', $off, 10, 2 );
		try {
			$actor = self::fresh_user( $this->admin );
			$this->assertFalse( user_can( $actor, 'edit_plugins' ) );
			$plan = Permissions::plan( $actor, self::fresh_user( self::factory()->user->create( array( 'role' => 'editor' ) ) ), array( 'administrator' ), array() );
			$this->assertIsArray( $plan, is_wp_error( $plan ) ? $plan->get_error_message() : '' );
			$this->assertContains( 'edit_plugins', $plan['gains'] );
		} finally {
			remove_filter( 'map_meta_cap', $off, 10 );
		}
	}

	public function test_roles_the_editor_may_not_assign_are_neither_added_nor_removed(): void {
		add_filter(
			'editable_roles',
			static function ( array $roles ): array {
				unset( $roles['administrator'] );
				return $roles;
			}
		);
		$actor = self::fresh_user( $this->admin );
		$plain = self::fresh_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->assertSame( 'role_not_editable', Permissions::plan( $actor, $plain, array( 'editor', 'administrator' ), array() )->get_error_code() );
		$admin = self::fresh_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->assertSame( 'role_not_editable', Permissions::plan( $actor, $admin, array( 'editor' ), array() )->get_error_code() );
		$this->assertIsArray( Permissions::plan( $actor, $admin, array( 'administrator', 'editor' ), array() ), 'keeping it is fine' );
	}

	public function test_an_administrator_cannot_take_their_own_administration_away(): void {
		$me = self::fresh_user( $this->admin );
		if ( is_multisite() ) {
			// A super admin keeps every capability whatever the site says.
			$this->assertIsArray( Permissions::plan( $me, $me, array( 'editor' ), array() ) );
			return;
		}
		$this->assertSame( 'self_lockout', Permissions::plan( $me, $me, array( 'editor' ), array() )->get_error_code() );
		$this->assertSame( 'self_lockout', Permissions::plan( $me, $me, array( 'administrator' ), array( 'manage_options' => 'deny' ) )->get_error_code() );
		$this->assertIsArray( Permissions::plan( $me, $me, array( 'administrator' ), array( 'moderate_comments' => 'deny' ) ) );
		$this->assertIsArray( Permissions::plan( $me, $me, array( 'editor' ), array( 'manage_options' => 'grant' ) ), 'still holds manage_options' );
	}

	public function test_only_existing_accounts_of_the_site_are_planned(): void {
		$this->assertSame( 'no_user', Permissions::plan( self::fresh_user( $this->admin ), new \WP_User( 0 ), array(), array() )->get_error_code() );
		if ( ! is_multisite() ) {
			return;
		}
		$site     = self::factory()->blog->create();
		$stranger = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		switch_to_blog( $site );
		try {
			$plan = Permissions::plan( self::fresh_user( $this->admin ), self::fresh_user( $stranger ), array( 'editor' ), array() );
		} finally {
			restore_current_blog();
		}
		$this->assertSame( 'not_member', $plan->get_error_code() );
	}

	public function test_saving_needs_a_fresh_confirmation(): void {
		$target          = self::factory()->user->create( array( 'role' => 'author' ) );
		[ $where, $flash ] = $this->save(
			array(
				'user_id' => $target,
				'roles'   => array( 'editor' ),
			)
		);
		$this->assertStringContainsString( 'page=' . UserPermissionsPage::SLUG, $where );
		$this->assertStringContainsString( 'user_id=' . $target, $where );
		$this->assertSame( 'error', $flash[0][0] );
		$this->assertStringContainsString( 'confirm it is you', $flash[0][1] );
		$this->assertSame( array( 'author' ), Permissions::roles( self::fresh_user( $target ) ) );
	}

	public function test_a_confirmed_administrator_saves_and_the_change_is_logged(): void {
		$this->confirm();
		$target = self::factory()->user->create(
			array(
				'role'       => 'author',
				'user_login' => 'perm_target',
			)
		);
		[ , $flash ] = $this->save(
			array(
				'user_id'       => $target,
				'site'          => get_current_blog_id(),
				'roles'         => array( 'editor' ),
				'caps'          => array(
					'list_users'    => 'grant',
					'publish_pages' => 'deny',
					'read'          => 'inherit',
				),
				'new_cap'       => 'acme_reports_view',
				'new_cap_state' => 'grant',
			)
		);
		$this->assertSame( 'success', $flash[0][0], (string) ( $flash[0][1] ?? '' ) );
		$user = self::fresh_user( $target );
		$this->assertSame( array( 'editor' ), Permissions::roles( $user ) );
		$own = Permissions::overrides( $user );
		ksort( $own );
		$this->assertSame(
			array(
				'acme_reports_view' => true,
				'list_users'        => true,
				'publish_pages'     => false,
			),
			$own
		);
		$this->assertTrue( user_can( $user, 'acme_reports_view' ) );
		$this->assertFalse( user_can( $user, 'publish_pages' ) );

		[ $events ] = Plugin::instance()->container()->get( EventRepository::class )->query( array( 'event' => 'user_permissions_changed' ) );
		$this->assertNotEmpty( $events );
		$event = $events[0];
		$this->assertSame( $target, (int) $event['user_id'] );
		$this->assertStringContainsString( 'perm_target', (string) $event['reason'] );
		$this->assertStringContainsString( 'roles added: editor', (string) $event['reason'] );
		$this->assertStringContainsString( 'denied: publish_pages', (string) $event['reason'] );
		$context = json_decode( (string) $event['context'], true );
		$this->assertSame( $this->admin, $context['by'] );

		[ , $flash ] = $this->save(
			array(
				'user_id' => $target,
				'roles'   => array( 'editor' ),
			)
		);
		$this->assertSame( 'info', $flash[0][0], 'nothing to change' );
	}

	public function test_refusals_from_the_plan_change_nothing(): void {
		$this->confirm();
		$target      = self::factory()->user->create( array( 'role' => 'author' ) );
		[ , $flash ] = $this->save(
			array(
				'user_id' => $target,
				'roles'   => array( 'author' ),
				'caps'    => array( 'administrator' => 'grant' ),
			)
		);
		$this->assertSame( 'error', $flash[0][0] );
		$this->assertStringContainsString( 'Nothing was changed', $flash[0][1] );
		$this->assertSame( array(), Permissions::overrides( self::fresh_user( $target ) ) );
		$this->assertSame( array( 'author' ), Permissions::roles( self::fresh_user( $target ) ) );

		[ , $flash ] = $this->save( array( 'user_id' => 999999 ) );
		$this->assertSame( 'error', $flash[0][0], 'no such account' );
	}

	public function test_wordpress_own_checks_for_the_account_still_apply(): void {
		$this->confirm();
		$target = self::factory()->user->create( array( 'role' => 'author' ) );
		foreach ( array( 'promote_user', 'edit_user' ) as $meta ) {
			$deny = static fn( array $caps, string $cap, int $user_id, array $args ): array => $meta === $cap && (int) ( $args[0] ?? 0 ) === $target ? array( 'do_not_allow' ) : $caps;
			add_filter( 'map_meta_cap', $deny, 10, 4 );
			try {
				[ , $flash ] = $this->save(
					array(
						'user_id' => $target,
						'roles'   => array( 'editor' ),
					)
				);
				$html = $this->render( array( 'user_id' => $target ) );
			} finally {
				remove_filter( 'map_meta_cap', $deny, 10 );
			}
			$this->assertSame( 'error', $flash[0][0], $meta );
			$this->assertStringContainsString( 'may not change this account', $flash[0][1] );
			$this->assertStringContainsString( 'may not change this account', $html );
			$this->assertStringNotContainsString( 'name="caps[', $html );
			$this->assertSame( array( 'author' ), Permissions::roles( self::fresh_user( $target ) ), $meta );
		}
	}

	public function test_anyone_but_a_full_administrator_is_turned_away(): void {
		$target = self::factory()->user->create( array( 'role' => 'author' ) );
		$others = array( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		if ( is_multisite() ) {
			$others[] = self::factory()->user->create( array( 'role' => 'administrator' ) ); // A site administrator, not a super admin.
		}
		foreach ( $others as $other ) {
			$this->login( $other );
			$this->confirm();
			try {
				$this->save(
					array(
						'user_id' => $target,
						'roles'   => array( 'administrator' ),
					)
				);
				$this->fail( 'the save was not refused' );
			} catch ( \WPDieException $e ) {
				$this->assertSame( array( 'author' ), Permissions::roles( self::fresh_user( $target ) ) );
			}
			try {
				$this->render();
				$this->fail( 'the page was shown' );
			} catch ( \WPDieException $e ) {
				$this->assertStringContainsString( 'permission', $e->getMessage() );
			}
		}
	}

	public function test_a_new_unapproved_administrator_is_flagged_while_the_lock_is_on(): void {
		$this->confirm();
		$c = Plugin::instance()->container();
		$c->get( AdminRegistry::class )->approve( $this->admin, $this->admin );
		update_site_option( Settings::OPTION, array( 'lockdown' => array( 'admin_lock' => true ) ) );
		$c->get( Settings::class )->refresh();
		$target      = self::factory()->user->create( array( 'role' => 'editor' ) );
		[ , $flash ] = $this->save(
			array(
				'user_id' => $target,
				'roles'   => array( 'editor' ),
				'caps'    => array( 'manage_options' => 'grant' ),
			)
		);
		$this->assertSame( array( 'success', 'warning' ), array_column( $flash, 0 ) );
		$this->assertStringContainsString( 'administrator lock', $flash[1][1] );
	}

	public function test_the_list_shows_accounts_with_their_roles_and_powers(): void {
		self::factory()->user->create(
			array(
				'role'       => 'editor',
				'user_login' => 'listed_editor',
			)
		);
		$html = $this->render();
		$this->assertStringContainsString( 'Sentinel Shield: User Permissions', $html );
		$this->assertStringContainsString( 'listed_editor', $html );
		$this->assertStringContainsString( 'Edit permissions', $html );
		if ( is_multisite() ) {
			$this->assertStringContainsString( 'Super admin', $html );
		} else {
			$this->assertStringNotContainsString( 'Super admin', $html, 'single-site administrators are not super admins' );
		}

		$html = $this->render( array( 's' => 'listed_ed' ) );
		$this->assertStringContainsString( 'listed_editor', $html );
		$this->assertStringNotContainsString( 'Edit permissions</a></td></tr><tr', $html, 'one match' );
		$this->assertStringContainsString( 'does not exist', $this->render( array( 'user_id' => 999999 ) ) );
	}

	public function test_the_editor_shows_roles_every_capability_and_needs_a_confirmation_to_save(): void {
		add_filter( 'sentinel_shield_known_capabilities', static fn( array $caps ): array => array_merge( $caps, array( 'acme_reports_view' ) ) );
		$target = self::factory()->user->create( array( 'role' => 'author' ) );
		( new \WP_User( $target ) )->add_cap( 'publish_posts', false );

		$html = $this->render( array( 'user_id' => $target ) );
		$this->assertStringContainsString( 'Confirm it is you', $html );
		$this->assertStringContainsString( 'name="back" value="' . esc_attr( UserPermissionsPage::url( array( 'user_id' => $target ) ) ) . '"', $html, 'the confirmation returns here' );
		$this->assertMatchesRegularExpression( '/<input[^>]*type="submit"[^>]*disabled/', $html, 'saving waits for the confirmation' );
		$this->assertStringContainsString( 'name="roles[]" value="author" checked', $html );
		$this->assertStringContainsString( 'name="caps[edit_posts]"', $html );
		$this->assertStringContainsString( 'name="caps[acme_reports_view]"', $html );
		$this->assertStringContainsString( 'Other capabilities', $html );
		$this->assertMatchesRegularExpression( '/name="caps\[publish_posts\]".*?<option value="deny" selected/s', $html );
		$this->assertStringNotContainsString( 'name="caps[administrator]"', $html );
		$this->assertStringContainsString( 'name="_wpnonce"', $html );

		$this->confirm();
		$html = $this->render( array( 'user_id' => $target ) );
		$this->assertStringNotContainsString( 'id="ss-reauth"', $html );
		$this->assertDoesNotMatchRegularExpression( '/<input[^>]*type="submit"[^>]*disabled/', $html );
	}

	public function test_confirming_from_the_editor_returns_to_it(): void {
		$back              = UserPermissionsPage::url( array( 'user_id' => $this->admin ) );
		$_POST             = array(
			'op'       => 'reauth',
			'password' => 'right-pass',
			'back'     => $back,
			'_wpnonce' => wp_create_nonce( TwoFactorPage::ACTION ),
		);
		$_REQUEST          = $_POST;
		try {
			do_action( 'admin_post_' . TwoFactorPage::ACTION );
			$where = '';
		} catch ( RedirectedTo $e ) {
			$where = $e->getMessage();
		}
		$this->assertSame( $back, $where );
		$this->assertTrue( Plugin::instance()->container()->get( UserTwoFactor::class )->recently_confirmed( $this->admin, (string) wp_get_session_token(), time() ) );
	}

	public function test_the_users_screens_link_to_the_editor_for_administrators_only(): void {
		$page    = new UserPermissionsPage( Plugin::instance()->container() );
		$target  = new \WP_User( self::factory()->user->create() );
		$actions = $page->row_action( array( 'edit' => 'x' ), $target );
		$this->assertStringContainsString( 'page=' . UserPermissionsPage::SLUG, $actions['sentinel_shield_permissions'] );
		$this->assertStringContainsString( 'user_id=' . $target->ID, $actions['sentinel_shield_permissions'] );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->assertSame( array( 'edit' => 'x' ), $page->row_action( array( 'edit' => 'x' ), $target ) );
	}

	public function test_on_multisite_each_site_is_edited_on_its_own(): void {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Multisite only.' );
		}
		$this->confirm();
		$site   = self::factory()->blog->create();
		$target = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		add_user_to_blog( $site, $target, 'author' );
		[ , $flash ] = $this->save(
			array(
				'user_id' => $target,
				'site'    => $site,
				'roles'   => array( 'editor' ),
			)
		);
		$this->assertSame( 'success', $flash[0][0], (string) ( $flash[0][1] ?? '' ) );
		switch_to_blog( $site );
		$there = Permissions::roles( self::fresh_user( $target ) );
		restore_current_blog();
		$this->assertSame( array( 'editor' ), $there );
		$this->assertSame( array( 'subscriber' ), Permissions::roles( self::fresh_user( $target ) ), 'the main site is untouched' );

		$html = $this->render(
			array(
				'site'    => $site,
				'user_id' => $target,
			)
		);
		$this->assertStringContainsString( 'name="site" value="' . $site . '"', $html );
		$this->assertStringContainsString( 'name="roles[]" value="editor" checked', $html );
	}
}
