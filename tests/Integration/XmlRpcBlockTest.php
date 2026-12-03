<?php
/**
 * Blocking xmlrpc.php entirely (login.block_xmlrpc).
 *
 * @package SentinelShield
 */

declare(strict_types=1);

namespace SentinelShield\Tests\Integration;

use SentinelShield\Firewall\Gate;
use SentinelShield\Firewall\RuleCache;
use SentinelShield\Login\XmlRpcBlock;
use SentinelShield\Net\Cidr;
use SentinelShield\Plugin;
use SentinelShield\Repository\BlockRepository;
use SentinelShield\Repository\EventRepository;
use SentinelShield\Settings;
use SentinelShield\Support\Throttle;

final class XmlRpcBlockTest extends \WP_UnitTestCase {

	private string $ip = '198.51.100.61';

	private bool $is_xmlrpc = true;

	private bool $bypassed = false;

	private int $refused = 0;

	public function set_up(): void {
		parent::set_up();
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', $this->events()->table() ) );
		( new \ReflectionProperty( Throttle::class, 'seen' ) )->setValue( null, array() );
		$this->refused = 0;
	}

	public function tear_down(): void {
		remove_filter( 'xmlrpc_enabled', '__return_false' );
		remove_filter( 'xmlrpc_methods', array( XmlRpcBlock::class, 'no_methods' ), PHP_INT_MAX );
		remove_filter( 'wp_headers', array( XmlRpcBlock::class, 'without_pingback_header' ), PHP_INT_MAX );
		if ( ! has_action( 'wp_head', 'rsd_link' ) ) {
			add_action( 'wp_head', 'rsd_link' );
		}
		delete_site_option( Settings::OPTION );
		Plugin::instance()->container()->get( Settings::class )->refresh();
		Plugin::instance()->container()->get( RuleCache::class )->flush();
		parent::tear_down();
	}

	private function events(): EventRepository {
		return Plugin::instance()->container()->get( EventRepository::class );
	}

	private function block( bool $on ): XmlRpcBlock {
		update_site_option( Settings::OPTION, array( 'login' => array( 'block_xmlrpc' => $on ) ) );
		$c        = Plugin::instance()->container();
		$settings = $c->get( Settings::class );
		$settings->refresh();
		return new XmlRpcBlock(
			$settings,
			$c->get( EventRepository::class ),
			$c->get( Gate::class ),
			fn(): string => $this->ip,
			fn(): bool => $this->bypassed,
			fn(): bool => $this->is_xmlrpc,
			function (): void {
				++$this->refused;
			}
		);
	}

	public function test_off_by_default_and_changes_nothing(): void {
		$this->assertFalse( Settings::defaults()['login']['block_xmlrpc'] );
		$this->block( false )->register();
		$this->assertSame( 0, $this->refused );
		$this->assertTrue( apply_filters( 'xmlrpc_enabled', true ) );
		$this->assertNotSame( array(), apply_filters( 'xmlrpc_methods', array( 'demo.sayHello' => 'this:sayHello' ) ) );
		$this->assertSame( 10, has_action( 'wp_head', 'rsd_link' ) );
	}

	public function test_on_refuses_xmlrpc_and_stops_advertising_it(): void {
		$this->block( true )->register();
		$this->assertSame( 1, $this->refused );
		$this->assertFalse( apply_filters( 'xmlrpc_enabled', true ) );
		$this->assertSame( array(), apply_filters( 'xmlrpc_methods', array( 'pingback.ping' => 'this:pingback_ping' ) ) );
		$headers = apply_filters( 'wp_headers', array( 'X-Pingback' => 'https://example.org/xmlrpc.php', 'Content-Type' => 'text/html' ) );
		$this->assertSame( array( 'Content-Type' => 'text/html' ), $headers );
		$this->assertFalse( has_action( 'wp_head', 'rsd_link' ) );

		$events = $this->events()->count_since( array( XmlRpcBlock::EVENT ), time() - 60 );
		$this->assertSame( 1, $events );
	}

	public function test_other_requests_pass(): void {
		$this->is_xmlrpc = false;
		$this->block( true )->register();
		$this->assertSame( 0, $this->refused );
		$this->assertSame( 0, $this->events()->count_since( array( XmlRpcBlock::EVENT ), time() - 60 ) );
	}

	public function test_logged_once_a_minute_per_address(): void {
		$block = $this->block( true );
		for ( $i = 0; $i < 5; $i++ ) {
			$block->enforce();
		}
		$this->assertSame( 5, $this->refused, 'Every request is refused.' );
		$this->assertSame( 1, $this->events()->count_since( array( XmlRpcBlock::EVENT ), time() - 60 ), 'Only the first is logged.' );
		$this->ip = '198.51.100.62';
		$block->enforce();
		$this->assertSame( 2, $this->events()->count_since( array( XmlRpcBlock::EVENT ), time() - 60 ) );
	}

	public function test_allowlist_and_bypass_reach_it(): void {
		$c = Plugin::instance()->container();
		$c->get( BlockRepository::class )->add( 'allow', Cidr::parse( $this->ip ), 'Jetpack', 'manual' );
		$c->get( RuleCache::class )->flush();
		$block = $this->block( true );
		$this->assertFalse( $block->refuses( $this->ip ) );
		$block->enforce();
		$this->assertSame( 0, $this->refused );
		$this->assertTrue( $block->refuses( '198.51.100.63' ) );

		$this->bypassed = true;
		$this->assertFalse( $block->refuses( '198.51.100.63' ), 'WP-CLI and the emergency switch are never refused.' );
	}

	public function test_module_wiring(): void {
		$this->assertInstanceOf( XmlRpcBlock::class, Plugin::instance()->container()->get( XmlRpcBlock::class ) );
		$this->assertArrayHasKey( XmlRpcBlock::EVENT, \SentinelShield\Admin\EventsPage::types() );
	}
}
