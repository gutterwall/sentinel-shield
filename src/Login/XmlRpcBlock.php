<?php
/**
 * Refuses every request to xmlrpc.php (optional).
 *
 * @package SentinelShield
 */

declare(strict_types=1);

namespace SentinelShield\Login;

use SentinelShield\Firewall\Gate;
use SentinelShield\Http\Request;
use SentinelShield\Repository\EventRepository;
use SentinelShield\Settings;
use SentinelShield\Support\Throttle;

defined( 'ABSPATH' ) || exit;

/**
 * With login.block_xmlrpc on, xmlrpc.php answers 403 to everyone outside the
 * allowlist: logins, system.multicall brute force, pingbacks (and pingback
 * reflection attacks) and every other method. WordPress stops advertising
 * XML-RPC too (the X-Pingback header and the RSD link).
 *
 * WordPress's xmlrpc.php defines XMLRPC_REQUEST before it loads WordPress, so the request
 * is refused while plugins load, before WordPress reads its XML body.
 */
final class XmlRpcBlock {

	public const EVENT = 'xmlrpc_blocked';

	/**
	 * Constructor.
	 *
	 * @param Settings        $settings  Settings.
	 * @param EventRepository $events    Event log.
	 * @param Gate            $gate      Allowlist lookups.
	 * @param \Closure        $ip        Returns the client IP.
	 * @param \Closure        $bypassed  Returns true for WP-CLI and the emergency switch.
	 * @param \Closure|null   $is_xmlrpc Whether this request is xmlrpc.php (default: XMLRPC_REQUEST).
	 * @param \Closure|null   $respond   Sends the refusal (default: 403 and exit).
	 */
	public function __construct(
		private Settings $settings,
		private EventRepository $events,
		private Gate $gate,
		private \Closure $ip,
		private \Closure $bypassed,
		private ?\Closure $is_xmlrpc = null,
		private ?\Closure $respond = null
	) {}

	/**
	 * Whether the setting is on.
	 */
	public function enabled(): bool {
		return (bool) $this->settings->get( 'login.block_xmlrpc', false );
	}

	/**
	 * Refuses the current request if it is xmlrpc.php, and stops advertising XML-RPC.
	 */
	public function register(): void {
		if ( ! $this->enabled() ) {
			return;
		}
		add_filter( 'xmlrpc_enabled', '__return_false' );
		add_filter( 'xmlrpc_methods', array( self::class, 'no_methods' ), PHP_INT_MAX );
		add_filter( 'wp_headers', array( self::class, 'without_pingback_header' ), PHP_INT_MAX );
		remove_action( 'wp_head', 'rsd_link' );
		$this->enforce();
	}

	/**
	 * Removes every XML-RPC method (in case xmlrpc.php is reached another way).
	 *
	 * @param array<string, mixed> $methods Methods.
	 * @return array<string, mixed>
	 */
	public static function no_methods( array $methods ): array {
		unset( $methods );
		return array();
	}

	/**
	 * Removes the X-Pingback header that points to xmlrpc.php.
	 *
	 * @param array<string, string> $headers Response headers.
	 * @return array<string, string>
	 */
	public static function without_pingback_header( array $headers ): array {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/**
	 * Whether a request to xmlrpc.php from an IP is refused.
	 *
	 * @param string $ip Client IP.
	 */
	public function refuses( string $ip ): bool {
		return $this->enabled() && ! ( $this->bypassed )() && ! $this->gate->is_protected( $ip );
	}

	/**
	 * Refuses the current request if it is xmlrpc.php.
	 */
	public function enforce(): void {
		$is_xmlrpc = $this->is_xmlrpc ?? static fn(): bool => defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST;
		if ( ! $is_xmlrpc() ) {
			return;
		}
		$ip = ( $this->ip )();
		if ( ! $this->refuses( $ip ) ) {
			return;
		}
		if ( Throttle::once_within_budget( 'evt_xmlrpc_' . md5( $ip ), MINUTE_IN_SECONDS, 'evt_xmlrpc_all', 60, MINUTE_IN_SECONDS ) ) {
			$this->events->log(
				self::EVENT,
				array(
					'ip'         => $ip,
					'module'     => 'login_guard',
					'reason'     => 'xmlrpc.php is blocked by setting',
					'uri'        => Request::uri(),
					'user_agent' => Request::user_agent(),
				)
			);
		}
		if ( null !== $this->respond ) {
			( $this->respond )();
			return;
		}
		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'Content-Type: text/plain; charset=utf-8' );
		}
		echo 'XML-RPC is turned off on this site.';
		exit;
	}
}
