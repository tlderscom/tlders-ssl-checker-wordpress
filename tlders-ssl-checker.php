<?php
/**
 * Plugin Name:       TLDers SSL Checker
 * Plugin URI:        https://tlders.com/
 * Description:       SSL/TLS certificate validity, chain and expiry checks, plus a daily expiry watchlist with email alerts. Shortcode: [tlders_ssl_checker]
 * Version:           0.1.0
 * Requires at least: 6.5
 * Requires PHP:      8.0
 * Requires Plugins:  tlders-core
 * Author:            TLDers
 * License:           GPL-2.0-or-later
 * Text Domain:       tlders-ssl-checker
 */

defined( 'ABSPATH' ) || exit;

add_action(
	'tlders_core_loaded',
	static function (): void {
		require_once __DIR__ . '/src/Checker.php';
		require_once __DIR__ . '/src/Module.php';
		( new TLDers\Ssl\Module( __FILE__ ) )->boot();
	}
);

register_activation_hook(
	__FILE__,
	static function (): void {
		if ( ! wp_next_scheduled( 'tlders_ssl_daily' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'tlders_ssl_daily' );
		}
	}
);

register_deactivation_hook(
	__FILE__,
	static function (): void {
		wp_clear_scheduled_hook( 'tlders_ssl_daily' );
	}
);

add_action(
	'admin_notices',
	static function (): void {
		if ( ! did_action( 'tlders_core_loaded' ) && current_user_can( 'activate_plugins' ) ) {
			echo '<div class="notice notice-error"><p>' . esc_html__( 'TLDers SSL Checker requires the TLDers Core plugin.', 'tlders-ssl-checker' ) . '</p></div>';
		}
	}
);
