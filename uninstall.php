<?php
/**
 * TLDers SSL Checker uninstall.
 *
 * The daily check always stops. Settings and the last results are kept unless "Delete a TLDers plugin's data when the plugin is deleted" is ticked on the TLDers dashboard.
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

wp_clear_scheduled_hook( 'tlders_ssl_daily' );

if ( ! get_option( 'tlders_delete_data' ) ) {
	return;
}

global $wpdb;
delete_option( 'tlders_ssl' );
delete_option( 'tlders_ssl_watch_results' );
