<?php
namespace TLDers\Ssl;

use TLDers\Core\Features;
use TLDers\Core\Domain;
use TLDers\Core\Module as Base;
use WP_REST_Request;

defined( 'ABSPATH' ) || exit;

final class Module extends Base {

	private const RESULTS_OPTION = 'tlders_ssl_watch_results';

	public function slug(): string {
		return 'ssl';
	}

	public function name(): string {
		return 'TLDers SSL Checker';
	}

	public function version(): string {
		return '0.2.1';
	}

	public function description(): string {
		return __( 'SSL certificate validity and expiry checks with a daily watchlist.', 'tlders-ssl-checker' );
	}

	public function shortcodes(): array {
		return array( 'tlders_ssl_checker' );
	}

	public function free_features(): array {
		return array(
			__( 'Certificate validity, chain, hostname match and expiry check', 'tlders-ssl-checker' ),
			__( 'Daily expiry watchlist with email alerts', 'tlders-ssl-checker' ),
			__( 'Caching and per-visitor rate limits', 'tlders-ssl-checker' ),
			__( 'Shortcode and block', 'tlders-ssl-checker' ),
		);
	}

	public function pro_features(): array {
		return array(
			'ssl.grade' => array( 'label' => __( 'TLS configuration grade', 'tlders-ssl-checker' ), 'description' => __( 'Tests which TLS versions a server accepts and how strong its cipher and key are, and gives an A to F grade.', 'tlders-ssl-checker' ) ),
			'ssl.alerts' => array( 'label' => __( 'Slack, Discord and webhook alerts', 'tlders-ssl-checker' ), 'description' => __( 'Watchlist problems are also posted to a webhook.', 'tlders-ssl-checker' ) ),
			'ssl.ports' => array( 'label' => __( 'Other ports and mail servers', 'tlders-ssl-checker' ), 'description' => __( 'Check any port, including SMTP, IMAP and POP3 servers that use STARTTLS, and watch them daily.', 'tlders-ssl-checker' ) ),
			'ssl.report' => array( 'label' => __( 'Monthly certificate report', 'tlders-ssl-checker' ), 'description' => __( 'An email on the 1st of each month with every watched certificate, attached as CSV.', 'tlders-ssl-checker' ) ),
		);
	}

	public function settings_fields(): array {
		return array(
			'watchlist'   => array( 'type' => 'textarea', 'label' => __( 'Watchlist', 'tlders-ssl-checker' ), 'default' => wp_parse_url( home_url(), PHP_URL_HOST ), 'description' => __( 'One hostname per line. Checked daily.', 'tlders-ssl-checker' ) ),
			'alert_days'  => array( 'type' => 'number', 'label' => __( 'Alert when fewer than N days left', 'tlders-ssl-checker' ), 'default' => 14, 'min' => 1 ),
			'alert_email' => array( 'type' => 'email', 'label' => __( 'Alert email', 'tlders-ssl-checker' ), 'default' => get_option( 'admin_email' ) ),
			'cache_mins'  => array( 'type' => 'number', 'label' => __( 'Cache public checks (minutes)', 'tlders-ssl-checker' ), 'default' => 30, 'min' => 0 ),
			'rate_limit'  => array( 'type' => 'number', 'label' => __( 'Checks per visitor per minute', 'tlders-ssl-checker' ), 'default' => 10, 'min' => 1 ),
		);
	}

	protected function hooks(): void {
		add_action( 'tlders_ssl_daily', array( $this, 'run_watchlist' ) );
		add_action( 'admin_post_tlders_ssl_run_now', array( $this, 'handle_run_now' ) );
	}

	public function init(): void {
		add_shortcode( 'tlders_ssl_checker', array( $this, 'shortcode' ) );
	}

	public function register_routes(): void {
		$this->public_route( '/ssl', array( $this, 'rest_check' ), array( 'domain' => array( 'required' => true, 'type' => 'string' ) ) );
	}

	public function rest_check( WP_REST_Request $request ) {
		$host = Domain::normalize( (string) $request['domain'] );
		if ( is_wp_error( $host ) ) {
			return $host;
		}
		$ttl = (int) $this->setting( 'cache_mins' ) * MINUTE_IN_SECONDS;
		$key = 'tlders_ssl_' . md5( $host );
		if ( $ttl && is_array( $cached = get_transient( $key ) ) ) {
			return $cached;
		}
		$result = Checker::check( $host );
		if ( ! is_wp_error( $result ) && $ttl ) {
			set_transient( $key, $result, $ttl );
		}
		return $result;
	}

	public function shortcode( $atts ): string {
		$this->enqueue_assets();
		$field = '<input type="text" name="domain" placeholder="example.com" required aria-label="' . esc_attr__( 'Domain name', 'tlders-ssl-checker' ) . '" spellcheck="false">';
		return $this->tool_markup( 'tlders-ssl', $field, __( 'Check SSL', 'tlders-ssl-checker' ) );
	}

	/* ----------------------------------------------------------- Watchlist */

	public function watchlist(): array {
		$hosts = array();
		foreach ( preg_split( '/\R/', (string) $this->setting( 'watchlist' ) ) as $line ) {
			$h = Domain::normalize( $line );
			if ( ! is_wp_error( $h ) ) {
				$hosts[] = $h;
			}
		}
		return array_values( array_unique( $hosts ) );
	}

	public function run_watchlist(): void {
		$results   = array();
		$problems  = array();
		$threshold = (int) $this->setting( 'alert_days' );

		foreach ( $this->watchlist() as $host ) {
			$r = Checker::check( $host );
			if ( is_wp_error( $r ) ) {
				$results[ $host ] = array( 'error' => $r->get_error_message(), 'checked_at' => gmdate( 'c' ) );
				$problems[]       = sprintf( '%s: %s', $host, $r->get_error_message() );
				continue;
			}
			$results[ $host ] = $r;
			if ( ! $r['trusted'] || ! $r['hostname_match'] || $r['days_left'] < $threshold ) {
				/* translators: 1: host, 2: days left, 3: issuer */
				$problems[] = sprintf( __( '%1$s: %2$d days left (issuer: %3$s)%4$s', 'tlders-ssl-checker' ), $host, $r['days_left'], $r['issuer'], $r['trusted'] ? '' : ' — NOT TRUSTED: ' . $r['trust_error'] );
			}
		}
		update_option( self::RESULTS_OPTION, $results, false );
		/** After the daily watchlist check (TLDers Pro sends webhook alerts and reports from here). */
		do_action( 'tlders_ssl_watchlist_checked', $results, $problems, $this );

		$to = (string) $this->setting( 'alert_email' );
		if ( $problems && is_email( $to ) ) {
			wp_mail(
				$to,
				/* translators: %s site name */
				sprintf( __( '[%s] SSL certificates need attention', 'tlders-ssl-checker' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
				implode( "\n", $problems ) . "\n\n" . admin_url( 'admin.php?page=' . $this->page_slug() )
			);
		}
	}

	public function handle_run_now(): void {
		check_admin_referer( 'tlders_ssl_run_now' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Not allowed.', 'tlders-ssl-checker' ) );
		}
		$this->run_watchlist();
		wp_safe_redirect( admin_url( 'admin.php?page=' . $this->page_slug() ) );
		exit;
	}

	protected function render_settings_extra(): void {
		$results = (array) get_option( self::RESULTS_OPTION, array() );
		echo '<h2>' . esc_html__( 'Watchlist status', 'tlders-ssl-checker' ) . '</h2>';
		printf(
			'<form method="post" action="%s"><input type="hidden" name="action" value="tlders_ssl_run_now">%s%s</form>',
			esc_url( admin_url( 'admin-post.php' ) ),
			wp_nonce_field( 'tlders_ssl_run_now', '_wpnonce', true, false ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML built by WordPress core.
			get_submit_button( __( 'Check now', 'tlders-ssl-checker' ), 'secondary', 'submit', false ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML built by WordPress core.
		);

		if ( ! $results ) {
			echo '<p>' . esc_html__( 'No checks have run yet.', 'tlders-ssl-checker' ) . '</p>';
		} else {
			$this->render_results( $results );
		}
		/** TLDers Pro adds its SSL tools here. */
		do_action( 'tlders_ssl_settings_extra', $this );
		foreach ( array_keys( $this->pro_features() ) as $id ) {
			if ( ! Features::can_use( $id ) ) {
				echo Features::locked( $id ); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in locked().
			}
		}
	}

	private function render_results( array $results ): void {
		echo '<table class="widefat striped" style="margin-top:1em"><thead><tr><th>Host</th><th>Days left</th><th>Expires</th><th>Issuer</th><th>Trusted</th><th>Checked</th></tr></thead><tbody>';
		foreach ( $results as $host => $r ) {
			if ( isset( $r['error'] ) ) {
				printf( '<tr><td>%s</td><td colspan="4" style="color:#b32d2e">%s</td><td>%s</td></tr>', esc_html( $host ), esc_html( $r['error'] ), esc_html( $r['checked_at'] ) );
				continue;
			}
			$color = $r['days_left'] < (int) $this->setting( 'alert_days' ) ? '#b32d2e' : '#00a32a';
			printf(
				'<tr><td>%s</td><td style="color:%s;font-weight:600">%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>',
				esc_html( $host ),
				esc_attr( $color ),
				(int) $r['days_left'],
				esc_html( wp_date( get_option( 'date_format' ), strtotime( $r['valid_to'] ) ) ),
				esc_html( $r['issuer'] ),
				$r['trusted'] && $r['hostname_match'] ? '✓' : '✕',
				esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), strtotime( $r['checked_at'] ) ) )
			);
		}
		echo '</tbody></table>';
	}
}
