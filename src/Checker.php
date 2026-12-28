<?php
namespace TLDers\Ssl;

use TLDers\Core\Domain;
use TLDers\Core\Http;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Connects to host:443, captures the certificate chain and reports trust, hostname match and expiry.
 */
final class Checker {

	/** @return array|WP_Error */
	public static function check( string $host, int $port = 443 ) {
		$ips = Domain::resolve_public( $host );
		if ( is_wp_error( $ips ) ) {
			return $ips;
		}
		$ip     = $ips[0];
		$target = ( str_contains( $ip, ':' ) ? '[' . $ip . ']' : $ip ) . ':' . $port; // Connect to the vetted IP, not the name.

		// 1st pass: verified handshake tells us whether the chain is trusted.
		$verified = self::connect( $target, $host, true );
		$trusted  = ! is_wp_error( $verified );
		$conn     = $trusted ? $verified : self::connect( $target, $host, false );

		if ( is_wp_error( $conn ) ) {
			return $conn;
		}

		[ $params, $meta ] = $conn;
		return self::describe( $host, $ip, $params, $meta, $trusted, $trusted ? null : wp_strip_all_tags( $verified->get_error_message() ) );
	}

	/**
	 * Turn a captured handshake into the result array. Public so other code (e.g. TLDers Pro's
	 * STARTTLS checks) reports certificates the same way.
	 *
	 * @param array $params stream_context_get_params() of the TLS stream (with captured certificates).
	 * @param array $meta   stream_get_meta_data() of the TLS stream.
	 * @return array|WP_Error
	 */
	public static function describe( string $host, string $ip, array $params, array $meta, bool $trusted, ?string $trust_error ) {
		$leaf  = $params['options']['ssl']['peer_certificate'] ?? null;
		$chain = $params['options']['ssl']['peer_certificate_chain'] ?? array();
		$cert  = $leaf ? openssl_x509_parse( $leaf ) : false;

		if ( ! $cert ) {
			return new WP_Error( 'tlders_ssl_no_cert', __( 'The server did not present a certificate.', 'tlders-ssl-checker' ), array( 'status' => 502 ) );
		}

		$sans = array();
		foreach ( explode( ',', (string) ( $cert['extensions']['subjectAltName'] ?? '' ) ) as $entry ) {
			$entry = trim( $entry );
			if ( str_starts_with( $entry, 'DNS:' ) ) {
				$sans[] = strtolower( substr( $entry, 4 ) );
			}
		}

		$key      = openssl_pkey_get_public( $leaf );
		$key_info = $key ? openssl_pkey_get_details( $key ) : array();
		$key_type = array( OPENSSL_KEYTYPE_RSA => 'RSA', OPENSSL_KEYTYPE_EC => 'EC' )[ $key_info['type'] ?? -1 ] ?? 'Other';

		$valid_to   = (int) $cert['validTo_time_t'];
		$valid_from = (int) $cert['validFrom_time_t'];
		$now        = time();

		$issuer_chain = array();
		foreach ( $chain as $c ) {
			$p              = openssl_x509_parse( $c );
			$issuer_chain[] = $p['subject']['CN'] ?? ( $p['subject']['O'] ?? '?' );
		}

		// Certificate and handshake text comes from the remote server: sanitized here, before anything stores it.
		return Http::sanitize( array(
			'host'           => $host,
			'ip'             => $ip,
			'trusted'        => $trusted,
			'trust_error'    => $trusted ? null : $trust_error,
			'hostname_match' => self::matches( $host, $sans, $cert['subject']['CN'] ?? '' ),
			'subject'        => $cert['subject']['CN'] ?? '',
			'issuer'         => trim( ( $cert['issuer']['O'] ?? '' ) . ' ' . ( $cert['issuer']['CN'] ?? '' ) ),
			'sans'           => $sans,
			'valid_from'     => gmdate( 'c', $valid_from ),
			'valid_to'       => gmdate( 'c', $valid_to ),
			'days_left'      => (int) floor( ( $valid_to - $now ) / DAY_IN_SECONDS ),
			'expired'        => $valid_to < $now,
			'not_yet_valid'  => $valid_from > $now,
			'serial'         => $cert['serialNumberHex'] ?? '',
			'signature'      => $cert['signatureTypeSN'] ?? '',
			'key'            => trim( $key_type . ' ' . ( $key_info['bits'] ?? '' ) ),
			'protocol'       => $meta['crypto']['protocol'] ?? '',
			'cipher'         => $meta['crypto']['cipher_name'] ?? '',
			'chain'          => $issuer_chain,
			'checked_at'     => gmdate( 'c', $now ),
		) );
	}

	/** @return array{0:array,1:array}|WP_Error [stream context params, stream meta] */
	private static function connect( string $target, string $host, bool $verify ) {
		$ctx = stream_context_create(
			array(
				'ssl' => array(
					'peer_name'               => $host,
					'SNI_enabled'             => true,
					'verify_peer'             => $verify,
					'verify_peer_name'        => $verify,
					'allow_self_signed'       => ! $verify,
					'cafile'                  => ABSPATH . WPINC . '/certificates/ca-bundle.crt',
					'capture_peer_cert'       => true,
					'capture_peer_cert_chain' => true,
				),
			)
		);

		$errors = array();
		set_error_handler( static function ( $no, $str ) use ( &$errors ) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions
			$errors[] = $str;
			return true;
		} );
		$fp = stream_socket_client( 'ssl://' . $target, $errno, $errstr, 8, STREAM_CLIENT_CONNECT, $ctx );
		restore_error_handler();

		if ( ! $fp ) {
			$detail = $errors ? end( $errors ) : $errstr;
			$detail = preg_replace( '/^stream_socket_client\(\):\s*/', '', (string) $detail );
			$detail = sanitize_text_field( (string) $detail );
			return new WP_Error( 'tlders_ssl_connect', $detail ?: __( 'TLS handshake failed.', 'tlders-ssl-checker' ), array( 'status' => 502 ) );
		}

		$meta   = stream_get_meta_data( $fp );
		$params = stream_context_get_params( $fp );
		fclose( $fp ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		return array( $params, $meta );
	}

	public static function matches( string $host, array $sans, string $cn ): bool {
		$names = $sans ?: array( strtolower( $cn ) );
		foreach ( $names as $name ) {
			if ( $name === $host ) {
				return true;
			}
			// Wildcards cover exactly one left-most label.
			if ( str_starts_with( $name, '*.' ) && substr_count( $host, '.' ) === substr_count( $name, '.' ) && str_ends_with( $host, substr( $name, 1 ) ) ) {
				return true;
			}
		}
		return false;
	}
}
