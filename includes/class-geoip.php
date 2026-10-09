<?php
/**
 * GeoIP helper – country lookup and flag emoji.
 *
 * Resolves a visitor IP to an ISO 3166-1 alpha-2 country code using the
 * MaxMind GeoLite2 Country database when available (assets/geoip/), falling
 * back to the free ip-api.com endpoint. Lookups are cached in a transient
 * for one hour to keep performance predictable.
 *
 * @package NullStateSecurity
 * @since   3.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class NULLSTATESECURITY_GeoIP
 */
class NULLSTATESECURITY_GeoIP {

	/**
	 * Transient lifetime for country lookups (1 hour).
	 *
	 * @var int
	 */
	const CACHE_TTL = 3600;

	/**
	 * Cached MaxMind reader instance (or false when unavailable).
	 *
	 * @var object|false|null
	 */
	private static $reader = null;

	/**
	 * Absolute path of the MaxMind GeoLite2 Country database.
	 *
	 * @return string
	 */
	public static function get_db_path() {
		return NULLSTATESECURITY_PATH . 'assets/geoip/GeoLite2-Country.mmdb';
	}

	/**
	 * Lazy-load the MaxMind reader (loads the Composer autoloader on demand).
	 *
	 * @return object|false GeoIp2\Database\Reader, or false when unavailable.
	 */
	public static function get_reader() {
		if ( null !== self::$reader ) {
			return self::$reader;
		}

		if ( ! class_exists( 'GeoIp2\Database\Reader' ) ) {
			$autoload = NULLSTATESECURITY_PATH . 'vendor/autoload.php';
			if ( file_exists( $autoload ) ) {
				require_once $autoload;
			}
		}

		if ( ! class_exists( 'GeoIp2\Database\Reader' ) ) {
			self::$reader = false;
			return false;
		}

		$db = self::get_db_path();
		if ( ! file_exists( $db ) ) {
			self::$reader = false;
			return false;
		}

		try {
			self::$reader = new \GeoIp2\Database\Reader( $db );
		} catch ( Exception $e ) {
			self::$reader = false;
		}

		return self::$reader;
	}

	/**
	 * Country code for an IP (transient-cached, null when unresolvable).
	 *
	 * @param string $ip Visitor IP address.
	 * @return string|null Two-letter country code (e.g. 'US'), or null.
	 */
	public static function get_country_code( $ip ) {
		$ip = is_string( $ip ) ? trim( $ip ) : '';
		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) || self::is_private_ip( $ip ) ) {
			return null;
		}

		$cache_key = 'nullstatesecurity_geoip_' . md5( $ip );
		$cached    = get_transient( $cache_key );
		if ( false !== $cached ) {
			return '' === $cached ? null : $cached;
		}

		$country = self::lookup_country( $ip );
		set_transient( $cache_key, (string) ( $country ? $country : '' ), self::CACHE_TTL );

		return $country;
	}

	/**
	 * Perform the actual country lookup (MaxMind first, ip-api fallback).
	 *
	 * @param string $ip Visitor IP address.
	 * @return string|null Two-letter country code, or null on failure.
	 */
	private static function lookup_country( $ip ) {
		// 1) MaxMind GeoLite2 database.
		$reader = self::get_reader();
		if ( false !== $reader ) {
			try {
				$record = $reader->country( $ip );
				$code   = $record->country->isoCode;
				if ( is_string( $code ) && 2 === strlen( $code ) ) {
					return strtoupper( $code );
				}
			} catch ( Exception $e ) {
				// Record not found or invalid IP – try the fallback.
			}
		}

		// 2) Free ip-api.com fallback (fields limited to status + countryCode).
		$url      = 'http://ip-api.com/json/' . rawurlencode( $ip ) . '?fields=status,countryCode';
		$response = wp_remote_get( $url, array(
			'timeout'   => 3,
			'sslverify' => false,
			'headers'   => array( 'User-Agent' => 'NullState-Security/3.0' ),
		) );

		if ( is_wp_error( $response ) ) {
			return null;
		}

		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( is_array( $body ) && isset( $body['status'] ) && 'success' === $body['status'] && ! empty( $body['countryCode'] ) ) {
			return strtoupper( substr( (string) $body['countryCode'], 0, 2 ) );
		}

		return null;
	}

	/**
	 * Flag emoji for a two-letter country code (regional indicators).
	 *
	 * @param string $country_code ISO 3166-1 alpha-2 code.
	 * @return string Flag emoji, or '' for invalid codes.
	 */
	public static function get_flag_emoji( $country_code ) {
		$code = is_string( $country_code ) ? strtoupper( trim( $country_code ) ) : '';
		if ( 2 !== strlen( $code ) || ! ctype_alpha( $code ) ) {
			return '';
		}
		return self::utf8_chr( 0x1F1E6 + ( ord( $code[0] ) - 0x41 ) ) . self::utf8_chr( 0x1F1E6 + ( ord( $code[1] ) - 0x41 ) );
	}

	/**
	 * Whether the visitor's country is on the blocked list.
	 * Unknown countries (lookup failure) are always allowed.
	 *
	 * @param string $ip Visitor IP address.
	 * @return bool
	 */
	public static function is_country_blocked( $ip ) {
		$blocked = (array) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_blocked_countries', array() );
		if ( empty( $blocked ) ) {
			return false;
		}

		$country = self::get_country_code( $ip );
		if ( null === $country ) {
			return false; // Unknown country – allow (fail-open).
		}

		$blocked = array_map( 'strtoupper', array_filter( array_map( 'trim', $blocked ) ) );
		return in_array( $country, $blocked, true );
	}

	/**
	 * Extended IP details for the Live Traffic details modal.
	 *
	 * Uses the free ip-api.com endpoint (country, region, city, ISP) plus an
	 * optional AbuseIPDB threat score when the admin has configured an API
	 * key in Settings. Results are cached for 24 hours.
	 *
	 * @param string $ip Visitor IP address.
	 * @return array|null{country:string, country_code:string, region:string, city:string, isp:string, threat_score:int}
	 */
	public static function get_ip_details( $ip ) {
		$ip = is_string( $ip ) ? trim( $ip ) : '';
		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) || self::is_private_ip( $ip ) ) {
			return null;
		}

		$cache_key = 'nullstatesecurity_ip_details_' . md5( $ip );
		$cached    = get_transient( $cache_key );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		$details = array();

		// 1) Geolocation + ISP via ip-api.com (free, no key).
		$url      = 'http://ip-api.com/json/' . rawurlencode( $ip ) . '?fields=status,message,country,countryCode,regionName,city,isp,org';
		$response = wp_remote_get( $url, array(
			'timeout'   => 4,
			'sslverify' => false,
			'headers'   => array( 'User-Agent' => 'NullState-Security/3.0' ),
		) );

		if ( ! is_wp_error( $response ) ) {
			$data = json_decode( wp_remote_retrieve_body( $response ), true );
			if ( is_array( $data ) && isset( $data['status'] ) && 'success' === $data['status'] ) {
				$details['country']      = isset( $data['country'] ) ? (string) $data['country'] : '';
				$details['country_code'] = isset( $data['countryCode'] ) ? strtoupper( (string) $data['countryCode'] ) : '';
				$details['region']       = isset( $data['regionName'] ) ? (string) $data['regionName'] : '';
				$details['city']         = isset( $data['city'] ) ? (string) $data['city'] : '';
				$details['isp']          = ! empty( $data['isp'] ) ? (string) $data['isp'] : ( isset( $data['org'] ) ? (string) $data['org'] : '' );
			}
		}

		// 2) Threat score via AbuseIPDB (optional – requires an API key).
		$api_key = (string) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_abuseipdb_key', '' );
		if ( '' !== $api_key ) {
			$abuse_response = wp_remote_get(
				'https://api.abuseipdb.com/api/v2/check?ipAddress=' . rawurlencode( $ip ) . '&maxAgeInDays=90',
				array(
					'timeout'   => 5,
					'sslverify' => true,
					'headers'   => array(
						'Key'    => $api_key,
						'Accept' => 'application/json',
					),
				)
			);
			if ( ! is_wp_error( $abuse_response ) ) {
				$abuse_data = json_decode( wp_remote_retrieve_body( $abuse_response ), true );
				if ( isset( $abuse_data['data']['abuseConfidenceScore'] ) ) {
					$details['threat_score'] = (int) $abuse_data['data']['abuseConfidenceScore'];
				}
			}
		}

		if ( empty( $details ) ) {
			return null;
		}

		set_transient( $cache_key, $details, DAY_IN_SECONDS );

		return $details;
	}

	/**
	 * Whether an IP is in a private/reserved range (never geolocated).
	 *
	 * @param string $ip Visitor IP address.
	 * @return bool
	 */
	public static function is_private_ip( $ip ) {
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}
		// FILTER_FLAG_NO_PRIV_RANGE covers IPv4 + IPv6 private/reserved ranges.
		return true;
	}

	/**
	 * Encode a Unicode codepoint as UTF-8 without requiring mbstring.
	 *
	 * @param int $cp Unicode codepoint.
	 * @return string UTF-8 bytes.
	 */
	private static function utf8_chr( $cp ) {
		if ( $cp < 0x80 ) {
			return chr( $cp );
		}
		if ( $cp < 0x800 ) {
			return chr( 0xC0 | ( $cp >> 6 ) ) . chr( 0x80 | ( $cp & 0x3F ) );
		}
		if ( $cp < 0x10000 ) {
			return chr( 0xE0 | ( $cp >> 12 ) ) . chr( 0x80 | ( ( $cp >> 6 ) & 0x3F ) ) . chr( 0x80 | ( $cp & 0x3F ) );
		}
		return chr( 0xF0 | ( $cp >> 18 ) ) . chr( 0x80 | ( ( $cp >> 12 ) & 0x3F ) ) . chr( 0x80 | ( ( $cp >> 6 ) & 0x3F ) ) . chr( 0x80 | ( $cp & 0x3F ) );
	}
}
