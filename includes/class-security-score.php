<?php
/**
 * Security scorecard.
 *
 * Computes a 0–100 security score from the enabled features and settings,
 * plus a list of recommendations for missing protections. The result is
 * cached in a transient for one hour and cleared whenever settings change.
 *
 * @package NullStateSecurity
 * @since   3.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class NULLSTATESECURITY_Security_Score
 */
class NULLSTATESECURITY_Security_Score {

	/**
	 * Cache key + lifetime.
	 */
	const CACHE_KEY = 'nullstatesecurity_security_score';
	const CACHE_TTL = HOUR_IN_SECONDS;

	/**
	 * Compute (and cache) the current security score.
	 *
	 * @param bool $force Recompute and overwrite the cache.
	 * @return array{score:int, max_score:int, percent:int, recommendations:array}
	 */
	public static function get_score( $force = false ) {
		$cached = get_transient( self::CACHE_KEY );
		if ( is_array( $cached ) && ! $force ) {
			return $cached;
		}

		$score           = 0;
		$max_score       = 100;
		$recommendations = array();

		// --- Scoring matrix -------------------------------------------------
		// XML-RPC disabled (10).
		if ( 'yes' === get_option( 'nullstatesecurity_enable_xmlrpc', 'no' ) ) {
			$score += 10;
		} else {
			$recommendations[] = array(
				'feature' => 'xmlrpc',
				'text'    => __( 'Disable XML-RPC to block brute-force and amplification attacks.', 'nullstate-security' ),
				'link'    => admin_url( 'admin.php?page=nullstatesecurity-settings' ),
			);
		}

		// User-Agent Bouncer enabled (10).
		if ( 'yes' === get_option( 'nullstatesecurity_enable_useragent_bouncer', 'yes' ) ) {
			$score += 10;
		} else {
			$recommendations[] = array(
				'feature' => 'user_agent_bouncer',
				'text'    => __( 'Enable the User-Agent Bouncer to block known malicious scanners and bots.', 'nullstate-security' ),
				'link'    => admin_url( 'admin.php?page=nullstatesecurity-settings' ),
			);
		}

		// Login error hiding enabled (5).
		if ( 'yes' === get_option( 'nullstatesecurity_enable_login_error_hide', 'yes' ) ) {
			$score += 5;
		} else {
			$recommendations[] = array(
				'feature' => 'login_error_hide',
				'text'    => __( 'Hide login errors to prevent username enumeration.', 'nullstate-security' ),
				'link'    => admin_url( 'admin.php?page=nullstatesecurity-settings' ),
			);
		}

		// Brute-force protection (10) – threshold option is always set.
		if ( (int) get_option( 'nullstatesecurity_bruteforce_threshold', 5 ) > 0 ) {
			$score += 10;
		}

		// Emergency lockdown available (5).
		$score += 5;

		// Uploads shield deployed (10).
		$score += 10;

		// IP blacklist has entries (5).
		$blacklist = (array) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_blacklist', array() );
		if ( ! empty( $blacklist ) ) {
			$score += 5;
		} else {
			$recommendations[] = array(
				'feature' => 'ip_blacklist',
				'text'    => __( 'Add IP addresses to the blacklist to block known attackers.', 'nullstate-security' ),
				'link'    => admin_url( 'admin.php?page=nullstatesecurity-settings' ),
			);
		}

		// Live traffic enabled (5).
		if ( 'yes' === get_option( 'nullstatesecurity_enable_live_traffic', 'no' ) ) {
			$score += 5;
		} else {
			$recommendations[] = array(
				'feature' => 'live_traffic',
				'text'    => __( 'Enable Live Traffic to monitor every request to your site.', 'nullstate-security' ),
				'link'    => admin_url( 'admin.php?page=nullstatesecurity-traffic' ),
			);
		}

		$score = max( 0, min( $max_score, $score ) );

		$result = array(
			'score'           => $score,
			'max_score'       => $max_score,
			'percent'         => (int) round( ( $score / $max_score ) * 100 ),
			'recommendations' => $recommendations,
		);

		set_transient( self::CACHE_KEY, $result, self::CACHE_TTL );

		return $result;
	}

	/**
	 * Clear the cached score (call after settings changes).
	 *
	 * @return void
	 */
	public static function clear_cache() {
		delete_transient( self::CACHE_KEY );
	}
}
