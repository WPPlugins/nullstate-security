<?php
/**
 * Live traffic logger.
 *
 * Captures every HTTP request on `init` (priority 999) and stores it in
 * wp-content/uploads/nullstatesecurity-live-traffic.json (capped at 10,000 entries;
 * the oldest 10% are trimmed whenever the cap is exceeded).
 *
 * Default exclusions (filterable): admin-ajax.php, admin-post.php,
 * wp-cron.php, wp-login.php – plus configured IPs and user agents.
 *
 * Response time and final HTTP status are patched in on `shutdown`, where
 * the real duration and status code are known.
 *
 * @package NullStateSecurity
 * @since   2.5.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class NULLSTATESECURITY_Traffic_Logger
 */
class NULLSTATESECURITY_Traffic_Logger {

	/**
	 * Default maximum number of stored entries.
	 *
	 * @var int
	 */
	const DEFAULT_CAP = 10000;

	/**
	 * In-memory cache of the JSON file.
	 *
	 * @var array|null
	 */
	private static $data = null;

	/**
	 * microtime() captured when the current request was logged.
	 *
	 * @var float
	 */
	private static $request_start = 0;

	/**
	 * ID of the entry logged for the current request (for shutdown patch).
	 *
	 * @var int
	 */
	private static $logged_id = 0;

	/**
	 * Initialize hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'init', array( __CLASS__, 'log_request' ), 999 );
		add_action( 'shutdown', array( __CLASS__, 'patch_request' ), 1 );
	}

	/* ---------------------------------------------------------------------
	 * Configuration
	 * ------------------------------------------------------------------- */

	/**
	 * Whether live traffic monitoring is enabled.
	 *
	 * @return bool
	 */
	public static function is_enabled() {
		return ( 'yes' === get_option( 'nullstatesecurity_enable_live_traffic', 'no' ) );
	}

	/**
	 * Log retention in days – 90 days for every installation.
	 *
	 * Single fixed value applied to all users; it cannot be shortened or
	 * extended through any setting or plan.
	 *
	 * @return int
	 */
	public static function retention_days() {
		return 90;
	}

	/**
	 * Maximum number of stored entries (safety cap, filterable).
	 *
	 * @return int
	 */
	public static function cap() {
		$cap = (int) get_option( 'nullstatesecurity_traffic_cap', self::DEFAULT_CAP );
		if ( defined( 'NULLSTATESECURITY_TRAFFIC_CAP' ) ) {
			$cap = (int) NULLSTATESECURITY_TRAFFIC_CAP;
		}
		return max( 1000, (int) apply_filters( 'nullstatesecurity_traffic_cap', $cap ) );
	}

	/**
	 * Request paths that are never logged (filterable).
	 *
	 * @return array
	 */
	public static function excluded_paths() {
		$defaults = array( 'admin-ajax.php', 'admin-post.php', 'wp-cron.php', 'wp-login.php' );
		return apply_filters( 'nullstatesecurity_traffic_excluded_paths', $defaults );
	}

	/**
	 * Excluded IPs (comma-separated option, filterable).
	 *
	 * @return array
	 */
	public static function excluded_ips() {
		$raw = get_option( 'nullstatesecurity_traffic_exclude_ips', '' );
		$ips = array_map( 'trim', explode( ',', $raw ) );
		return apply_filters( 'nullstatesecurity_traffic_excluded_ips', array_filter( $ips ) );
	}

	/**
	 * Excluded user agents (comma-separated option, filterable).
	 *
	 * @return array
	 */
	public static function excluded_user_agents() {
		$raw = get_option( 'nullstatesecurity_traffic_exclude_user_agents', '' );
		$uas = array_map( 'trim', explode( ',', $raw ) );
		return apply_filters( 'nullstatesecurity_traffic_excluded_user_agents', array_filter( $uas ) );
	}

	/* ---------------------------------------------------------------------
	 * Classification
	 * ------------------------------------------------------------------- */

	/**
	 * Classify the current request.
	 *
	 * @param string $user_agent User agent.
	 * @param string $uri        Request URI.
	 * @param int    $user_id    User ID (0 if not logged in).
	 * @return string 'human'|'bot'|'attack'|'authenticated'
	 */
	private static function classify_request( $user_agent, $uri, $user_id ) {
		// 1. Check if it's a known bot.
		$bots = apply_filters( 'nullstatesecurity_traffic_bot_user_agents', array(
			'googlebot', 'bingbot', 'slurp', 'duckduckbot', 'baiduspider',
			'yandexbot', 'facebookexternalhit', 'facebot', 'twitterbot',
			'linkedinbot', 'applebot', 'pingdom', 'uptimerobot', 'semrushbot',
			'ahrefsbot', 'majestic', 'rogerbot', 'dotbot', 'exabot',
			'ia_archiver', 'sogou', 'spider', 'crawler', 'bot',
		) );
		foreach ( $bots as $bot ) {
			if ( false !== stripos( $user_agent, $bot ) ) {
				return 'bot';
			}
		}

		// 2. Check if the user is logged in (authenticated).
		if ( $user_id > 0 ) {
			return 'authenticated';
		}

		// 3. Check for attack patterns (reuse from behavioral scorer).
		$attack_patterns = apply_filters( 'nullstatesecurity_traffic_attack_patterns', array(
			'/(union\s+(all\s+)?select|information_schema|(select|insert|update|delete)\s+.*\s+from)/i',
			'/(<script|%3cscript|javascript:|%6a%61%76%61%73%63%72%69%70%74|onerror\s*=|onload\s*=|onmouseover\s*=|alert\s*\()/i',
			'/(\.\.\/|\.\.%2f|%2e%2e%2f|\.\.%5c|%2e%2e%5c|%252e%252e|etc\/passwd|boot\.ini|win\.ini)/i',
			'/(base64_decode\s*\(|eval\s*\(|assert\s*\(|wget\s+http|curl\s+http|shell\.php|cmd\.php|c99\.php|r57\.php)/i',
		) );
		$uri_lower = strtolower( $uri );
		foreach ( $attack_patterns as $pattern ) {
			if ( preg_match( $pattern, $uri_lower ) ) {
				return 'attack';
			}
		}

		// 4. Everything else is a regular human.
		return 'human';
	}

	/* ---------------------------------------------------------------------
	 * JSON storage
	 * ------------------------------------------------------------------- */

	/**
	 * Absolute path of the traffic JSON file.
	 *
	 * @return string
	 */
	public static function get_file_path() {
		return NULLSTATESECURITY_STORAGE_DIR . 'nullstatesecurity-live-traffic.json';
	}

	/**
	 * Load the JSON file into memory.
	 *
	 * @return array
	 */
	private static function load() {
		if ( null !== self::$data ) {
			return self::$data;
		}

		$file = self::get_file_path();
		if ( ! file_exists( $file ) ) {
			self::$data = array(
				'logs' => array(),
				'meta' => array(
					'next_id'        => 1,
					'last_cleaned'   => '',
					'total_entries'  => 0,
					'unique_ips'     => 0,
				),
			);
			return self::$data;
		}

		$raw  = @file_get_contents( $file );
		$data = json_decode( $raw, true );

		self::$data = ( is_array( $data ) && isset( $data['logs'] ) ) ? $data : array(
			'logs' => array(),
			'meta' => array(
				'next_id'       => 1,
				'last_cleaned'  => '',
				'total_entries' => 0,
				'unique_ips'    => 0,
			),
		);

		return self::$data;
	}

	/**
	 * Persist the JSON file (LOCK_EX prevents concurrent corruption).
	 *
	 * @param array $data Full data array.
	 * @return bool
	 */
	private static function save( $data ) {
		self::$data = $data;
		return @file_put_contents( self::get_file_path(), wp_json_encode( $data, JSON_PRETTY_PRINT ), LOCK_EX ) !== false;
	}

	/* ---------------------------------------------------------------------
	 * Logging
	 * ------------------------------------------------------------------- */

	/**
	 * Hook: capture the current request.
	 *
	 * @return void
	 */
	public static function log_request() {
		if ( ! self::is_enabled() ) {
			return;
		}
		if ( wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}

		$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
		$uri = substr( $uri, 0, 1024 );

		// Skip internal/excluded endpoints by default.
		foreach ( self::excluded_paths() as $path ) {
			if ( '' !== $path && false !== strpos( $uri, $path ) ) {
				return;
			}
		}

		$ip = class_exists( 'NULLSTATESECURITY_Forensic_Logger' ) && method_exists( 'NULLSTATESECURITY_Forensic_Logger', 'get_client_ip' )
			? NULLSTATESECURITY_Forensic_Logger::get_client_ip()
			: ( isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0' );

		// Never log local/private IPs (LAN, localhost, reserved ranges).
		if ( class_exists( 'NULLSTATESECURITY_GeoIP' ) && NULLSTATESECURITY_GeoIP::is_private_ip( $ip ) ) {
			return;
		}

		// Excluded IPs / user agents.
		if ( in_array( $ip, self::excluded_ips(), true ) ) {
			return;
		}

		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		foreach ( self::excluded_user_agents() as $fragment ) {
			if ( '' !== $fragment && false !== stripos( $user_agent, $fragment ) ) {
				return;
			}
		}

		// Last-chance exclusion hook.
		$skip = apply_filters( 'nullstatesecurity_traffic_skip_request', false, array(
			'uri'        => $uri,
			'ip'         => $ip,
			'user_agent' => $user_agent,
		) );
		if ( $skip ) {
			return;
		}

		$referer = isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
		$size    = isset( $_SERVER['CONTENT_LENGTH'] ) ? (int) $_SERVER['CONTENT_LENGTH'] : null;
		$user_id = is_user_logged_in() ? get_current_user_id() : 0;

		$classification = self::classify_request( $user_agent, $uri, $user_id );

		$data = self::load();

		$id = isset( $data['meta']['next_id'] ) ? (int) $data['meta']['next_id'] : 1;

		$data['logs'][] = array(
			'id'             => $id,
			'timestamp'      => current_time( 'mysql' ),
			'timestamp_unix' => time(),
			'ip'             => $ip,
			'country'        => class_exists( 'NULLSTATESECURITY_GeoIP' ) ? NULLSTATESECURITY_GeoIP::get_country_code( $ip ) : null,
			'method'         => isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET',
			'url'            => home_url( $uri ),
			'status'         => null,
			'user_agent'     => substr( $user_agent, 0, 300 ),
			'referer'        => substr( $referer, 0, 300 ),
			'request_size'   => $size,
			'response_time'  => null,
			'user_id'        => $user_id,
			'is_ajax'        => wp_doing_ajax(),
			'is_cron'        => false,
			'is_rest'        => ( defined( 'REST_REQUEST' ) && REST_REQUEST ),
			'classification' => $classification,
		);

		$data['meta']['next_id'] = $id + 1;
		$data['meta']['total_entries'] = count( $data['logs'] );

		// Cap enforcement: trim the oldest 10% when the cap is exceeded.
		self::clean_old_logs( $data );

		self::save( $data );

		self::$request_start = microtime( true );
		self::$logged_id     = $id;
	}

	/**
	 * Remove entries older than the retention period, plus the
	 * entry-count safety cap.
	 *
	 * @param array|null $data Optional data array (modified by reference).
	 * @return void
	 */
	public static function clean_old_logs( &$data = null ) {
		if ( null === $data ) {
			$data = self::load();
		}

		// Retention-based trimming.
		$cutoff = time() - ( self::retention_days() * DAY_IN_SECONDS );
		$keep   = array();
		foreach ( $data['logs'] as $entry ) {
			$ts = isset( $entry['timestamp_unix'] ) ? (int) $entry['timestamp_unix'] : 0;
			// Entries without a unix timestamp (legacy) are kept.
			if ( 0 === $ts || $ts >= $cutoff ) {
				$keep[] = $entry;
			}
		}

		// Hard safety cap (never exceed the configured entry limit).
		$cap = self::cap();
		if ( count( $keep ) > $cap ) {
			$keep = array_slice( $keep, -$cap );
		}

		if ( count( $keep ) !== count( $data['logs'] ) ) {
			$data['logs'] = $keep;
			$data['meta']['last_cleaned'] = current_time( 'mysql' );
			$data['meta']['total_entries'] = count( $data['logs'] );
		}

		// Recompute unique IPs for the meta summary.
		$ips = array();
		foreach ( $data['logs'] as $entry ) {
			if ( isset( $entry['ip'] ) && '' !== $entry['ip'] ) {
				$ips[ $entry['ip'] ] = true;
			}
		}
		$data['meta']['unique_ips'] = count( $ips );
	}

	/**
	 * Trim the log to the current cap and persist (used after settings save).
	 *
	 * @return bool
	 */
	public static function enforce_cap() {
		$data = self::load();
		self::clean_old_logs( $data );
		return self::save( $data );
	}

	/**
	 * Hook: patch the current request's response time + status on shutdown.
	 * Re-loads the file fresh (another process may have appended entries
	 * since init) and patches by ID so concurrent requests are safe.
	 *
	 * @return void
	 */
	public static function patch_request() {
		if ( ! self::$logged_id || ! self::is_enabled() ) {
			return;
		}

		// Force a fresh read so concurrent entries are never clobbered.
		self::$data = null;
		$data = self::load();

		foreach ( $data['logs'] as &$entry ) {
			if ( (int) $entry['id'] === (int) self::$logged_id ) {
				$entry['response_time'] = round( microtime( true ) - self::$request_start, 4 );
				$code = http_response_code();
				if ( $code ) {
					$entry['status'] = (int) $code;
				}
				self::save( $data );
				break;
			}
		}
	}

	/* ---------------------------------------------------------------------
	 * Retrieval
	 * ------------------------------------------------------------------- */

	/**
	 * Retrieve a paginated, filtered slice of logs (newest first).
	 *
	 * @param int   $limit   Number of entries.
	 * @param int   $offset  Zero-based offset.
	 * @param array $filters Filters: ip, method, status, url, user_agent.
	 * @return array
	 */
	public static function get_recent( $limit, $offset, $filters = array() ) {
		$data  = self::load();
		$logs  = array_reverse( $data['logs'] ); // Newest first.
		$slice = array();

		foreach ( $logs as $entry ) {
			if ( ! self::matches_filters( $entry, $filters ) ) {
				continue;
			}
			$slice[] = $entry;
		}

		return array_slice( $slice, $offset, $limit );
	}

	/**
	 * Number of entries matching the filters.
	 *
	 * @param array $filters Filters: ip, method, status, url, user_agent.
	 * @return int
	 */
	public static function get_count( $filters = array() ) {
		$data  = self::load();
		$count = 0;

		foreach ( $data['logs'] as $entry ) {
			if ( self::matches_filters( $entry, $filters ) ) {
				$count++;
			}
		}

		return $count;
	}

	/**
	 * Fetch a single entry by ID.
	 *
	 * @param int $id Entry ID.
	 * @return array|null
	 */
	public static function get_entry( $id ) {
		foreach ( self::load()['logs'] as $entry ) {
			if ( (int) $entry['id'] === (int) $id ) {
				return $entry;
			}
		}
		return null;
	}

	/**
	 * Whether an entry matches the given filters.
	 *
	 * @param array $entry   Log entry.
	 * @param array $filters Filters.
	 * @return bool
	 */
	private static function matches_filters( $entry, $filters ) {
		if ( ! empty( $filters['ip'] ) && ! isset( $entry['ip'] ) ) {
			return false;
		}
		if ( ! empty( $filters['ip'] ) && 0 !== strcasecmp( $entry['ip'], $filters['ip'] ) ) {
			return false;
		}
		if ( ! empty( $filters['method'] ) && 0 !== strcasecmp( $entry['method'], $filters['method'] ) ) {
			return false;
		}
		if ( ! empty( $filters['status'] ) && ( null === $entry['status'] || (int) $entry['status'] !== (int) $filters['status'] ) ) {
			return false;
		}
		if ( ! empty( $filters['url'] ) && false === stripos( $entry['url'], $filters['url'] ) ) {
			return false;
		}
		if ( ! empty( $filters['user_agent'] ) && false === stripos( $entry['user_agent'], $filters['user_agent'] ) ) {
			return false;
		}

		return true;
	}

	/**
	 * Count of log entries per classification (human/bot/attack/authenticated).
	 * Used by the dashboard request-types chart.
	 *
	 * @return array{human:int, bot:int, attack:int, authenticated:int}
	 */
	public static function get_classification_counts() {
		$counts = array( 'human' => 0, 'bot' => 0, 'attack' => 0, 'authenticated' => 0 );

		foreach ( self::load()['logs'] as $entry ) {
			$type = isset( $entry['classification'] ) ? $entry['classification'] : 'human';
			if ( isset( $counts[ $type ] ) ) {
				$counts[ $type ]++;
			}
		}

		return $counts;
	}

	/**
	 * Quick traffic statistics (cached for 30s to keep polling cheap).
	 *
	 * @return array{total_requests:int, unique_ips:int, top_urls:array, top_ips:array}
	 */
	public static function get_stats() {
		$cached = get_transient( 'nullstatesecurity_traffic_stats' );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		$logs = self::load()['logs'];

		$urls = array();
		$ips  = array();
		foreach ( $logs as $entry ) {
			$url = isset( $entry['url'] ) ? $entry['url'] : '';
			if ( '' !== $url ) {
				$urls[ $url ] = isset( $urls[ $url ] ) ? $urls[ $url ] + 1 : 1;
			}
			if ( isset( $entry['ip'] ) && '' !== $entry['ip'] ) {
				$ips[ $entry['ip'] ] = isset( $ips[ $entry['ip'] ] ) ? $ips[ $entry['ip'] ] + 1 : 1;
			}
		}

		arsort( $urls );
		arsort( $ips );

		$stats = array(
			'total_requests' => count( $logs ),
			'unique_ips'     => count( $ips ),
			'top_urls'       => array_slice( $urls, 0, 5, true ),
			'top_ips'        => array_slice( $ips, 0, 5, true ),
		);

		set_transient( 'nullstatesecurity_traffic_stats', $stats, 30 );

		return $stats;
	}

	/**
	 * Delete all logs (keeps meta counters for future entries).
	 *
	 * @return bool
	 */
	public static function clear_logs() {
		$data = self::load();
		$data['logs'] = array();
		$data['meta']['total_entries'] = 0;
		$data['meta']['unique_ips'] = 0;
		$data['meta']['last_cleaned'] = current_time( 'mysql' );

		delete_transient( 'nullstatesecurity_traffic_stats' );

		return self::save( $data );
	}
}