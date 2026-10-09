<?php
/**
 * NullState Security module.
 *
 * @package NullStateSecurity
 * @since   3.4.2
 */
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class NULLSTATESECURITY_Brute_Force_Defender {

    /**
     * Maximum failed attempts before temporary lockout.
     */
    const MAX_ATTEMPTS = 5;

    /**
     * Lockout window (transient lifetime).
     */
    const LOCKOUT_WINDOW = 15 * MINUTE_IN_SECONDS;

    public static function init() {
        add_action( 'wp_login_failed', array( __CLASS__, 'record_failed_login' ) );
        add_action( 'wp_login', array( __CLASS__, 'clear_failed_logins' ), 10, 2 );
        add_filter( 'authenticate', array( __CLASS__, 'rate_limit_login' ), 30, 3 );
    }

    /**
     * Whether brute-force protection should be skipped entirely for this request.
     *
     * We never block REST API, AJAX, Cron, or XML-RPC — the headless frontend
     * depends on REST, and AJAX is used by our own admin.
     */
    private static function should_skip_request() {
        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            return true;
        }
        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
            return true;
        }
        if ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) {
            return true;
        }
        if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
            return true;
        }

        $uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        if ( '' !== $uri && ( false !== strpos( $uri, '/wp-json/' ) || false !== strpos( $uri, 'admin-ajax.php' ) ) ) {
            return true;
        }

        return false;
    }

    /**
     * Whether the given IP is whitelisted (never rate-limited).
     */
    private static function is_whitelisted( $ip ) {
        $raw = (string) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_whitelist', '' );
        if ( '' === $raw ) {
            return false;
        }
        $whitelist = array_filter( array_map( 'trim', explode( ',', $raw ) ) );
        return in_array( $ip, $whitelist, true );
    }

    /**
     * Record a failed login attempt (only fires on actual failures).
     */
    public static function record_failed_login( $username ) {
        if ( self::should_skip_request() ) {
            return;
        }

        $ip = NULLSTATESECURITY_Forensic_Logger::get_client_ip();
        if ( empty( $ip ) || '0.0.0.0' === $ip ) {
            return;
        }
        if ( self::is_whitelisted( $ip ) ) {
            return;
        }

        $key      = 'nullstatesecurity_bf_' . md5( $ip );
        $attempts = (int) get_transient( $key );
        $attempts++;

        set_transient( $key, $attempts, self::LOCKOUT_WINDOW );

        NULLSTATESECURITY_Forensic_Logger::log_event( 'LOGIN_FAILED_ATTEMPT', array(
            'attempted_username' => sanitize_text_field( $username ),
            'total_attempts'     => $attempts,
        ) );
    }

    /**
     * Reset the failed-attempt counter on successful login.
     */
    public static function clear_failed_logins( $user_login, $user ) {
        $ip = NULLSTATESECURITY_Forensic_Logger::get_client_ip();
        if ( empty( $ip ) || '0.0.0.0' === $ip ) {
            return;
        }
        delete_transient( 'nullstatesecurity_bf_' . md5( $ip ) );
    }

    /**
     * Block authentication when the IP has exceeded the failed-attempt threshold.
     */
    public static function rate_limit_login( $user, $username, $password ) {
        if ( self::should_skip_request() ) {
            return $user;
        }

        // Only check if actual credentials were provided (avoid firing on empty auth).
        if ( empty( $username ) || empty( $password ) ) {
            return $user;
        }

        $ip = NULLSTATESECURITY_Forensic_Logger::get_client_ip();
        if ( empty( $ip ) || '0.0.0.0' === $ip ) {
            return $user;
        }

        // Never block private/local IPs.
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
            return $user;
        }

        // Never block whitelisted IPs.
        if ( self::is_whitelisted( $ip ) ) {
            return $user;
        }

        $key      = 'nullstatesecurity_bf_' . md5( $ip );
        $attempts = (int) get_transient( $key );

        if ( $attempts >= self::MAX_ATTEMPTS ) {
            NULLSTATESECURITY_Forensic_Logger::log_event( 'BRUTE_FORCE_LOCKOUT_TRIGGERED', array(
                'attempted_username' => sanitize_text_field( $username ),
                'total_attempts'     => $attempts,
                'ip_blocked'         => $ip,
            ) );

            return new WP_Error(
                'nullstatesecurity_blocked',
                '<strong>ERROR</strong>: Too many failed login attempts. Please try again in 15 minutes.'
            );
        }

        return $user;
    }
}