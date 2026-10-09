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

class NULLSTATESECURITY_Forensic_Logger {

    private static $log_dir;

    public static function init() {
        self::$log_dir = NULLSTATESECURITY_STORAGE_DIR . 'forensics/';

        // Ensure forensic log directory exists and is protected
        if ( ! file_exists( self::$log_dir ) ) {
            wp_mkdir_p( self::$log_dir );
            file_put_contents( self::$log_dir . '.htaccess', 'Deny from all' );
            file_put_contents( self::$log_dir . 'index.php', '<?php // Silence' );
        }
    }

    /**
     * Check if an IP address is private/local (should not be logged).
     *
     * @param string $ip
     * @return bool
     */
    private static function is_private_ip( $ip ) {
        if ( empty( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return true; // Treat invalid IPs as private to avoid logging garbage
        }

        // IPv4 private ranges
        if ( strpos( $ip, ':' ) === false ) {
            $long = ip2long( $ip );
            if ( $long === false ) {
                return true;
            }

            // 10.0.0.0/8
            if ( ( $long & 0xFF000000 ) == 0x0A000000 ) {
                return true;
            }
            // 172.16.0.0/12
            if ( ( $long & 0xFFF00000 ) == 0xAC100000 ) {
                return true;
            }
            // 192.168.0.0/16
            if ( ( $long & 0xFFFF0000 ) == 0xC0A80000 ) {
                return true;
            }
            // 127.0.0.0/8 (localhost)
            if ( ( $long & 0xFF000000 ) == 0x7F000000 ) {
                return true;
            }

            return false;
        }

        // IPv6 private ranges (simplified but effective)
        // ::1 (localhost)
        if ( $ip === '::1' ) {
            return true;
        }
        // fc00::/7 (Unique Local Unicast) and fe80::/10 (Link-Local)
        if ( strpos( $ip, 'fc' ) === 0 || strpos( $ip, 'fd' ) === 0 || strpos( $ip, 'fe80' ) === 0 ) {
            return true;
        }

        return false;
    }

    /**
     * Log security events with full context for law enforcement/forensics.
     * Automatically ignores requests coming from private/local IP addresses.
     */
    public static function log_event( $event_type, $details = array() ) {
        if ( ! self::$log_dir ) {
            self::init();
        }

        $ip = self::get_client_ip();

        // Skip logging entirely if the IP is from a private/local range.
        if ( self::is_private_ip( $ip ) ) {
            return;
        }

        $user_agent  = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : 'UNKNOWN';
        $request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : 'UNKNOWN';
        $http_method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET';

        $entry = array(
            'timestamp'   => current_time( 'mysql', true ), // UTC timestamp
            'ip'          => $ip,
            'method'      => $http_method,
            'event_type'  => $event_type,
            'request_uri' => $request_uri,
            'user_agent'  => $user_agent,
            'details'     => $details,
        );

        $log_file = self::$log_dir . 'forensics-' . gmdate( 'Y-m-d' ) . '.json';
        file_put_contents( $log_file, json_encode( $entry ) . PHP_EOL, FILE_APPEND | LOCK_EX );
    }

    /**
     * FIXED: Prevents IP spoofing via X-Forwarded-For.
     * Strictly uses REMOTE_ADDR unless trusted proxies are explicitly defined.
     */
    public static function get_client_ip() {
        // Default to the direct remote address (most reliable)
        $ip = '0.0.0.0';
        if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
            $ip = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
        }
    
        // Allow override ONLY for trusted proxies (e.g., Cloudflare, your load balancer)
        $trusted_proxies = apply_filters( 'nullstatesecurity_trusted_proxies', array() );
    
        if ( ! empty( $trusted_proxies ) && in_array( $ip, $trusted_proxies, true ) ) {
            $forwarded_headers = array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR' );
            foreach ( $forwarded_headers as $header ) {
                if ( isset( $_SERVER[ $header ] ) && ! empty( $_SERVER[ $header ] ) ) {
                    $raw = sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) );
                    $ips = explode( ',', $raw );
                    return trim( $ips[0] );
                }
            }
        }
    
        return $ip;
    }
}
