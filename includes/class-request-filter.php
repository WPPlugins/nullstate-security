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

class NULLSTATESECURITY_Request_Filter {

    public static function init() {
        self::inspect_request();
    }

    /**
     * FIXED: Recursive URL decoding (max 5 loops) to catch double-encoded attacks.
     */
    private static function decode_recursive( $string, $max_depth = 5 ) {
        $decoded = $string;
        $i = 0;
        while ( $i < $max_depth ) {
            $new = urldecode( $decoded );
            if ( $new === $decoded ) {
                break;
            }
            $decoded = $new;
            $i++;
        }
        return $decoded;
    }

    private static function inspect_request() {
        $raw_uri   = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        $query_str = isset( $_SERVER['QUERY_STRING'] ) ? sanitize_text_field( wp_unslash( $_SERVER['QUERY_STRING'] ) ) : '';

        // Apply recursive decoding to defeat double-encoding evasion
        $decoded_uri   = self::decode_recursive( $raw_uri );
        $decoded_query = self::decode_recursive( $query_str );

        // Suspicious patterns: Traversal, Code Execution, SQLi, XSS, and Directory Pollution
        $bad_patterns = array(
            '/\.\.\//',                        // Directory traversal (../)
            '/\.\.\\\\/',                      // Windows directory traversal (..\)
            '/eval\(/i',                       // Inline PHP execution
            '/base64_decode\(/i',              // Common obfuscated payload trigger
            '/<script.*?>/i',                  // Basic XSS vectors in query
            '/UNION\s+SELECT/i',               // Basic SQL Injection vectors
            '/__(bedaff|[a-f0-9]{5,})/i',      // Polluted double-underscore path signature
        );

        foreach ( $bad_patterns as $pattern ) {
            if ( preg_match( $pattern, $decoded_uri ) || preg_match( $pattern, $decoded_query ) ) {
                
                NULLSTATESECURITY_Forensic_Logger::log_event( 'MALICIOUS_REQUEST_BLOCKED', array(
                    'matched_pattern' => $pattern,
                    'query_string'    => $query_str
                ));

                status_header( 403 );
                wp_die( 'Security Block: Request contains prohibited characters or signatures.', 'Forbidden', array( 'response' => 403 ) );
            }
        }
    }
}