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

class NULLSTATESECURITY_Dynamic_Header_RCE_Shield {

    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'inspect_exotic_headers' ), 1 );
    }

    /**
     * Blocks execution if specific exotic headers are utilized for payload smuggling
     */
    public static function inspect_exotic_headers() {
        $headers = function_exists( 'getallheaders' ) ? getallheaders() : array();

        // Normalize headers
        foreach ( $_SERVER as $key => $value ) {
            if ( strpos( $key, 'HTTP_' ) === 0 ) {
                $header_name             = strtolower( str_replace( '_', '-', substr( $key, 5 ) ) );
                $headers[ $header_name ] = $value;
            }
        }

        // FIXED: Removed 'authorization' from this list to avoid breaking API authentication.
        $suspicious_headers = array(
            'server-timing',
            'large-allocation',
            'clear-site-data'
        );

        foreach ( $headers as $name => $value ) {
            $lower_name = strtolower( $name );

            if ( in_array( $lower_name, $suspicious_headers, true ) ) {
                // Look for base64 strings, function names, or raw PHP tags smuggled in these specific headers
                if ( preg_match( '/(<\?php|base64_decode|system|eval|assert|create_function|file_put_contents)/i', $value ) ) {
                    NULLSTATESECURITY_Forensic_Logger::log_event( 'DYNAMIC_HEADER_RCE_BLOCKED', array(
                        'header_name'  => sanitize_text_field( $name ),
                        'header_value' => sanitize_text_field( substr( $value, 0, 200 ) ),
                    ) );

                    status_header( 403 );
                    wp_die(
                        'Firewall: Malicious payload detected in exotic HTTP header.',
                        'NullState Security™',
                        array( 'response' => 403 )
                    );
                }
            }
        }
    }
}