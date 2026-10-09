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

class NULLSTATESECURITY_Header_Eval_Shield {

    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'inspect_request_headers' ), 1 );
    }

    /**
     * Intercepts incoming HTTP request headers carrying PHP tags or execution payloads
     */
    public static function inspect_request_headers() {
        $headers = function_exists( 'getallheaders' ) ? getallheaders() : array();

        // Standardize header inspection across Apache/Nginx environments
        foreach ( $_SERVER as $key => $value ) {
            if ( strpos( $key, 'HTTP_' ) === 0 ) {
                $header_name             = strtolower( str_replace( '_', '-', substr( $key, 5 ) ) );
                $headers[ $header_name ] = $value;
            }
        }

        // FIXED: Removed 'authorization' to prevent blocking legitimate API keys/Bearer tokens.
        $target_headers = array(
            'sec-websocket-accept',
            'x-dns-prefetch-control',
            'if-unmodified-since'
        );

        foreach ( $headers as $name => $value ) {
            $lower_name = strtolower( $name );

            if ( in_array( $lower_name, $target_headers, true ) ) {
                // Intercept header payloads carrying PHP execution primitives
                if ( preg_match( '/(<\?php|eval\s*\(|base64_decode|passthru|shell_exec|system|assert)/i', $value ) ) {
                    NULLSTATESECURITY_Forensic_Logger::log_event( 'HEADER_EVAL_ATTACK_BLOCKED', array(
                        'header_name'  => sanitize_text_field( $name ),
                        'header_value' => sanitize_text_field( substr( $value, 0, 200 ) ),
                    ) );

                    status_header( 403 );
                    wp_die(
                        'Firewall: Malicious PHP evaluation detected in HTTP request header.',
                        'NullState Security™',
                        array( 'response' => 403 )
                    );
                }
            }
        }
    }
}