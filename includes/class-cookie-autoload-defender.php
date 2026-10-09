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

class NULLSTATESECURITY_Cookie_Autoload_Defender {

    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'inspect_cookie_arrays' ), 1 );
    }

    /**
     * Intercepts math-obfuscated numeric cookie keys carrying ROT13/Base64 execution chains
     */
    public static function inspect_cookie_arrays() {
        if ( empty( $_COOKIE ) ) {
            return;
        }

        $numeric_keys = 0;
        $suspicious_payload = false;

        foreach ( $_COOKIE as $key => $value ) {
            // Attackers often use math (e.g., 80-76) resulting in small numeric integer keys
            if ( is_numeric( $key ) && (int) $key >= 0 && (int) $key <= 10 ) {
                $numeric_keys++;
                
                // Check if the cookie value resembles a base64/rot13 payload block
                if ( is_string( $value ) && preg_match( '/^[a-zA-Z0-9\/\+]{20,}={0,2}$/', $value ) ) {
                    $suspicious_payload = true;
                }
            }
        }

        // If multiple numeric cookies exist and contain encoded blobs, trigger block
        if ( $numeric_keys >= 3 && $suspicious_payload ) {
            NULLSTATESECURITY_Forensic_Logger::log_event( 'COOKIE_AUTOLOAD_OBFUSCATION_BLOCKED', array(
                'cookie_keys' => implode( ',', array_map( 'sanitize_text_field', array_keys( $_COOKIE ) ) ),
            ) );

            status_header( 403 );
            wp_die(
                'Firewall: Obfuscated cookie-based execution chain intercepted.',
                'NullState Security™',
                array( 'response' => 403 )
            );
        }
    }
}