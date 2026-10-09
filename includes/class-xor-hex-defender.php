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

class NULLSTATESECURITY_XOR_Hex_Defender {

    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'inspect_xor_hex_payloads' ), 1 );
    }

    /**
     * Intercepts incoming requests containing hex-encoded payloads and bitwise XOR triggers
     */
    public static function inspect_xor_hex_payloads() {
        // Specific check for 'factor' backdoor parameter
        if ( isset( $_POST['factor'] ) || isset( $_GET['factor'] ) ) {
            $payload = isset( $_POST['factor'] ) ? $_POST['factor'] : $_GET['factor'];

            if ( is_string( $payload ) && ( ctype_xdigit( $payload ) || strlen( $payload ) > 100 ) ) {
                NULLSTATESECURITY_Forensic_Logger::log_event( 'XOR_HEX_SHELL_BLOCKED', array(
                    'parameter' => 'factor',
                    'snippet'   => sanitize_text_field( substr( $payload, 0, 100 ) ),
                ) );

                status_header( 403 );
                wp_die(
                    'Firewall: Obfuscated XOR/Hex command payload intercepted.',
                    'NullState Security™',
                    array( 'response' => 403 )
                );
            }
        }

        // Generic inspection for hex unpack + XOR decode + system execution routines
        $request_data = array_merge( $_GET, $_POST, $_COOKIE );
        foreach ( $request_data as $key => $val ) {
            if ( ! is_string( $val ) ) {
                continue;
            }

            $has_hex_unpack = preg_match( '/hex2bin\s*\(/i', $val );
            $has_xor_op     = preg_match( '/\^\s*\d+/i', $val ) || preg_match( '/ord\s*\(/i', $val );
            $has_sys_exec   = preg_match( '/(system|shell_exec|passthru|popen|exec)\s*\(/i', $val );

            if ( ( $has_hex_unpack && $has_xor_op ) || ( $has_xor_op && $has_sys_exec ) ) {
                NULLSTATESECURITY_Forensic_Logger::log_event( 'XOR_OBFUSCATION_ATTACK_BLOCKED', array(
                    'parameter' => sanitize_text_field( $key ),
                    'snippet'   => sanitize_text_field( substr( $val, 0, 150 ) ),
                ) );

                status_header( 403 );
                wp_die(
                    'Firewall: XOR obfuscated payload execution blocked.',
                    'NullState Security™',
                    array( 'response' => 403 )
                );
            }
        }
    }
}