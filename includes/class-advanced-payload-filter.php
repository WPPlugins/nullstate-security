<?php
/**
 * NullState Security module.
 *
 * @package NullStateSecurity
 * @since   3.4.2
 */
if ( ! defined( 'ABSPATH' ) ) exit;

class NULLSTATESECURITY_Advanced_Payload_Filter {
    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'scan_incoming_data' ), 2 );
    }

    public static function scan_incoming_data() {
        // Signatures found in the recovered attack files
        $signatures = array(
            'hex2bin',
            'base64_decode',
            'str_rot13',
            'passthru',
            'shell_exec',
            'system',
            'Large-Allocation' 
        );

        // FIXED: Only scan GET parameters and the query string.
        // Do NOT scan POST, COOKIE, or REQUEST to avoid blocking legitimate content editing.
        $data_to_scan = array(
            'GET'   => $_GET,
            'QUERY' => isset( $_SERVER['QUERY_STRING'] ) ? sanitize_text_field( wp_unslash( $_SERVER['QUERY_STRING'] ) ) : '',
        );

        // Recursively search for malicious signatures
        array_walk_recursive( $data_to_scan, function( $value, $key ) use ( $signatures ) {
            // Combine key and value to catch payloads split across parameters
            $combined_string = strtolower( $key . $value );
            foreach ( $signatures as $sig ) {
                if ( strpos( $combined_string, strtolower( $sig ) ) !== false ) {
                    status_header( 403 );
                    wp_die( 'Firewall: Malicious payload signature detected in request.', 'NullState Security™', array( 'response' => 403 ) );
                }
            }
        });
    }
}