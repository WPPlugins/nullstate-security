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

class NULLSTATESECURITY_Rogue_Script_Blocker {

    public static function init() {
        self::inspect();
    }

    private static function inspect() {
        $uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';

        // Detect direct access attempts to known rogue/backdoor webroot scripts
        $rogue_script_pattern = '/^\/+?(admin|radio|webadmin|lock360|2index)\.php/i';

        if ( preg_match( $rogue_script_pattern, $uri ) ) {
            
            NULLSTATESECURITY_Forensic_Logger::log_event( 'ROGUE_SCRIPT_ACCESS_BLOCKED', array(
                'targeted_script' => $uri,
            ));

            status_header( 403 );
            wp_die( 'Security Block: Access to target script is forbidden.', 'Forbidden', array( 'response' => 403 ) );
        }
    }
}