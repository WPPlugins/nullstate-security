<?php
/**
 * NullState Security module.
 *
 * @package NullStateSecurity
 * @since   3.4.2
 */
if ( ! defined( 'ABSPATH' ) ) exit;

class NULLSTATESECURITY_User_Agent_Bouncer {
    public static function init() {
        // Hook in extremely early
        add_action( 'plugins_loaded', array( __CLASS__, 'block_bad_bots' ), 1 );
    }

    public static function block_bad_bots() {
        $user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
        
        // List of known malicious or aggressive scanners
        $blocked_agents = array(
            'Assetnote',
            'Nuclei',
            'Zgrab',
            'python-requests',
            'Go-http-client',
            'DirBuster',
            'sqlmap'
        );

        // FIXED: Added a filter to allow customization (e.g., remove 'python-requests' for legit APIs).
        $blocked_agents = apply_filters( 'nullstatesecurity_blocked_user_agents', $blocked_agents );

        foreach ( $blocked_agents as $bot ) {
            if ( stripos( $user_agent, $bot ) !== false ) {
                self::log_and_kill( 'Blocked Scanner Bot: ' . $bot, $user_agent );
            }
        }
    }

    private static function log_and_kill( $event, $details ) {
        status_header( 403 );
        wp_die( 'Firewall: Access Denied. Malicious scanner detected.', 'NullState Security™', array( 'response' => 403 ) );
    }
}