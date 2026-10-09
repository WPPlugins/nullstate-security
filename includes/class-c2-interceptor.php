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

class NULLSTATESECURITY_C2_Interceptor {

    public static function init() {
        self::inspect();
    }

    private static function inspect() {
        $uri       = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        $query_str = isset( $_SERVER['QUERY_STRING'] ) ? sanitize_text_field( wp_unslash( $_SERVER['QUERY_STRING'] ) ) : '';

        // FIXED: Do not block legitimate admin-ajax or admin-post requests.
        // Filename-only checks so subdirectory installs (/wordpress/wp-admin/) match too.
        $is_ajax_or_post = ( strpos( $uri, 'admin-ajax.php' ) !== false || 
                             strpos( $uri, 'admin-post.php' ) !== false );

        // Check for backdoor C2 action commands (e.g., ?ac=unlock, ?ac=clear_index-code)
        $is_c2_action = (bool) preg_match( '/[\?&]ac=/i', $uri );

        // Check for 32-character hex backdoor authorization tokens (e.g., &t=1f4b92b5...)
        $has_backdoor_token = (bool) preg_match( '/[\?&]t=[a-f0-9]{32}/i', $uri );

        // Only block if it matches AND it's not a legitimate WordPress AJAX endpoint.
        if ( ( $is_c2_action || $has_backdoor_token ) && ! $is_ajax_or_post ) {
            
            NULLSTATESECURITY_Forensic_Logger::log_event( 'C2_BACKDOOR_REQUEST_BLOCKED', array(
                'detected_c2_action' => $is_c2_action,
                'detected_md5_token' => $has_backdoor_token,
                'query_string'       => $query_str
            ));

            status_header( 403 );
            wp_die( 'Security Block: Command and Control signature detected.', 'Forbidden', array( 'response' => 403 ) );
        }
    }
}