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

class NULLSTATESECURITY_Remote_Payload_Interceptor {

    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'intercept_rfi_eval' ), 1 );
        
        // FIXED: Removed admin_init automatic sweep (performance killer).
        // The sweep is now triggered manually via admin_post.
        add_action( 'admin_post_nullstatesecurity_sweep_dependencies', array( __CLASS__, 'sweep_trojaned_dependencies' ) );
    }

    /**
     * Blocks requests attempting to fetch external TXT files for evaluation
     */
    public static function intercept_rfi_eval() {
        $uri   = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        $query = isset( $_SERVER['QUERY_STRING'] ) ? sanitize_text_field( wp_unslash( $_SERVER['QUERY_STRING'] ) ) : '';
        $post_data = file_get_contents( 'php://input' );

        // Match patterns pulling remote text files and routing them to eval/assert
        $rfi_pattern = '/(https?:\/\/[^\s\'"]+\.txt)[\s\S]{0,100}?(eval|assert)\s*\(/i';
        
        if ( preg_match( $rfi_pattern, $uri . $query . $post_data ) ) {
            NULLSTATESECURITY_Forensic_Logger::log_event( 'RFI_EVAL_PAYLOAD_BLOCKED', array(
                'uri' => sanitize_text_field( $uri ),
            ) );

            status_header( 403 );
            wp_die(
                'Firewall: Remote File Inclusion (RFI) to execution chain blocked.',
                'NullState Security™',
                array( 'response' => 403 )
            );
        }
    }

    /**
     * FIXED: Sweep is now protected and must be triggered manually.
     */
    public static function sweep_trojaned_dependencies() {
        // Security checks
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( 'Unauthorized access.' );
        }
        if ( ! isset( $_REQUEST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'nullstatesecurity_sweep_dep_nonce' ) ) {
            wp_die( 'Unauthorized.' );
        }

        // Target known malware masking as Wordfence/Paragonie crypto files
        $target_malware = WP_PLUGIN_DIR . '/wordfence/crypto/vendor/paragonie/sodium_compat/namespaced/Core/Curve25519/Ge/phpunsharpmask.php';
        
        if ( file_exists( $target_malware ) ) {
            wp_delete_file( $target_malware );
            
            NULLSTATESECURITY_Forensic_Logger::log_event( 'TROJANED_DEPENDENCY_REMOVED', array(
                'file_path' => sanitize_text_field( $target_malware ),
            ) );
        }

        // Redirect back to dashboard with a success message.
        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-scan&dep_swept=1' ) );
        exit;
    }
}