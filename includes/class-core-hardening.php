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

class NULLSTATESECURITY_Core_Hardening {

    public static function init() {
        // Disable XML-RPC (frequent brute force & amplification target)
        add_filter( 'xmlrpc_enabled', '__return_false' );

        // Remove WP Version generator tags (prevents version scanning)
        add_filter( 'the_generator', '__return_empty_string' );

        // Block direct PHP execution inside uploads directory (runtime check)
        add_action( 'init', array( __CLASS__, 'block_uploads_php_execution' ) );

        // FIXED: Removed the .htaccess check from 'init' (performance killer).
        // The .htaccess is now created on plugin activation (see nullstate-security.php)
        // and can be manually redeployed via the "Uploads Shield" button.

        // Hide login errors to prevent username enumeration
        add_filter( 'login_errors', function() {
            return 'Invalid login credentials.';
        });
    }

    /**
     * Intercepts requests to block dynamic PHP execution inside /wp-content/uploads/
     */
    public static function block_uploads_php_execution() {
        $request_uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';

        if ( strpos( $request_uri, '/wp-content/uploads/' ) !== false && preg_match( '/\.php$/i', $request_uri ) ) {
            NULLSTATESECURITY_Forensic_Logger::log_event( 'BLOCKED_UPLOADS_PHP_EXECUTION', array(
                'uri' => $request_uri,
            ));
            
            status_header( 403 );
            wp_die( 'Access Denied: Direct execution of scripts in the uploads directory is disabled.', 'Forbidden', array( 'response' => 403 ) );
        }
    }

    /**
     * Writes an .htaccess protection rule in the uploads directory as secondary defense.
     * (Called on plugin activation and via the "Deploy Shield" button).
     */
    public static function enforce_uploads_htaccess() {
        $upload_dir = wp_upload_dir();
        $htaccess   = trailingslashit( $upload_dir['basedir'] ) . '.htaccess';

        if ( ! file_exists( $htaccess ) ) {
            $rules  = "# NullState Security™ - Block PHP Execution\n";
            $rules .= "<FilesMatch \"\.(php|php5|phtml|phar)$\">\n";
            $rules .= "    Order Deny,Allow\n";
            $rules .= "    Deny from all\n";
            $rules .= "</FilesMatch>\n";
            @file_put_contents( $htaccess, $rules );
        }
    }
}