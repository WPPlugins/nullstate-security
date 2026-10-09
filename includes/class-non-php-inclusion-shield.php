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

class NULLSTATESECURITY_Non_PHP_Inclusion_Shield {

    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'intercept_non_php_inclusions' ), 1 );

        // FIXED: Removed admin_init automatic sweep (performance killer).
        // The sweep is now triggered manually via admin_post.
        add_action( 'admin_post_nullstatesecurity_sweep_trojan_css', array( __CLASS__, 'sanitize_trojaned_assets' ) );
    }

    /**
     * Blocks execution requests attempting to include non-PHP asset paths
     */
    public static function intercept_non_php_inclusions() {
        $uri   = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        $query = isset( $_SERVER['QUERY_STRING'] ) ? sanitize_text_field( wp_unslash( $_SERVER['QUERY_STRING'] ) ) : '';

        $suspicious_exts = 'css|ico|jpg|jpeg|png|gif|svg|txt|woff|woff2|ttf|eot|pdf|json|xml';
        $pattern         = '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"][^\'"]+\.(' . $suspicious_exts . ')[\'"]/i';

        if ( preg_match( $pattern, $uri . ' ' . $query ) ) {
            NULLSTATESECURITY_Forensic_Logger::log_event( 'NON_PHP_INCLUSION_BLOCKED', array(
                'uri'   => $uri,
                'query' => $query,
            ) );

            status_header( 403 );
            wp_die(
                'Firewall: Inclusion of trojanized non-executable asset blocked.',
                'NullState Security',
                array( 'response' => 403 )
            );
        }
    }

    /**
     * FIXED: Sweeps plugin asset paths and strips executable PHP embedded in non-PHP files.
     * Now uses a recursive iterator to find ALL CSS files, and must be triggered manually.
     */
    public static function sanitize_trojaned_assets() {
        global $wp_filesystem;
        if ( ! function_exists( 'WP_Filesystem' ) ) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        WP_Filesystem();
        // Security checks
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( 'Unauthorized access.' );
        }
        if ( ! isset( $_REQUEST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'nullstatesecurity_sweep_css_nonce' ) ) {
            wp_die( 'Unauthorized.' );
        }

        $target_dirs = array(
            WP_PLUGIN_DIR,
            get_theme_root(),
        );

        foreach ( $target_dirs as $dir ) {
            if ( ! is_dir( $dir ) ) {
                continue;
            }

            // FIXED: Use RecursiveIteratorIterator to find ALL .css files, not just 3 levels deep.
            try {
                $iterator = new RecursiveIteratorIterator(
                    new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS )
                );
                $css_files = new RegexIterator( $iterator, '/^.+\.css$/i', RecursiveRegexIterator::GET_MATCH );
            } catch ( Exception $e ) {
                continue; // Skip if directory cannot be read
            }

            $count = 0;
            foreach ( $css_files as $file_info ) {
                $file = $file_info[0];
                // Skip symlinks.
                if ( is_link( $file ) ) {
                    continue;
                }
                if ( $count >= 50 ) break; // Limit to 50 files per run to avoid timeouts
                if ( ! $wp_filesystem->exists( $file ) || ! $wp_filesystem->is_writable( $file ) ) {
                    continue;
                }

                $header_sample = substr( (string) $wp_filesystem->get_contents( $file ), 0, 2048 );
                if ( strpos( $header_sample, '<?php' ) !== false ) {
                    $full_content = $wp_filesystem->get_contents( $file );
                    $cleaned      = preg_replace( '/<\?php[\s\S]*?\?>/i', '/* PHISH/MALWARE REMOVED */', $full_content );
                    $wp_filesystem->put_contents( $file, $cleaned, FS_CHMOD_FILE );

                    NULLSTATESECURITY_Forensic_Logger::log_event( 'TROJAN_CSS_ASSET_CLEANED', array(
                        'file' => sanitize_text_field( $file ),
                    ) );
                    $count++;
                }
            }
        }

        // Redirect back to dashboard with a success message.
        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-scan&css_swept=1' ) );
        exit;
    }
}
