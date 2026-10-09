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

/**
 * Class NULLSTATESECURITY_JS_Fingerprint_Shield
 *
 * Detects dynamic injections of browser fingerprinting tools and sweeps uploaded JS malware drops.
 */
class NULLSTATESECURITY_JS_Fingerprint_Shield {

    /**
     * High-confidence fingerprinting malware signatures.
     *
     * @var array
     */
    private static $fingerprint_patterns = array(
        'getUnstableCanvasFingerprint',
        'getUnstableAudioFingerprint',
        'getUnstableScreenFrame',
        'murmurX64Hash128',
        'fpjs.dev/pro',
    );

    /**
     * Register hooks.
     */
    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'intercept_fingerprint_payloads' ), 1 );
        
        // FIXED: Removed admin_init automatic sweep (performance killer).
        // The sweep is now triggered manually via admin_post.
        add_action( 'admin_post_nullstatesecurity_sweep_js_drops', array( __CLASS__, 'sweep_js_dropshells' ) );
    }

    /**
     * Intercept request payloads containing raw fingerprinting engine code.
     */
    public static function intercept_fingerprint_payloads() {
        $raw_body = file_get_contents( 'php://input' );

        foreach ( self::$fingerprint_patterns as $pattern ) {
            if ( false !== stripos( $raw_body, $pattern ) ) {
                NULLSTATESECURITY_Forensic_Logger::log_event( 'JS_FINGERPRINT_INJECTION_BLOCKED', array(
                    'pattern_detected' => sanitize_text_field( $pattern ),
                    'user_agent'       => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '',
                ) );

                status_header( 403 );
                wp_die(
                    'Firewall: Browser fingerprinting payload or exfiltration attempt blocked.',
                    'NullState Security™',
                    array( 'response' => 403 )
                );
            }
        }
    }

    /**
     * FIXED: Automated sweep is now protected and must be triggered manually.
     * (Added capability check and nonce verification).
     */
    public static function sweep_js_dropshells() {
        // Ensure only admins can trigger this.
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( 'Unauthorized access.' );
        }
        if ( ! isset( $_REQUEST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'nullstatesecurity_sweep_js_nonce' ) ) {
            wp_die( 'Unauthorized.' );
        }

        $upload_dir = wp_upload_dir();
        $target_dir = $upload_dir['basedir'];

        if ( is_dir( $target_dir ) ) {
            self::scan_and_remove_js_drops( $target_dir );
        }

        // Redirect back to dashboard with a success message.
        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-scan&js_swept=1' ) );
        exit;
    }

    /**
     * Recursively scan directories for obfuscated JS fingerprinting dropshells.
     *
     * @param string $dir Directory path.
     */
    private static function scan_and_remove_js_drops( $dir ) {
        $files = glob( $dir . '/*.js' );
        if ( is_array( $files ) ) {
            foreach ( $files as $file ) {
                if ( ! is_file( $file ) || ! is_readable( $file ) ) {
                    continue;
                }

                $content = file_get_contents( $file );
                if ( false === $content ) {
                    continue;
                }

                $matches = 0;
                foreach ( self::$fingerprint_patterns as $pattern ) {
                    if ( false !== stripos( $content, $pattern ) ) {
                        $matches++;
                    }
                }

                if ( $matches >= 2 || false !== stripos( $content, 'brainbotfilebeatsave.com' ) ) {
                    wp_delete_file( $file );

                    NULLSTATESECURITY_Forensic_Logger::log_event( 'JS_FINGERPRINT_DROPSHELL_REMOVED', array(
                        'file_path' => sanitize_text_field( $file ),
                    ) );
                }
            }
        }

        $subdirs = glob( $dir . '/*', GLOB_ONLYDIR );
        if ( is_array( $subdirs ) ) {
            foreach ( $subdirs as $subdir ) {
                self::scan_and_remove_js_drops( $subdir );
            }
        }
    }
}