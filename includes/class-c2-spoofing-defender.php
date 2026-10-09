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
 * Class NULLSTATESECURITY_C2_Spoofing_Defender
 *
 * Intercepts rogue C2 exfiltration attempts and cleans trojanized Cloudflare challenge spoofing templates.
 */
class NULLSTATESECURITY_C2_Spoofing_Defender {

    /**
     * Blacklisted C2 domain endpoints and phishing signatures.
     *
     * @var array
     */
    private static $blacklisted_signatures = array(
        'brainbotfilebeatsave.com',
        'in-page-channel-node-id',
        'in_page_channel_U3zfxC',
        'cdn-cgi/zaraz/s.js?z=',
    );

    /**
     * Output buffer level before this plugin opened its buffer.
     *
     * @var int
     */
    private static $buffer_level = 0;

    /**
     * Register hooks.
     */
    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'intercept_c2_payloads' ), 1 );
        add_action( 'init', array( __CLASS__, 'start_output_buffering' ), 1 );
        
        // FIXED: Removed admin_init automatic filesystem sweep (caused 100% CPU).
        // The sweep is now triggered manually via admin_post.
        add_action( 'admin_post_nullstatesecurity_sweep_c2_templates', array( __CLASS__, 'sweep_trojan_templates' ) );
    }

    /**
     * Intercept incoming HTTP requests carrying rogue C2 parameters or headers.
     */
    public static function intercept_c2_payloads() {
        $request_data = array(
            'uri'     => isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '',
            'get'     => array_map( 'sanitize_text_field', wp_unslash( $_GET ) ),
            'post'    => array_map( 'sanitize_text_field', wp_unslash( $_POST ) ),
            'cookies' => array_map( 'sanitize_text_field', wp_unslash( $_COOKIE ) ),
        );

        $serialized = json_encode( $request_data );

        foreach ( self::$blacklisted_signatures as $signature ) {
            if ( false !== stripos( $serialized, $signature ) ) {
                NULLSTATESECURITY_Forensic_Logger::log_event( 'C2_SPOOFING_INJECTION_BLOCKED', array(
                    'matched_signature' => sanitize_text_field( $signature ),
                    'request_uri'       => sanitize_text_field( $request_data['uri'] ),
                ) );

                status_header( 403 );
                wp_die(
                    'Firewall: Malicious C2 payload or Cloudflare spoofing attempt blocked.',
                    'NullState Security™',
                    array( 'response' => 403 )
                );
            }
        }
    }

    /**
     * Initiate output buffering to sanitize rendered pages from rogue preconnects.
     *
     * The buffer is opened on front-end requests only and is explicitly
     * flushed on shutdown so no buffer is ever left open.
     */
    public static function start_output_buffering() {
        if ( ! is_admin() ) {
            self::$buffer_level = ob_get_level();
            ob_start( array( __CLASS__, 'sanitize_rendered_output' ) );
            add_action( 'shutdown', array( __CLASS__, 'flush_output_buffers' ), 999 );
        }
    }

    /**
     * Explicitly close and flush the output buffer on shutdown.
     */
    public static function flush_output_buffers() {
        while ( ob_get_level() > self::$buffer_level ) {
            ob_end_flush();
        }
    }

    /**
     * Buffer callback to strip injected C2 connections before HTML reaches the browser.
     *
     * @param string $buffer Rendered HTML stream.
     * @return string Sanitized HTML stream.
     */
    public static function sanitize_rendered_output( $buffer ) {
        foreach ( self::$blacklisted_signatures as $signature ) {
            if ( false !== stripos( $buffer, $signature ) ) {
                NULLSTATESECURITY_Forensic_Logger::log_event( 'C2_SPOOFING_OUTPUT_SCRUBBED', array(
                    'matched_signature' => sanitize_text_field( $signature ),
                ) );

                $buffer = preg_replace( '/<script[^>]*' . preg_quote( $signature, '/' ) . '[^>]*>.*?<\/script>/is', '', $buffer );
                $buffer = preg_replace( '/<link[^>]*' . preg_quote( $signature, '/' ) . '[^>]*>/is', '', $buffer );
            }
        }

        return $buffer;
    }

    /**
     * FIXED: Automated filesystem sweep is now protected and must be triggered manually.
     * (Added capability check to prevent unauthorized execution).
     */
    public static function sweep_trojan_templates() {
        global $wp_filesystem;
        if ( ! function_exists( 'WP_Filesystem' ) ) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        WP_Filesystem();

        // Require an administrator session with a valid nonce before any
        // filesystem write or delete operation is allowed.
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( 'Unauthorized access.' );
        }
        if ( ! isset( $_REQUEST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'nullstatesecurity_sweep_c2_nonce' ) ) {
            wp_die( 'Unauthorized.' );
        }

        $scan_directories = array(
            get_theme_root(),
            WP_PLUGIN_DIR,
            wp_upload_dir()['basedir'],
        );

        foreach ( $scan_directories as $dir ) {
            if ( is_dir( $dir ) ) {
                self::scan_and_clean_directory( $dir );
            }
        }

        // Redirect back to dashboard with a success message.
        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-scan&c2_swept=1' ) );
        exit;
    }

    /**
     * Recursively scan files and remove malicious C2 injections or fake challenge drops.
     *
     * @param string $dir Target directory.
     */
    private static function scan_and_clean_directory( $dir ) {
        global $wp_filesystem;

        $files = glob( $dir . '/*.{php,html,htm}', GLOB_BRACE );
        if ( is_array( $files ) ) {
            foreach ( $files as $file ) {
                if ( ! is_file( $file ) || ! is_readable( $file ) ) {
                    continue;
                }

                // Skip symlinks to prevent writing outside the intended scan tree.
                if ( is_link( $file ) ) {
                    continue;
                }

                // Also check the real path is inside the expected directory.
                // A trailing slash is required so that "/uploads/" doesn't match "/uploads-hacked/".
                $real_file = realpath( $file );
                $real_dir  = realpath( $dir );
                if ( false === $real_file || false === $real_dir ) {
                    continue;
                }
                if ( 0 !== strpos( $real_file, trailingslashit( $real_dir ) ) ) {
                    continue;
                }

                $content = $wp_filesystem->get_contents( $file );
                if ( false === $content ) {
                    continue;
                }

                foreach ( self::$blacklisted_signatures as $signature ) {
                    if ( false !== stripos( $content, $signature ) ) {
                        if ( false !== stripos( $file, '/uploads/' ) ) {
                            wp_delete_file( $file );
                            NULLSTATESECURITY_Forensic_Logger::log_event( 'C2_SPOOFING_TROJAN_UNLINKED', array(
                                'file_path' => sanitize_text_field( $file ),
                            ) );
                        } else {
                            $cleaned = preg_replace( '/<script[^>]*' . preg_quote( $signature, '/' ) . '[^>]*>.*?<\/script>/is', '', $content );
                            $cleaned = str_replace( $signature, 'blocked_by_nss', $cleaned );
                            $wp_filesystem->put_contents( $file, $cleaned, FS_CHMOD_FILE );

                            NULLSTATESECURITY_Forensic_Logger::log_event( 'C2_SPOOFING_TEMPLATE_CLEANED', array(
                                'file_path' => sanitize_text_field( $file ),
                            ) );
                        }
                        break;
                    }
                }
            }
        }

        $subdirs = glob( $dir . '/*', GLOB_ONLYDIR );
        if ( is_array( $subdirs ) ) {
            foreach ( $subdirs as $subdir ) {
                if ( is_link( $subdir ) ) {
                    continue;
                }
                self::scan_and_clean_directory( $subdir );
            }
        }
    }
}