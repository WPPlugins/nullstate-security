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

class NULLSTATESECURITY_Temp_Directory_Lockdown {

    public static function init() {
        add_action( 'plugins_loaded', array( __CLASS__, 'intercept_xor_hex_parameters' ), 1 );
        
        // FIXED: COMPLETELY REMOVED the 'init' hook for sweep_temp_dropshells.
        // This sweep is now only triggered manually via the "Aggressive Purge" button
        // in the admin dashboard (which calls NULLSTATESECURITY_Temp_Purge::execute_purge()).
        // No need for a separate admin_post here as it's already handled.
    }

    /**
     * Blocks specific parameters known to carry XOR-Hex payloads
     */
    public static function intercept_xor_hex_parameters() {
        $targets = array( 'dat', 'sym' );
        
        foreach ( $targets as $param ) {
            if ( isset( $_REQUEST[ $param ] ) && is_string( $_REQUEST[ $param ] ) ) {
                $payload = sanitize_text_field( wp_unslash( $_REQUEST[ $param ] ) );
                
                // Check if the payload is a continuous hex string intended for hex2bin
                if ( ctype_xdigit( $payload ) && strlen( $payload ) > 50 ) {
                    NULLSTATESECURITY_Forensic_Logger::log_event( 'XOR_HEX_PARAMETER_BLOCKED', array(
                        'parameter' => sanitize_text_field( $param ),
                        'snippet'   => substr( $payload, 0, 100 ),
                    ) );

                    status_header( 403 );
                    wp_die(
                        'Firewall: Malicious Hex-encoded parameter blocked.',
                        'NullState Security™',
                        array( 'response' => 403 )
                    );
                }
            }
        }
    }

    /**
     * Actively sweeps temporary server directories for known malicious artifacts.
     * (Only called manually via the Aggressive Purge button).
     */
    public static function sweep_temp_dropshells() {
        $temp_dirs = array(
            sys_get_temp_dir(),
            '/tmp',
            '/var/tmp',
            '/dev/shm'
        );

        foreach ( $temp_dirs as $dir ) {
            if ( ! is_dir( $dir ) || ! is_readable( $dir ) ) {
                continue;
            }

            // Target the specific '.symbol' artifact and generalized temp shells
            $suspicious_files = glob( $dir . '/{.symbol,*.6d73527a*}', GLOB_BRACE );
            
            if ( ! empty( $suspicious_files ) ) {
                foreach ( $suspicious_files as $file ) {
                    if ( is_file( $file ) ) {
                        wp_delete_file( $file );
                        NULLSTATESECURITY_Forensic_Logger::log_event( 'TEMP_DROPSHELL_DESTROYED', array(
                            'file_path' => sanitize_text_field( $file ),
                        ) );
                    }
                }
            }
        }
    }
}