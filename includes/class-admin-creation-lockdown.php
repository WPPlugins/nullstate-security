<?php
/**
 * NullState Security module.
 *
 * @package NullStateSecurity
 * @since   3.4.2
 */
if ( ! defined( 'ABSPATH' ) ) exit;

class NULLSTATESECURITY_Admin_Creation_Lockdown {
    public static function init() {
        // Block WP-level unauthorized creation
        add_action( 'user_register', array( __CLASS__, 'prevent_rogue_admin_creation' ), 10, 1 );
        
        // FIXED: Removed auto-sweep from 'init' (performance killer).
        // The sweep is now triggered manually via admin_post.
        add_action( 'admin_post_nullstatesecurity_sweep_db_ghosts', array( __CLASS__, 'sweep_database_for_ghosts' ) );
    }

    public static function prevent_rogue_admin_creation( $user_id ) {
        $user = get_userdata( $user_id );
        
        if ( in_array( 'administrator', (array) $user->roles ) ) {
            // If the person creating the user is not an existing logged-in admin
            if ( ! is_user_logged_in() || ! current_user_can( 'create_users' ) ) {
                require_once( ABSPATH . 'wp-admin/includes/user.php' );
                wp_delete_user( $user_id );
                wp_die( 'Firewall: Unauthorized administrator creation blocked.', 'NullState Security™' );
            }
        }
    }

    /**
     * FIXED: Nop triggered manually via admin_post. Added capability & nonce checks.
     */
    public static function sweep_database_for_ghosts() {
        // Security checks
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( 'Unauthorized access.' );
        }
        if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['_wpnonce'] ) ), 'nullstatesecurity_sweep_db_nonce' ) ) {
            wp_die( 'Nonce verification failed.' );
        }

        // Known attacker usernames and emails from your logs
        $rogue_identifiers = array(
            'root', 
            'AdolfHitler88.3123',
            'livewire31@proton.me',
            'admin@wordpress.com'
        );

        foreach ( $rogue_identifiers as $identifier ) {
            // Check by username
            $user = get_user_by( 'login', $identifier );
            if ( ! $user ) {
                // Check by email if username wasn't found
                $user = get_user_by( 'email', $identifier );
            }

            if ( $user ) {
                require_once( ABSPATH . 'wp-admin/includes/user.php' );
                wp_delete_user( $user->ID );
                NULLSTATESECURITY_Forensic_Logger::log_event( 'DB_GHOST_USER_DELETED', array(
                    'identifier' => sanitize_text_field( $identifier ),
                ) );
            }
        }

        // Redirect back to dashboard with a success message.
        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-scan&db_swept=1' ) );
        exit;
    }
}