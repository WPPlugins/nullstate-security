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

class NULLSTATESECURITY_Lockdown_Manager {

    public static function init() {
        add_action( 'admin_post_nullstatesecurity_toggle_lockdown', array( __CLASS__, 'handle_toggle' ) );

        if ( get_option( 'nullstatesecurity_emergency_lockdown' ) === 'yes' ) {
            add_filter( 'xmlrpc_enabled', '__return_false' );
            add_filter( 'rest_authentication_errors', array( __CLASS__, 'restrict_rest_api' ) );
            add_filter( 'authenticate', array( __CLASS__, 'block_non_admin_logins' ), 30, 3 );
        }
    }

    public static function restrict_rest_api( $result ) {
        if ( ! empty( $result ) ) return $result;
        if ( ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
            return new WP_Error( 'nullstatesecurity_lockdown', 'Emergency Lockdown Active: REST API disabled.', array( 'status' => 401 ) );
        }
        return $result;
    }

    public static function block_non_admin_logins( $user, $username, $password ) {
        if ( $user instanceof WP_User && ! in_array( 'administrator', (array) $user->roles ) ) {
            return new WP_Error( 'nullstatesecurity_lockdown', 'Emergency Lockdown Active: Non-admin logins are temporarily disabled.' );
        }
        return $user;
    }

    public static function handle_toggle() {
        if ( ! current_user_can( 'manage_options' ) || ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['_wpnonce'] ) ), 'nullstatesecurity_lockdown_nonce' ) ) {
            wp_die( 'Unauthorized access.' );
        }

        $current = get_option( 'nullstatesecurity_emergency_lockdown', 'no' );
        update_option( 'nullstatesecurity_emergency_lockdown', $current === 'yes' ? 'no' : 'yes' );

        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-dashboard&locked=' . ( $current === 'yes' ? '0' : '1' ) ) );
        exit;
    }

    // Add this to your Tailwind admin page HTML
    public static function render_ui_card() {
        $is_locked = get_option( 'nullstatesecurity_emergency_lockdown', 'no' ) === 'yes';
        $status_color = $is_locked ? 'bg-red-600' : 'bg-green-600';
        $btn_text = $is_locked ? 'Disable Lockdown' : 'Enable Emergency Lockdown';

        echo '<div class="p-6 bg-white rounded-lg shadow-md border-l-4 border-gray-800">';
        echo '<h3 class="text-lg font-bold text-gray-900 mb-2">Emergency Lockdown</h3>';
        echo '<p class="text-sm text-gray-600 mb-4">Instantly blocks XML-RPC, public REST API, and non-admin logins during an active attack.</p>';
        echo '<form action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" method="post">';
        echo '<input type="hidden" name="action" value="nullstatesecurity_toggle_lockdown">';
        wp_nonce_field( 'nullstatesecurity_lockdown_nonce' );
        echo '<button type="submit" class="px-4 py-2 text-white rounded shadow-xs ' . esc_attr( $status_color ) . ' hover:opacity-80 transition">' . esc_html( $btn_text ) . '</button>';
        echo '</form>';
        echo '</div>';
    }
}
