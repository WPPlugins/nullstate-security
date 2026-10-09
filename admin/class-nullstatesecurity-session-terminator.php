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

class NULLSTATESECURITY_Session_Terminator {

    public static function init() {
        add_action( 'admin_post_nullstatesecurity_terminate_sessions', array( __CLASS__, 'terminate_all_others' ) );
    }

    public static function terminate_all_others() {
        if ( ! current_user_can( 'manage_options' ) || ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['_wpnonce'] ) ), 'nullstatesecurity_session_nonce' ) ) {
            wp_die( 'Unauthorized access.' );
        }

        $current_user_id = get_current_user_id();
        $users = get_users( array( 'fields' => 'ID' ) );

        foreach ( $users as $user_id ) {
            $session_manager = WP_Session_Tokens::get_instance( $user_id );
            if ( $user_id === $current_user_id ) {
                // Destroy all sessions for current user EXCEPT the current one
                $session_manager->destroy_others( wp_get_session_token() );
            } else {
                // Destroy ALL sessions for other users
                $session_manager->destroy_all();
            }
        }

        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-dashboard&sessions_killed=1' ) );
        exit;
    }

    public static function render_ui_card() {
        echo '<div class="p-6 bg-white rounded-lg shadow-md border-l-4 border-purple-600">';
        echo '<h3 class="text-lg font-bold text-gray-900 mb-2">Rogue Session Terminator</h3>';
        echo '<p class="text-sm text-gray-600 mb-4">Instantly invalidates all authentication cookies and forces logouts for every user except you.</p>';
        echo '<form action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" method="post" onsubmit="return confirm(\'Log out all other users?\');">';
        echo '<input type="hidden" name="action" value="nullstatesecurity_terminate_sessions">';
        wp_nonce_field( 'nullstatesecurity_session_nonce' );
        echo '<button type="submit" class="px-4 py-2 bg-purple-600 text-white rounded shadow-xs hover:bg-purple-700 transition">Terminate Sessions</button>';
        echo '</form>';
        echo '</div>';
    }
}