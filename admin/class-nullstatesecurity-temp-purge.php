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

class NULLSTATESECURITY_Temp_Purge {

    public static function init() {
        add_action( 'admin_post_nullstatesecurity_purge_temp', array( __CLASS__, 'execute_purge' ) );
    }

    public static function execute_purge() {
        if ( ! current_user_can( 'manage_options' ) || ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['_wpnonce'] ) ), 'nullstatesecurity_purge_nonce' ) ) {
            wp_die( 'Unauthorized access.' );
        }

        // 1. Flush PHP OPcache (kills memory-resident shells)
        if ( function_exists( 'opcache_reset' ) ) {
            @opcache_reset();
        }

        // 2. Trigger the automated sweep from the includes/ class manually
        if ( class_exists( 'NULLSTATESECURITY_Temp_Directory_Lockdown' ) ) {
            NULLSTATESECURITY_Temp_Directory_Lockdown::sweep_temp_dropshells();
        }

        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-dashboard&purged=1' ) );
        exit;
    }

    public static function render_ui_card() {
        echo '<div class="p-6 bg-white rounded-lg shadow-md border-l-4 border-yellow-500">';
        echo '<h3 class="text-lg font-bold text-gray-900 mb-2">Aggressive Cache & Temp Purge</h3>';
        echo '<p class="text-sm text-gray-600 mb-4">Flushes PHP OPcache and forcefully sweeps /tmp and /dev/shm for lingering dropshell artifacts.</p>';
        echo '<form action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" method="post">';
        echo '<input type="hidden" name="action" value="nullstatesecurity_purge_temp">';
        wp_nonce_field( 'nullstatesecurity_purge_nonce' );
        echo '<button type="submit" class="px-4 py-2 bg-yellow-500 text-white rounded shadow-xs hover:bg-yellow-600 transition">Purge Now</button>';
        echo '</form>';
        echo '</div>';
    }
}