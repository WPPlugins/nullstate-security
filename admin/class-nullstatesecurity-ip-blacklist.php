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

class NULLSTATESECURITY_IP_Blacklist {

    public static function init() {
        add_action( 'init', array( __CLASS__, 'enforce_blacklist' ), 1 );
        add_action( 'admin_post_nullstatesecurity_add_ip', array( __CLASS__, 'add_ip' ) );
    }

    public static function enforce_blacklist() {
        // 1. Never block REST API or admin-ajax — the headless React frontend needs them.
        $uri = isset( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : '';
        if ( false !== strpos( $uri, '/wp-json/' ) || false !== strpos( $uri, 'admin-ajax.php' ) ) {
            return;
        }

        $visitor_ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
        if ( '' === $visitor_ip ) {
            return;
        }

        // 2. Respect the whitelist — whitelisted IPs are NEVER blocked.
        $whitelist = array_filter( array_map( 'trim', explode( ',', (string) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_whitelist', '' ) ) ) );
        if ( in_array( $visitor_ip, $whitelist, true ) ) {
            return;
        }

        // 3. Never block logged-in administrators.
        if ( is_user_logged_in() && current_user_can( 'manage_options' ) ) {
            return;
        }

        // 4. Check the blacklist.
        $blacklist = (array) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_blacklist', array() );
        if ( in_array( $visitor_ip, $blacklist, true ) ) {
            status_header( 403 );
            header( 'X-Robots-Tag: noindex, nofollow' );
            echo '<h1>Access Denied</h1>';
            echo '<p>Your IP address has been blacklisted.</p>';
            exit;
        }
    }

    public static function add_ip() {
        if ( ! current_user_can( 'manage_options' ) || ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['_wpnonce'] ) ), 'nullstatesecurity_ip_nonce' ) ) {
            wp_die( 'Unauthorized access.' );
        }

        $new_ip = isset( $_POST['nullstatesecurity_ip_address'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_ip_address'] ) ) : '';

        if ( ! filter_var( $new_ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
            wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-dashboard&ip_error=1' ) );
            exit;
        }

        $blacklist = (array) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_blacklist', array() );
        if ( ! in_array( $new_ip, $blacklist, true ) ) {
            $blacklist[] = $new_ip;
            NULLSTATESECURITY_Multisite::update( 'nullstatesecurity_ip_blacklist', $blacklist );
        }

        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-dashboard&ip_banned=1' ) );
        exit;
    }

    public static function render_ui_card() {
        echo '<div class="p-6 bg-white rounded-lg shadow-md border-l-4 border-gray-900 col-span-full md:col-span-2">';
        echo '<h3 class="text-lg font-bold text-gray-900 mb-2">Manual IP Ban</h3>';
        echo '<p class="text-sm text-gray-600 mb-4">Block malicious IPs identified in your forensic logs from accessing the site.</p>';
        echo '<form action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" method="post" class="flex gap-4">';
        echo '<input type="hidden" name="action" value="nullstatesecurity_add_ip">';
        wp_nonce_field( 'nullstatesecurity_ip_nonce' );
        echo '<input type="text" name="nullstatesecurity_ip_address" placeholder="e.g. 8.8.8.8" class="flex-1 px-4 py-2 border border-gray-300 rounded-md focus:ring focus:ring-blue-200" required>';
        echo '<button type="submit" class="px-6 py-2 bg-gray-900 text-white rounded shadow-xs hover:bg-gray-800 transition">Ban IP</button>';
        echo '</form>';
        echo '</div>';
    }
}