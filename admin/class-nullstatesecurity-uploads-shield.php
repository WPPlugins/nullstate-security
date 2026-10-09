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

class NULLSTATESECURITY_Uploads_Shield {

    public static function init() {
        add_action( 'admin_post_nullstatesecurity_secure_uploads', array( __CLASS__, 'secure_uploads_dir' ) );
    }

    public static function secure_uploads_dir() {
        if ( ! current_user_can( 'manage_options' ) || ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['_wpnonce'] ) ), 'nullstatesecurity_uploads_nonce' ) ) {
            wp_die( 'Unauthorized access.' );
        }

        $upload_dir = wp_upload_dir();
        $basedir = $upload_dir['basedir'];

        // Drop .htaccess
        $htaccess_path = $basedir . '/.htaccess';
        $htaccess_rules = "<Files *.php>\ndeny from all\n</Files>";
        @file_put_contents( $htaccess_path, $htaccess_rules );

        // Drop protective index.php
        $index_path = $basedir . '/index.php';
        @file_put_contents( $index_path, '<?php // Silence is golden.' );

        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-dashboard&uploads_secured=1' ) );
        exit;
    }

    public static function render_ui_card() {
        echo '<div class="p-6 bg-white rounded-lg shadow-md border-l-4 border-blue-600">';
        echo '<h3 class="text-lg font-bold text-gray-900 mb-2">Uploads Execution Shield</h3>';
        echo '<p class="text-sm text-gray-600 mb-4">Deploys an .htaccess file to block PHP execution in the uploads directory, neutralizing backdoor drops.</p>';
        echo '<form action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" method="post">';
        echo '<input type="hidden" name="action" value="nullstatesecurity_secure_uploads">';
        wp_nonce_field( 'nullstatesecurity_uploads_nonce' );
        echo '<button type="submit" class="px-4 py-2 bg-blue-600 text-white rounded shadow-xs hover:bg-blue-700 transition">Deploy Shield</button>';
        echo '</form>';
        echo '</div>';
    }
}