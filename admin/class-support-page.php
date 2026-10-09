<?php
/**
 * NullState Security module.
 *
 * @package NullStateSecurity
 * @since   3.4.6
 */
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class NULLSTATESECURITY_Support_Page
 *
 * A clean, professional support page with contact details and a soft,
 * non-pushy pointer to nullstatesecurity.net.
 */
class NULLSTATESECURITY_Support_Page {

    /**
     * Register hooks.
     *
     * @return void
     */
    public static function init() {
        if ( is_admin() ) {
            add_action( 'admin_menu', array( __CLASS__, 'register_submenu' ) );
        }
    }

    /**
     * Register the Support submenu page under the NullState Security™ menu.
     *
     * @return void
     */
    public static function register_submenu() {
        add_submenu_page(
            'nullstatesecurity-dashboard',
            __( 'Support', 'nullstate-security' ),
            __( 'Support', 'nullstate-security' ),
            'manage_options',
            'nullstatesecurity-support',
            array( __CLASS__, 'render_page' )
        );
    }

    /**
     * Render the Support page.
     *
     * @return void
     */
    public static function render_page() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }
        ?>
        <div class="wrap">
            <div class="max-w-full mx-auto py-6 sm:px-6 lg:px-8 font-sans">
                <div class="flex items-center mb-6 bg-white p-6 rounded-lg shadow-xs border border-gray-200">
                    <span class="dashicons dashicons-sos text-indigo-600 mr-4" style="font-size:48px;width:48px;height:48px;"></span>
                    <div>
                        <h1 class="text-2xl font-extrabold text-gray-900"><?php esc_html_e( 'Support', 'nullstate-security' ); ?></h1>
                        <p class="text-sm text-gray-500"><?php esc_html_e( 'Get help with NullState Security™ and explore how we can help you go further.', 'nullstate-security' ); ?></p>
                    </div>
                </div>

                <div class="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
                    <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
                        <h2 class="text-lg font-bold text-gray-900 mb-3"><?php esc_html_e( 'Contact & Documentation', 'nullstate-security' ); ?></h2>
                        <p class="text-sm text-gray-600">
                            <?php esc_html_e( 'Questions about the plugin or a security issue on your site? Our team is happy to help.', 'nullstate-security' ); ?>
                        </p>
                        <ul class="mt-4 space-y-2 text-sm text-gray-700">
                            <li>
                                <strong><?php esc_html_e( 'Support email:', 'nullstate-security' ); ?></strong>
                                <a href="mailto:support@nullstatesecurity.net" class="text-indigo-600 hover:underline">support@nullstatesecurity.net</a>
                            </li>
                            <li>
                                <strong><?php esc_html_e( 'Documentation:', 'nullstate-security' ); ?></strong>
                                <a href="https://nullstatesecurity.net/docs/" target="_blank" rel="noopener" class="text-indigo-600 hover:underline">https://nullstatesecurity.net/docs/</a>
                            </li>
                        </ul>
                    </div>

                    <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
                        <h2 class="text-lg font-bold text-gray-900 mb-3"><?php esc_html_e( 'Looking for deeper protection?', 'nullstate-security' ); ?></h2>
                        <p class="text-sm text-gray-600">
                            <?php esc_html_e( 'NullState Security offers advanced security solutions, expert support, and enterprise-grade threat intelligence.', 'nullstate-security' ); ?>
                        </p>
                        <p class="text-sm text-gray-600 mt-2">
                            <?php esc_html_e( 'Visit our website to learn how we can help fortify your WordPress environment.', 'nullstate-security' ); ?>
                        </p>
                        <p class="mt-4">
                            <a href="https://nullstatesecurity.net/" target="_blank" rel="noopener" class="inline-flex items-center px-5 py-2 bg-indigo-600 text-white text-sm font-medium rounded-md hover:bg-indigo-700 transition no-underline">
                                <?php esc_html_e( 'Learn more at nullstatesecurity.net →', 'nullstate-security' ); ?>
                            </a>
                        </p>
                    </div>
                </div>
            </div>
        </div>
        <?php
    }
}
