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

class NULLSTATESECURITY_Admin_Dashboard {

    public static function init() {
        if ( is_admin() ) {
            add_action( 'admin_menu', array( __CLASS__, 'register_admin_menu' ) );
            add_action( 'admin_bar_menu', array( __CLASS__, 'add_admin_bar_nodes' ), 998 );
            add_action( 'admin_body_class', array( __CLASS__, 'admin_body_class' ) );
            add_filter( 'admin_body_class', array( __CLASS__, 'add_nullstatesecurity_body_class' ) );
            add_action( 'wp_ajax_nullstatesecurity_toggle_dark_mode', array( __CLASS__, 'ajax_toggle_dark_mode' ) );
            add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_admin_assets' ) );
            add_action( 'admin_post_nullstatesecurity_export_blacklist', array( __CLASS__, 'handle_export_blacklist' ) );
            add_action( 'admin_post_nullstatesecurity_import_blacklist', array( __CLASS__, 'handle_import_blacklist' ) );
            add_action( 'admin_footer', array( __CLASS__, 'render_footer_link' ) );
            add_action( 'admin_notices', array( __CLASS__, 'render_dismissible_notice' ) );
            add_action( 'wp_ajax_nullstatesecurity_dismiss_notice', array( __CLASS__, 'ajax_dismiss_notice' ) );
        }
    }

    /**
     * Small, non-intrusive footer link shown only on NullState Security™
     * admin pages.
     *
     * @return void
     */
    public static function render_footer_link() {
        $screen = get_current_screen();
        if ( ! $screen || false === strpos( $screen->id, 'nullstatesecurity' ) ) {
            return;
        }
        echo '<div style="text-align:center;padding:15px 0 5px;font-size:12px;color:#999;border-top:1px solid #eee;margin-top:20px;">';
        echo 'NullState Security™ – <a href="' . esc_url( 'https://nullstatesecurity.net/' ) . '" target="_blank" rel="noopener" style="color:#2271b1;text-decoration:none;">' . esc_html__( 'Discover advanced security solutions', 'nullstate-security' ) . '</a> | <a href="' . esc_url( 'mailto:support@nullstatesecurity.net' ) . '" style="color:#2271b1;text-decoration:none;">' . esc_html__( 'Support', 'nullstate-security' ) . '</a>';
        echo '</div>';
    }

    /**
     * Single, dismissible informational notice shown only on NullState
     * Security™ admin pages, once per user.
     *
     * @return void
     */
    public static function render_dismissible_notice() {
        $screen = get_current_screen();
        if ( ! $screen || false === strpos( $screen->id, 'nullstatesecurity' ) ) {
            return;
        }
        if ( get_user_meta( get_current_user_id(), 'nullstatesecurity_dismiss_notice', true ) ) {
            return;
        }
        ?>
        <div class="notice notice-info is-dismissible nullstatesecurity-dismiss-notice" data-nullstatesecurity-meta="nullstatesecurity_dismiss_notice">
            <p>
                <strong>🔐 <?php esc_html_e( 'Strengthen your security posture.', 'nullstate-security' ); ?></strong>
                <?php esc_html_e( 'NullState Security offers advanced solutions, priority support, and enterprise-grade threat intelligence.', 'nullstate-security' ); ?>
                <a href="<?php echo esc_url( 'https://nullstatesecurity.net/' ); ?>" target="_blank" rel="noopener" class="button button-primary" style="margin-left:8px;"><?php esc_html_e( 'Learn more', 'nullstate-security' ); ?></a>
            </p>
        </div>
        <?php
    }

    /**
     * AJAX: persist the notice dismissal per user.
     *
     * @return void
     */
    public static function ajax_dismiss_notice() {
        check_ajax_referer( 'nullstatesecurity_admin_bar', 'nonce' );
        update_user_meta( get_current_user_id(), 'nullstatesecurity_dismiss_notice', true );
        wp_send_json_success();
    }

    /**
     * Admin-post handler: download the IP blacklist as a CSV file.
     *
     * @return void
     */
    public static function handle_export_blacklist() {
        if ( ! current_user_can( 'manage_options' ) || ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['_wpnonce'] ) ), 'nullstatesecurity_export_blacklist' ) ) {
            wp_die( 'Unauthorized.' );
        }

        $blacklist = (array) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_blacklist', array() );

        // Clear any output buffers to prevent corruption.
        while ( ob_get_level() ) {
            ob_end_clean();
        }

        header( 'Content-Type: text/csv; charset=utf-8' );
        header( 'Content-Disposition: attachment; filename="nullstate-blacklist.csv"' );
        echo "ip\n";
        foreach ( $blacklist as $ip ) {
            echo esc_html( $ip ) . "\n";
        }
        exit;
    }

    /**
     * Admin-post handler: import IP addresses from a CSV upload and merge
     * them into the blacklist (validated + deduplicated).
     *
     * @return void
     */
    public static function handle_import_blacklist() {
        if ( ! current_user_can( 'manage_options' ) || ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['_wpnonce'] ) ), 'nullstatesecurity_import_blacklist' ) ) {
            wp_die( 'Unauthorized.' );
        }

        $redirect = admin_url( 'admin.php?page=nullstatesecurity-settings&import_error=1' );

        $tmp_name = isset( $_FILES['nullstatesecurity_blacklist_csv']['tmp_name'] ) ? sanitize_text_field( wp_unslash( $_FILES['nullstatesecurity_blacklist_csv']['tmp_name'] ) ) : '';
        if ( empty( $tmp_name ) || ! is_uploaded_file( $tmp_name ) ) {
            wp_safe_redirect( $redirect );
            exit;
        }

        $lines = file( $tmp_name, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES );
        if ( ! is_array( $lines ) ) {
            wp_safe_redirect( $redirect );
            exit;
        }

        $existing = (array) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_blacklist', array() );
        $added    = 0;
        $invalid  = 0;

        foreach ( $lines as $line ) {
            $line = trim( $line );
            // Skip a possible header row.
            if ( 0 === strcasecmp( $line, 'ip' ) ) {
                continue;
            }
            // Only public, routable IPs are accepted.
            if ( '' === $line || ! filter_var( $line, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
                $invalid++;
                continue;
            }
            if ( ! in_array( $line, $existing, true ) ) {
                $existing[] = $line;
                $added++;
            }
        }

        NULLSTATESECURITY_Multisite::update( 'nullstatesecurity_ip_blacklist', array_values( array_unique( $existing ) ) );

        wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-settings&imported=1&added=' . $added . '&invalid=' . $invalid ) );
        exit;
    }

    /**
     * Admin bar: dark mode toggle (notifications bell is added by
     * NULLSTATESECURITY_Notification_Center).
     *
     * @param WP_Admin_Bar $wp_admin_bar Admin bar instance.
     * @return void
     */
    public static function add_admin_bar_nodes( $wp_admin_bar ) {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }
        $wp_admin_bar->add_node( array(
            'id'     => 'nullstatesecurity-dark-mode',
            'title'  => '<span class="dashicons dashicons-lightbulb" title="' . esc_attr__( 'Toggle dark mode', 'nullstate-security' ) . '"></span>',
            'href'   => false,
            'parent' => false,
        ) );
    }

    /**
     * Append the dark mode class to the admin body when enabled by the user.
     *
     * @param string $classes Existing body classes.
     * @return string
     */
    public static function admin_body_class( $classes ) {
        $user_id = get_current_user_id();
        if ( $user_id && get_user_meta( $user_id, 'nullstatesecurity_dark_mode', true ) ) {
            $classes .= ' nullstatesecurity-dark-mode';
        }
        return $classes;
    }

    /**
     * Add the plugin's admin page class so the Tailwind v4 admin style
     * fixes only apply to NullState Security™ screens.
     *
     * @param string $classes Existing body classes.
     * @return string
     */
    public static function add_nullstatesecurity_body_class( $classes ) {
        $screen = get_current_screen();
        if ( ! $screen ) {
            return $classes;
        }
        $nullstatesecurity_screens = array(
            'toplevel_page_nullstatesecurity-dashboard',
            'nullstate-security_page_nullstatesecurity-scan',
            'nullstate-security_page_nullstatesecurity-logs',
            'nullstate-security_page_nullstatesecurity-settings',
            'nullstate-security_page_nullstatesecurity-traffic',
            'nullstate-security_page_nullstatesecurity-support',
            'nullstate-security_page_nullstatesecurity-network',
            'admin_page_nullstatesecurity-onboarding',
        );
        if ( in_array( $screen->id, $nullstatesecurity_screens, true ) || strpos( $screen->id, 'nullstatesecurity' ) !== false ) {
            $classes .= ' nullstatesecurity-admin-page';
        }
        return $classes;
    }

    /**
     * AJAX: persist the dark mode preference per user.
     *
     * @return void
     */
    public static function ajax_toggle_dark_mode() {
        check_ajax_referer( 'nullstatesecurity_admin_bar', 'nonce' );
        $enabled = isset( $_POST['enabled'] ) && '1' === $_POST['enabled'];
        update_user_meta( get_current_user_id(), 'nullstatesecurity_dark_mode', $enabled ? '1' : '' );
        wp_send_json_success();
    }

    /**
     * Enqueue shared admin assets (local Tailwind, dark mode CSS, tooltips
     * and admin bar JS).
     *
     * @param string $hook Current admin screen hook.
     * @return void
     */
    public static function enqueue_admin_assets( $hook ) {
        $plugin_url = plugin_dir_url( dirname( __DIR__ ) ) . 'nullstate-security/';
    
        // Only load Tailwind on NullState Security™ admin pages.
        $nullstatesecurity_pages = array(
            'toplevel_page_nullstatesecurity-dashboard',
            'nullstate-security_page_nullstatesecurity-scan',
            'nullstate-security_page_nullstatesecurity-logs',
            'nullstate-security_page_nullstatesecurity-settings',
            'nullstate-security_page_nullstatesecurity-traffic',
            'nullstate-security_page_nullstatesecurity-support',
            'admin_page_nullstatesecurity-onboarding',
            'toplevel_page_nullstatesecurity-network',
        );
    
        if ( in_array( $hook, $nullstatesecurity_pages, true ) ) {
            // Local copy of the Tailwind v4 browser build (no external requests).
            wp_enqueue_script( 'nullstatesecurity-tailwind', $plugin_url . 'assets/js/tailwind.js', array(), NULLSTATESECURITY_VERSION, false );

            // Restore WordPress admin styles reset by the Tailwind v4 browser build.
            wp_enqueue_style( 'nullstatesecurity-tailwind-fix', $plugin_url . 'assets/css/tailwind-preflight-fix.css', array(), NULLSTATESECURITY_VERSION );
        }
    
        wp_enqueue_style( 'dashicons' );
        wp_enqueue_style( 'nullstatesecurity-admin', $plugin_url . 'assets/css/dark-mode.css', array( 'dashicons' ), NULLSTATESECURITY_VERSION );
        wp_enqueue_script( 'nullstatesecurity-tooltips', $plugin_url . 'assets/js/tooltips.js', array(), NULLSTATESECURITY_VERSION, true );
        wp_enqueue_script( 'nullstatesecurity-admin-bar', $plugin_url . 'assets/js/admin-bar.js', array(), NULLSTATESECURITY_VERSION, true );
        wp_localize_script( 'nullstatesecurity-admin-bar', 'nullstatesecurity_admin_bar', array(
            'ajax_url' => admin_url( 'admin-ajax.php' ),
            'nonce'    => wp_create_nonce( 'nullstatesecurity_admin_bar' ),
            'ntf_nonce' => wp_create_nonce( 'nullstatesecurity_notifications_nonce' ),
        ) );

        if ( 'toplevel_page_nullstatesecurity-dashboard' === $hook ) {
            wp_enqueue_script( 'nullstatesecurity-chart', $plugin_url . 'assets/js/chart.min.js', array(), NULLSTATESECURITY_VERSION, false );
            wp_enqueue_script( 'nullstatesecurity-dashboard-charts', $plugin_url . 'assets/js/dashboard-charts.js', array( 'nullstatesecurity-chart' ), NULLSTATESECURITY_VERSION, true );

            $dashboard_stats = self::get_dashboard_stats();
            $chart_labels    = array();
            $chart_counts    = array();
            foreach ( $dashboard_stats['events_per_day'] as $day ) {
                $chart_labels[] = $day['label'];
                $chart_counts[] = (int) $day['count'];
            }
            $chart_data = array(
                'labels'  => $chart_labels,
                'counts'  => $chart_counts,
                'classes' => $dashboard_stats['classification_counts'],
            );
            wp_add_inline_script( 'nullstatesecurity-dashboard-charts', 'var nullstatesecurity_dashboard = ' . wp_json_encode( $chart_data ) . ';', 'before' );
        }

        if ( 'nullstate-security_page_nullstatesecurity-scan' === $hook ) {
            wp_enqueue_script( 'nullstatesecurity-scan-page', $plugin_url . 'assets/js/scan-page.js', array(), NULLSTATESECURITY_VERSION, true );
        }
    }

    public static function register_admin_menu() {
        add_menu_page(
            'NullState Security™',
            'NullState Security™',
            'manage_options',
            'nullstatesecurity-dashboard',
            array( __CLASS__, 'render_dashboard_page' ),
            'dashicons-shield',
            99
        );

        add_submenu_page(
            'nullstatesecurity-dashboard',
            'Dashboard',
            'Dashboard',
            'manage_options',
            'nullstatesecurity-dashboard',
            array( __CLASS__, 'render_dashboard_page' )
        );

        add_submenu_page(
            'nullstatesecurity-dashboard',
            'Scan',
            'Scan',
            'manage_options',
            'nullstatesecurity-scan',
            array( __CLASS__, 'render_scan_page' )
        );

        add_submenu_page(
            'nullstatesecurity-dashboard',
            'Logs',
            'Logs',
            'manage_options',
            'nullstatesecurity-logs',
            array( __CLASS__, 'render_logs_page' )
        );

        add_submenu_page(
            'nullstatesecurity-dashboard',
            'Settings',
            'Settings',
            'manage_options',
            'nullstatesecurity-settings',
            array( __CLASS__, 'render_settings_page' )
        );
    }

    /**
     * Helper: Memory-safe log reader (last N lines).
     */
    private static function tail_file( $file, $lines = 100 ) {
        global $wp_filesystem;
        if ( ! function_exists( 'WP_Filesystem' ) ) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        WP_Filesystem();

        if ( ! $wp_filesystem->exists( $file ) ) {
            return array();
        }

        $content = $wp_filesystem->get_contents( $file );
        if ( false === $content ) {
            return array();
        }

        $lines_array = explode( "\n", rtrim( $content ) );
        $reversed = array_reverse( $lines_array );
        $slice = array_slice( $reversed, 0, $lines );
        return array_reverse( $slice );
    }

    /**
     * Helper: Get logs for a specific date with pagination.
     */
    private static function get_logs_for_date( $date, $page = 1, $per_page = 25 ) {
        $log_dir    = NULLSTATESECURITY_STORAGE_DIR . 'forensics/';
        $log_file   = $log_dir . 'forensics-' . $date . '.json';
        $logs       = array();

        if ( file_exists( $log_file ) ) {
            $lines = self::tail_file( $log_file, 2000 );
            foreach ( $lines as $line ) {
                $decoded = json_decode( $line, true );
                if ( $decoded ) {
                    $logs[] = $decoded;
                }
            }
            $logs = array_reverse( $logs );
        }

        $total = count( $logs );
        $offset = ( $page - 1 ) * $per_page;
        $paged_logs = array_slice( $logs, $offset, $per_page );

        return array(
            'logs'        => $paged_logs,
            'total'       => $total,
            'total_pages' => ceil( $total / $per_page ),
        );
    }

    /**
     * ===============================
     * 1. DASHBOARD PAGE
     * ===============================
     */

    /**
     * Memory-safe line counter for forensic log files.
     *
     * @param string $file Absolute file path.
     * @return int
     */
    private static function count_log_lines( $file ) {
        global $wp_filesystem;
        if ( ! function_exists( 'WP_Filesystem' ) ) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        WP_Filesystem();

        if ( ! $wp_filesystem->exists( $file ) ) {
            return 0;
        }

        $content = $wp_filesystem->get_contents( $file );
        if ( false === $content ) {
            return 0;
        }

        // Count nonâ€‘empty lines
        $lines = explode( "\n", rtrim( $content ) );
        $count = 0;
        foreach ( $lines as $line ) {
            if ( '' !== trim( $line ) ) {
                $count++;
            }
        }
        return $count;
    }

    /**
     * Dashboard telemetry (cached for 15 minutes).
     *
     * @return array
     */
    private static function get_dashboard_stats() {
        $cached = get_transient( 'nullstatesecurity_dashboard_stats' );
        if ( is_array( $cached ) ) {
            return $cached;
        }

        $log_dir    = NULLSTATESECURITY_STORAGE_DIR . 'forensics/';

        $events_per_day = array();
        $threats_blocked = 0;
        for ( $i = 6; $i >= 0; $i-- ) {
            $date  = gmdate( 'Y-m-d', time() - ( $i * DAY_IN_SECONDS ) );
            $file  = $log_dir . 'forensics-' . $date . '.json';
            $count = file_exists( $file ) ? self::count_log_lines( $file ) : 0;
            $events_per_day[] = array(
                'date'  => $date,
                'label' => gmdate( 'D', strtotime( $date ) ),
                'count' => $count,
            );
            $threats_blocked += $count;
        }

        $classification_counts = array( 'human' => 0, 'bot' => 0, 'attack' => 0, 'authenticated' => 0 );
        if ( class_exists( 'NULLSTATESECURITY_Traffic_Logger' ) && method_exists( 'NULLSTATESECURITY_Traffic_Logger', 'get_classification_counts' ) ) {
            $classification_counts = NULLSTATESECURITY_Traffic_Logger::get_classification_counts();
        }

        $stats = array(
            'events_per_day'        => $events_per_day,
            'threats_blocked'       => $threats_blocked,
            'classification_counts' => $classification_counts,
            'last_scan'             => get_option( 'nullstatesecurity_ai_scan_last_completed', null ),
            'is_locked'             => ( 'yes' === get_option( 'nullstatesecurity_emergency_lockdown', 'no' ) ),
        );

        set_transient( 'nullstatesecurity_dashboard_stats', $stats, 15 * MINUTE_IN_SECONDS );

        return $stats;
    }

    /**
     * Render the dashboard page.
     *
     * @return void
     */
    public static function render_dashboard_page() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        $stats    = self::get_dashboard_stats();
        $score    = class_exists( 'NULLSTATESECURITY_Security_Score' ) ? NULLSTATESECURITY_Security_Score::get_score() : array( 'score' => 0, 'percent' => 0, 'recommendations' => array() );
        $is_locked = $stats['is_locked'];

        $last_scan = $stats['last_scan'];
        if ( is_array( $last_scan ) && ! empty( $last_scan['completed'] ) ) {
            $last_scan_text = sprintf(
                /* translators: 1: completion date, 2: scanned files, 3: suspicious, 4: critical. */
                __( '%1$s - %2$s files, %3$s suspicious, %4$s critical', 'nullstate-security' ),
                mysql2date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $last_scan['completed'] ),
                (int) $last_scan['total'],
                (int) $last_scan['suspicious'],
                (int) $last_scan['critical']
            );
        } else {
            $last_scan_text = __( 'No scan has been run yet.', 'nullstate-security' );
        }

        $score_pct = (int) $score['percent'];
        $score_ring_color = $score_pct >= 80 ? '#22c55e' : ( $score_pct >= 50 ? '#f59e0b' : '#ef4444' );

        $recommendations = array_slice( (array) $score['recommendations'], 0, 5 );

        $class_counts = $stats['classification_counts'];

        ?>
<div class="wrap">
            <div class="max-w-full mx-auto py-6 sm:px-6 lg:px-8 font-sans">
                <div class="flex items-center justify-between mb-6 bg-white p-6 rounded-lg shadow-xs border border-gray-200 flex-wrap gap-4">
                    <div class="flex items-center">
                        <span class="dashicons dashicons-shield text-indigo-600 mr-4" style="font-size:48px;width:48px;height:48px;"></span>
                        <div>
                            <h1 class="text-2xl font-extrabold text-gray-900"><?php esc_html_e( 'NullState Security™ - Dashboard', 'nullstate-security' ); ?></h1>
                            <p class="text-sm text-gray-500"><?php esc_html_e( 'Security posture and system telemetry.', 'nullstate-security' ); ?></p>
                        </div>
                    </div>
                    <?php /* translators: %s: plugin version number */ ?>
                    <span class="text-xs text-gray-400"><?php echo esc_html( sprintf( __( 'v%s', 'nullstate-security' ), NULLSTATESECURITY_VERSION ) ); ?></span>
                </div>

                <?php if ( isset( $_GET['onboarded'] ) ) : ?>
                    <div class="mb-4 p-4 rounded-md bg-green-50 text-green-800 border border-green-200">
                        <p class="text-sm font-medium"><?php esc_html_e( 'Welcome! NullState Security™ is now protecting your site.', 'nullstate-security' ); ?></p>
                    </div>
                <?php endif; ?>

                <?php if ( isset( $_GET['ip_banned'] ) ) : ?>
                    <div class="mb-4 p-4 rounded-md bg-green-50 text-green-800 border border-green-200">
                        <p class="text-sm font-medium"><?php esc_html_e( 'IP address added to the blacklist.', 'nullstate-security' ); ?></p>
                    </div>
                <?php endif; ?>

                <?php if ( isset( $_GET['ip_error'] ) ) : ?>
                    <div class="mb-4 p-4 rounded-md bg-red-50 text-red-800 border border-red-200">
                        <p class="text-sm font-medium"><?php esc_html_e( 'Invalid IP address: private, local and reserved addresses cannot be blacklisted.', 'nullstate-security' ); ?></p>
                    </div>
                <?php endif; ?>

                <!-- Top stats row -->
                <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-6 mb-6">
                    <!-- Security score -->
                    <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200 flex items-center gap-5">
                        <div class="nullstatesecurity-score-ring">
                            <svg width="96" height="96" viewBox="0 0 96 96">
                                <circle cx="48" cy="48" r="42" fill="none" stroke="#e5e7eb" stroke-width="8"></circle>
                                <circle cx="48" cy="48" r="42" fill="none" stroke="<?php echo esc_attr( $score_ring_color ); ?>" stroke-width="8"
                                        stroke-linecap="round" stroke-dasharray="263.9" stroke-dashoffset="<?php echo esc_attr( 263.9 * ( 1 - $score_pct / 100 ) ); ?>"></circle>
                            </svg>
                            <span class="nullstatesecurity-score-value" style="padding-bottom: 8px;"><?php echo esc_html( $score_pct ); ?></span>
                        </div>
                        <div>
                            <p class="text-sm text-gray-500"><?php esc_html_e( 'Security Score', 'nullstate-security' ); ?></p>
                            <p class="text-lg font-bold text-gray-900"><?php echo esc_html( $score_pct ); ?>/100</p>
                            <a href="#nullstatesecurity-recommendations" class="text-xs text-indigo-600 hover:underline"><?php esc_html_e( 'View recommendations', 'nullstate-security' ); ?></a>
                        </div>
                    </div>

                    <!-- Threats blocked -->
                    <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
                        <p class="text-sm text-gray-500"><?php esc_html_e( 'Threats Blocked (30 days)', 'nullstate-security' ); ?></p>
                        <p class="text-2xl font-bold text-gray-900 mt-1"><?php echo esc_html( number_format( (int) $stats['threats_blocked'] ) ); ?></p>
                        <p class="text-xs text-gray-400 mt-1"><?php esc_html_e( 'Events intercepted by the firewall.', 'nullstate-security' ); ?></p>
                    </div>

                    <!-- Last scan -->
                    <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
                        <p class="text-sm text-gray-500"><?php esc_html_e( 'Last Scan', 'nullstate-security' ); ?></p>
                        <p class="text-sm font-semibold text-gray-900 mt-2 break-words"><?php echo esc_html( $last_scan_text ); ?></p>
                        <a href="<?php echo esc_url( admin_url( 'admin.php?page=nullstatesecurity-scan' ) ); ?>" class="text-xs text-indigo-600 hover:underline"><?php esc_html_e( 'Run a scan', 'nullstate-security' ); ?></a>
                    </div>
                </div>

                <!-- Charts row -->
                <div class="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
                    <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200 lg:col-span-2 nullstatesecurity-chart-card">
                        <h3 class="text-lg font-bold text-gray-900 mb-4"><?php esc_html_e( 'Threats Over Time (7 days)', 'nullstate-security' ); ?></h3>
                        <div class="nullstatesecurity-chart-wrap">
                            <canvas id="nullstatesecurity-chart-threats"></canvas>
                        </div>
                    </div>
                    <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200 nullstatesecurity-chart-card">
                        <h3 class="text-lg font-bold text-gray-900 mb-4"><?php esc_html_e( 'Request Types', 'nullstate-security' ); ?></h3>
                        <div class="nullstatesecurity-chart-wrap">
                            <canvas id="nullstatesecurity-chart-traffic"></canvas>
                        </div>
                        <?php if ( 0 === array_sum( $class_counts ) ) : ?>
                            <p class="text-xs text-gray-400 mt-2"><?php esc_html_e( 'Enable Live Traffic to populate this chart.', 'nullstate-security' ); ?></p>
                        <?php endif; ?>
                    </div>
                </div>

                <!-- Recommendations -->
                <div id="nullstatesecurity-recommendations" class="bg-white rounded-lg shadow-xs border border-gray-200 mb-6">
                    <div class="px-6 py-4 border-b border-gray-200 flex items-center justify-between">
                        <h3 class="text-lg font-bold text-gray-900"><?php esc_html_e( 'Recommendations', 'nullstate-security' ); ?></h3>
                        <a href="<?php echo esc_url( admin_url( 'admin.php?page=nullstatesecurity-settings' ) ); ?>" class="text-xs text-indigo-600 hover:underline"><?php esc_html_e( 'Go to Settings', 'nullstate-security' ); ?></a>
                    </div>
                    <?php if ( empty( $recommendations ) ) : ?>
                        <div class="p-6 text-center text-sm text-gray-500">
                            <span class="dashicons dashicons-yes-alt text-green-500" style="font-size:32px;width:32px;height:32px;"></span>
                            <p class="mt-2 font-medium text-gray-700"><?php esc_html_e( 'Everything looks great - no recommendations right now.', 'nullstate-security' ); ?></p>
                        </div>
                    <?php else : ?>
                        <ul class="divide-y divide-gray-200">
                            <?php foreach ( $recommendations as $rec ) : ?>
                                <li class="px-6 py-3 flex items-start gap-3">
                                    <span class="dashicons dashicons-warning text-amber-500 mt-0.5"></span>
                                    <div class="flex-1">
                                        <p class="text-sm text-gray-700"><?php echo esc_html( $rec['text'] ); ?></p>
                                    </div>
                                    <?php if ( ! empty( $rec['link'] ) ) : ?>
                                        <a href="<?php echo esc_url( $rec['link'] ); ?>" class="text-xs text-indigo-600 hover:underline whitespace-nowrap mt-0.5">
                                            <?php esc_html_e( 'Fix it', 'nullstate-security' ); ?>
                                        </a>
                                    <?php endif; ?>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                </div>

                <!-- Quick actions -->
                <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
                    <h3 class="text-lg font-bold text-gray-900 mb-4 flex items-center gap-2">
                        <span class="dashicons dashicons-controls-forward"></span>
                        <?php esc_html_e( 'Quick Actions', 'nullstate-security' ); ?>
                    </h3>
                    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
                        <a href="<?php echo esc_url( admin_url( 'admin.php?page=nullstatesecurity-scan' ) ); ?>" class="flex items-center justify-center gap-3 px-4 py-3 bg-indigo-50 border border-indigo-200 rounded-lg hover:bg-indigo-100 transition group no-underline">
                            <span class="dashicons dashicons-search text-indigo-600 group-hover:text-indigo-800"></span>
                            <span class="font-medium text-indigo-700 group-hover:text-indigo-900"><?php esc_html_e( 'Run Scans', 'nullstate-security' ); ?></span>
                        </a>
                        <a href="<?php echo esc_url( admin_url( 'admin.php?page=nullstatesecurity-logs' ) ); ?>" class="flex items-center justify-center gap-3 px-4 py-3 bg-gray-50 border border-gray-200 rounded-lg hover:bg-gray-100 transition group no-underline">
                            <span class="dashicons dashicons-list-view text-gray-600 group-hover:text-gray-800"></span>
                            <span class="font-medium text-gray-700 group-hover:text-gray-900"><?php esc_html_e( 'View Logs', 'nullstate-security' ); ?></span>
                        </a>
                        <a href="<?php echo esc_url( admin_url( 'admin.php?page=nullstatesecurity-traffic' ) ); ?>" class="flex items-center justify-center gap-3 px-4 py-3 bg-green-50 border border-green-200 rounded-lg hover:bg-green-100 transition group no-underline">
                            <span class="dashicons dashicons-chart-area text-green-600 group-hover:text-green-800"></span>
                            <span class="font-medium text-green-700 group-hover:text-green-900"><?php esc_html_e( 'Live Traffic', 'nullstate-security' ); ?></span>
                        </a>
                        <a href="<?php echo esc_url( admin_url( 'admin.php?page=nullstatesecurity-settings' ) ); ?>" class="flex items-center justify-center gap-3 px-4 py-3 bg-gray-800 border border-gray-700 rounded-lg hover:bg-gray-900 transition group no-underline">
                            <span class="dashicons dashicons-admin-generic text-gray-300 group-hover:text-white"></span>
                            <span class="font-medium text-gray-200 group-hover:text-white"><?php esc_html_e( 'Settings', 'nullstate-security' ); ?></span>
                        </a>
                    </div>
                </div>

                <!-- Fortify your defense -->
                <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200 mt-6">
                    <h3 class="text-lg font-bold text-gray-900 mb-2">🔒 <?php esc_html_e( 'Fortify Your Defense', 'nullstate-security' ); ?></h3>
                    <p class="text-sm text-gray-600">
                        <?php esc_html_e( 'Need an extra layer of security? NullState Security offers enterprise-grade solutions, 24/7 expert support, and advanced threat intelligence.', 'nullstate-security' ); ?>
                    </p>
                    <p class="text-sm text-gray-600 mt-2">
                        <a href="https://nullstatesecurity.net/" target="_blank" rel="noopener" class="text-indigo-600 font-medium hover:underline"><?php esc_html_e( 'Explore our full security suite →', 'nullstate-security' ); ?></a>
                    </p>
                    <p class="text-xs text-gray-400 mt-2">
                        <?php esc_html_e( 'For support, contact us at', 'nullstate-security' ); ?>
                        <a href="mailto:support@nullstatesecurity.net" class="text-indigo-600 hover:underline">support@nullstatesecurity.net</a>.
                    </p>
                </div>
            </div>
        </div>
        <?php
    }

    /**
     * ===============================
     * 2. SCAN PAGE (with "Run All" & progress)
     * ===============================
     */
    public static function render_scan_page() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        // Scan definitions (grouped, uniform styling).
        $scans = array(
            'c2' => array(
                'group'    => 'filesystem',
                'action'   => 'nullstatesecurity_sweep_c2_templates',
                'nonce'    => 'nullstatesecurity_sweep_c2_nonce',
                'button'   => 'Run C2 Sweep',
                'icon'     => 'dashicons-cloud',
                'desc'     => 'Recursively scans themes, plugins, and uploads for trojanized Cloudflare challenge files and C2 spoofing injections.',
                'alert'    => isset( $_GET['c2_swept'] ),
                'msg'      => 'C2 Trojan sweep completed. Infected files cleaned or removed.'
            ),
            'js' => array(
                'group'    => 'filesystem',
                'action'   => 'nullstatesecurity_sweep_js_drops',
                'nonce'    => 'nullstatesecurity_sweep_js_nonce',
                'button'   => 'Clean JS Drops',
                'icon'     => 'dashicons-media-code',
                'desc'     => 'Sweeps the uploads directory for obfuscated JavaScript fingerprinting malware dropshells and deletes them.',
                'alert'    => isset( $_GET['js_swept'] ),
                'msg'      => 'JavaScript fingerprint dropshell sweep completed.'
            ),
            'css' => array(
                'group'    => 'filesystem',
                'action'   => 'nullstatesecurity_sweep_trojan_css',
                'nonce'    => 'nullstatesecurity_sweep_css_nonce',
                'button'   => 'Clean Trojan CSS',
                'icon'     => 'dashicons-art',
                'desc'     => 'Recursively scans all CSS files in plugins/themes and strips out embedded PHP malware code.',
                'alert'    => isset( $_GET['css_swept'] ),
                'msg'      => 'Trojanized CSS asset sweep completed. PHP code stripped.'
            ),
            'dep' => array(
                'group'    => 'filesystem',
                'action'   => 'nullstatesecurity_sweep_dependencies',
                'nonce'    => 'nullstatesecurity_sweep_dep_nonce',
                'button'   => 'Remove Fake Dependencies',
                'icon'     => 'dashicons-admin-plugins',
                'desc'     => 'Deletes known trojaned dependency files (e.g., fake Wordfence crypto backdoors) from the filesystem.',
                'alert'    => isset( $_GET['dep_swept'] ),
                'msg'      => 'Trojaned dependency sweep completed.'
            ),
            'transient' => array(
                'group'    => 'filesystem',
                'action'   => 'nullstatesecurity_sweep_transient_drops',
                'nonce'    => 'nullstatesecurity_sweep_transient_nonce',
                'button'   => 'Clean Transient Drops',
                'icon'     => 'dashicons-clock',
                'desc'     => 'Scans the web root and uploads directory for hidden dot-timestamp files (.123456789) left by transient drop-shell attacks and deletes them.',
                'alert'    => isset( $_GET['transient_swept'] ),
                'msg'      => 'Transient dropshell sweep completed. Hidden dot-files removed.'
            ),
            'db' => array(
                'group'    => 'database',
                'action'   => 'nullstatesecurity_sweep_db_ghosts',
                'nonce'    => 'nullstatesecurity_sweep_db_nonce',
                'button'   => 'Delete Ghost Admins',
                'icon'     => 'dashicons-database',
                'desc'     => 'Scans the database for known rogue administrator accounts created by attackers and deletes them.',
                'alert'    => isset( $_GET['db_swept'] ),
                'msg'      => 'Database ghost user sweep completed. Rogue admin accounts deleted.'
            ),
        );

        $groups = array(
            'filesystem' => array(
                'title' => __( 'File System Scans', 'nullstate-security' ),
                'desc'  => __( 'Deep sweeps of themes, plugins and uploads for injected malware.', 'nullstate-security' ),
            ),
            'database' => array(
                'title' => __( 'Database Scans', 'nullstate-security' ),
                'desc'  => __( 'Security checks against the WordPress database.', 'nullstate-security' ),
            ),
        );

        ?>
        <div class="wrap">
            <div class="max-w-full mx-auto py-6 sm:px-6 lg:px-8 font-sans">
                <div class="flex items-center justify-between mb-6 bg-white p-6 rounded-lg shadow-xs border border-gray-200 flex-wrap gap-4">
                    <div class="flex items-center">
                        <span class="dashicons dashicons-search text-indigo-600 mr-4" style="font-size:48px;width:48px;height:48px;"></span>
                        <div>
                            <h1 class="text-2xl font-extrabold text-gray-900"><?php esc_html_e( 'Manual Scans', 'nullstate-security' ); ?></h1>
                            <p class="text-sm text-gray-500"><?php esc_html_e( 'Run on-demand security sweeps to clean infected files and remove backdoors.', 'nullstate-security' ); ?></p>
                        </div>
                    </div>
                    <button id="run-all-scans" class="px-6 py-2 bg-indigo-600 text-white font-medium rounded shadow-xs hover:bg-indigo-700 transition">
                        <?php esc_html_e( 'Run All Scans', 'nullstate-security' ); ?>
                    </button>
                </div>

                <div id="scan-progress" class="hidden mb-6 bg-white p-4 rounded-lg shadow-xs border border-gray-200">
                    <div class="flex items-center gap-3">
                        <span class="text-sm font-medium text-gray-700"><?php esc_html_e( 'Running scans:', 'nullstate-security' ); ?></span>
                        <span id="progress-text" class="text-sm text-gray-600">0 / <?php echo count( $scans ); ?></span>
                    </div>
                    <div class="w-full bg-gray-200 rounded-full h-2.5 mt-2">
                        <div id="progress-bar" class="bg-indigo-600 h-2.5 rounded-full" style="width: 0%"></div>
                    </div>
                </div>

                <?php foreach ( $scans as $key => $scan ) : ?>
                    <?php if ( $scan['alert'] ) : ?>
                        <div class="mb-4 p-4 rounded-md bg-green-50 text-green-800 border border-green-200">
                            <p class="text-sm font-medium"><?php echo esc_html( $scan['msg'] ); ?></p>
                        </div>
                    <?php endif; ?>
                <?php endforeach; ?>

                <?php foreach ( $groups as $group_key => $group ) : ?>
                    <div class="mb-8">
                        <div class="flex items-baseline gap-3 mb-4">
                            <h2 class="text-lg font-bold text-gray-900"><?php echo esc_html( $group['title'] ); ?></h2>
                            <p class="text-xs text-gray-400"><?php echo esc_html( $group['desc'] ); ?></p>
                        </div>
                        <div class="grid grid-cols-1 md:grid-cols-2 gap-6" id="scan-cards">
                            <?php foreach ( $scans as $key => $scan ) : ?>
                                <?php if ( $scan['group'] !== $group_key ) { continue; } ?>
                                <div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200 flex flex-col justify-between" data-scan-key="<?php echo esc_attr( $key ); ?>">
                                    <div class="flex items-start gap-4">
                                        <span class="dashicons <?php echo esc_attr( $scan['icon'] ); ?> text-indigo-600 mt-1" style="font-size:28px;width:28px;height:28px;"></span>
                                        <div>
                                            <h3 class="text-base font-bold text-gray-900 mb-1"><?php echo esc_html( $scan['button'] ); ?></h3>
                                            <p class="text-sm text-gray-600 mb-4"><?php echo esc_html( $scan['desc'] ); ?></p>
                                        </div>
                                    </div>
                                    <form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post" class="scan-form" data-scan-key="<?php echo esc_attr( $key ); ?>">
                                        <input type="hidden" name="action" value="<?php echo esc_attr( $scan['action'] ); ?>">
                                        <?php wp_nonce_field( $scan['nonce'] ); ?>
                                        <button type="submit" class="w-full px-4 py-2 bg-indigo-600 text-white font-medium rounded shadow-xs hover:bg-indigo-700 transition disabled:opacity-50 scan-btn">
                                            <?php esc_html_e( 'Run Scan', 'nullstate-security' ); ?>
                                        </button>
                                    </form>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    </div>
                <?php endforeach; ?>

                <?php
                // Hook point for add-on scan cards.
                do_action( 'nullstatesecurity_scan_page_cards' );
                ?>
            </div>
        </div>
        <?php
    }

    /**
     * ===============================
     * 3. LOGS PAGE (redesigned table)
     * ===============================
     */
    public static function render_logs_page() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        $selected_date = isset( $_GET['log_date'] ) ? sanitize_text_field( wp_unslash( $_GET['log_date'] ) ) : gmdate( 'Y-m-d' );
        $per_page      = isset( $_GET['per_page'] ) ? intval( $_GET['per_page'] ) : 25;
        $current_page  = isset( $_GET['paged'] ) ? max( 1, intval( $_GET['paged'] ) ) : 1;

        $allowed_per_page = array( 10, 25, 50 );
        if ( ! in_array( $per_page, $allowed_per_page ) ) {
            $per_page = 25;
        }

        $log_data = self::get_logs_for_date( $selected_date, $current_page, $per_page );
        $logs = $log_data['logs'];
        $total_pages = $log_data['total_pages'];

        ?>
        <div class="wrap">
            <div class="max-w-full mx-auto py-6 sm:px-6 lg:px-8 font-sans">
                <div class="flex items-center justify-between mb-6 bg-white p-6 rounded-lg shadow-xs border border-gray-200 flex-wrap gap-4">
                    <div class="flex items-center">
                        <span class="dashicons dashicons-list-view text-indigo-600 mr-4" style="font-size:48px;width:48px;height:48px;"></span>
                        <div>
                            <h1 class="text-2xl font-extrabold text-gray-900">Forensic Logs</h1>
                            <p class="text-sm text-gray-500">View and paginate through security events.</p>
                        </div>
                    </div>
                    <div class="flex flex-wrap gap-3 items-center">
                        <form method="get" class="flex flex-wrap gap-2 items-center">
                            <input type="hidden" name="page" value="nullstatesecurity-logs">
                            <label class="text-sm text-gray-600">Date:</label>
                            <input type="date" name="log_date" value="<?php echo esc_attr( $selected_date ); ?>" class="px-3 py-1 border border-gray-300 rounded-md">
                            <label class="text-sm text-gray-600 ml-2">Per page:</label>
                            <select name="per_page" class="px-3 py-1 border border-gray-300 rounded-md">
                                <?php foreach ( $allowed_per_page as $val ) : ?>
                                    <option value="<?php echo esc_attr( $val ); ?>" <?php selected( $per_page, $val ); ?>><?php echo esc_html( $val ); ?></option>
                                <?php endforeach; ?>
                            </select>
                            <button type="submit" class="px-4 py-1 bg-gray-800 text-white rounded shadow-xs hover:bg-gray-900 transition">Filter</button>
                        </form>
                    </div>
                </div>

                <div class="bg-white rounded-lg shadow-xs border border-gray-200 overflow-hidden">
                    <?php if ( empty( $logs ) ) : ?>
                        <div class="p-12 text-center">
                            <svg class="mx-auto h-12 w-12 text-gray-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                            </svg>
                            <h3 class="mt-2 text-sm font-medium text-gray-900">No logs for <?php echo esc_html( $selected_date ); ?></h3>
                            <p class="mt-1 text-sm text-gray-500">No security events were recorded on this date.</p>
                        </div>
                    <?php else : ?>
                        <div class="overflow-x-auto">
                            <table class="min-w-full divide-y divide-gray-200 m-0">
                                <thead class="bg-gray-50">
                                    <tr>
                                        <th class="px-6 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">Time (UTC)</th>
                                        <th class="px-6 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">IP Address</th>
                                        <th class="px-6 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">Event</th>
                                        <th class="px-6 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">URI &amp; Details</th>
                                    </tr>
                                </thead>
                                <tbody class="bg-white divide-y divide-gray-200">
                                    <?php foreach ( $logs as $log ) : ?>
                                        <tr class="hover:bg-gray-50">
                                            <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500"><?php echo esc_html( $log['timestamp'] ?? 'N/A' ); ?></td>
                                            <td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900"><?php echo esc_html( $log['ip'] ?? 'N/A' ); ?></td>
                                            <td class="px-6 py-4 whitespace-nowrap">
                                                <span class="px-2.5 py-1 inline-flex text-xs leading-5 font-semibold rounded-full bg-red-100 text-red-800 border border-red-200">
                                                    <?php echo esc_html( str_replace( '_', ' ', $log['event_type'] ?? 'UNKNOWN' ) ); ?>
                                                </span>
                                            </td>
                                            <td class="px-6 py-4 text-sm text-gray-500">
                                                <div class="mb-2">
                                                    <code class="bg-gray-100 text-pink-600 border border-gray-200 px-2 py-1 rounded text-xs break-all"><?php echo esc_html( $log['request_uri'] ?? 'N/A' ); ?></code>
                                                </div>
                                                <pre class="bg-gray-900 text-green-400 p-3 rounded-md text-xs overflow-x-auto m-0 shadow-inner max-h-48 overflow-y-auto"><?php 
                                                    if ( isset( $log['details'] ) && is_array( $log['details'] ) ) {
                                                        echo esc_html( wp_json_encode( $log['details'], JSON_PRETTY_PRINT ) ); 
                                                    } else {
                                                        echo 'None';
                                                    }
                                                ?></pre>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                        <?php if ( $total_pages > 1 ) : ?>
                            <div class="px-6 py-3 bg-gray-50 border-t border-gray-200 flex items-center justify-between">
                                <span class="text-sm text-gray-500">Page <?php echo esc_html( $current_page ); ?> of <?php echo esc_html( $total_pages ); ?></span>
                                <div class="flex gap-2">
                                    <?php if ( $current_page > 1 ) : ?>
                                        <a href="<?php echo esc_url( add_query_arg( array( 'paged' => $current_page - 1, 'log_date' => $selected_date, 'per_page' => $per_page ) ) ); ?>" class="px-3 py-1 bg-white border border-gray-300 rounded shadow-xs text-sm hover:bg-gray-50">Prev</a>
                                    <?php endif; ?>
                                    <?php if ( $current_page < $total_pages ) : ?>
                                        <a href="<?php echo esc_url( add_query_arg( array( 'paged' => $current_page + 1, 'log_date' => $selected_date, 'per_page' => $per_page ) ) ); ?>" class="px-3 py-1 bg-white border border-gray-300 rounded shadow-xs text-sm hover:bg-gray-50">Next</a>
                                    <?php endif; ?>
                                </div>
                            </div>
                        <?php endif; ?>
                    <?php endif; ?>
                </div>
            </div>
        </div>
        <?php
    }

    /**
     * ===============================
     * 4. SETTINGS PAGE
     * ===============================
     */
    public static function render_settings_page() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        if ( isset( $_POST['submit_nullstatesecurity_settings'] ) && check_admin_referer( 'nullstatesecurity_settings_nonce', 'nullstatesecurity_settings_nonce' ) ) {
            update_option( 'nullstatesecurity_enable_xmlrpc', isset( $_POST['nullstatesecurity_enable_xmlrpc'] ) ? 'yes' : 'no' );
            update_option( 'nullstatesecurity_enable_useragent_bouncer', isset( $_POST['nullstatesecurity_enable_useragent_bouncer'] ) ? 'yes' : 'no' );
            update_option( 'nullstatesecurity_enable_login_error_hide', isset( $_POST['nullstatesecurity_enable_login_error_hide'] ) ? 'yes' : 'no' );
            update_option( 'nullstatesecurity_bruteforce_threshold', isset( $_POST['nullstatesecurity_bruteforce_threshold'] ) ? intval( wp_unslash( $_POST['nullstatesecurity_bruteforce_threshold'] ) ) : 5 );
            update_option( 'nullstatesecurity_lockout_duration', isset( $_POST['nullstatesecurity_lockout_duration'] ) ? intval( wp_unslash( $_POST['nullstatesecurity_lockout_duration'] ) ) : 15 );
            update_option( 'nullstatesecurity_ip_whitelist', isset( $_POST['nullstatesecurity_ip_whitelist'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_ip_whitelist'] ) ) : '' );
            update_option( 'nullstatesecurity_trusted_proxies', isset( $_POST['nullstatesecurity_trusted_proxies'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_trusted_proxies'] ) ) : '' );

            // IP Blacklist - parse the comma-separated list into an array of
            // valid public IPs (private/local addresses are rejected).
            $blacklist_ips = array();
            if ( isset( $_POST['nullstatesecurity_ip_blacklist'] ) ) {
                $blacklist_raw = isset( $_POST['nullstatesecurity_ip_blacklist'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_ip_blacklist'] ) ) : '';
                foreach ( array_map( 'trim', explode( ',', $blacklist_raw ) ) as $ip ) {
                    if ( '' !== $ip && filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
                        $blacklist_ips[] = $ip;
                    }
                }
            }
            NULLSTATESECURITY_Multisite::update( 'nullstatesecurity_ip_blacklist', array_values( array_unique( $blacklist_ips ) ) );

            // Country blocking - comma-separated ISO country codes.
            $blocked_countries = array();
            if ( isset( $_POST['nullstatesecurity_blocked_countries'] ) ) {
                $countries_raw = isset( $_POST['nullstatesecurity_blocked_countries'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_blocked_countries'] ) ) : '';
                foreach ( array_map( 'trim', explode( ',', $countries_raw ) ) as $cc ) {
                    $cc = strtoupper( $cc );
                    if ( 2 === strlen( $cc ) && ctype_alpha( $cc ) ) {
                        $blocked_countries[] = $cc;
                    }
                }
            }
            NULLSTATESECURITY_Multisite::update( 'nullstatesecurity_blocked_countries', array_values( array_unique( $blocked_countries ) ) );

            // AbuseIPDB API key (optional, for threat scores in IP lookups).
            NULLSTATESECURITY_Multisite::update( 'nullstatesecurity_abuseipdb_key', isset( $_POST['nullstatesecurity_abuseipdb_key'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_abuseipdb_key'] ) ) : '' );

            // Two-factor authentication (free).
            update_option( 'nullstatesecurity_enable_2fa', isset( $_POST['nullstatesecurity_enable_2fa'] ) ? 'yes' : 'no' );
            update_option( 'nullstatesecurity_force_2fa', isset( $_POST['nullstatesecurity_force_2fa'] ) ? 'yes' : 'no' );

            // WPScan API token (optional, for the vulnerability scanner).
            update_option( 'nullstatesecurity_wpscan_token', isset( $_POST['nullstatesecurity_wpscan_token'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_wpscan_token'] ) ) : '' );

            // Recompute cached analytics after settings change.
            if ( class_exists( 'NULLSTATESECURITY_Security_Score' ) ) {
                NULLSTATESECURITY_Security_Score::clear_cache();
            }
            delete_transient( 'nullstatesecurity_dashboard_stats' );

            echo '<div class="notice notice-success is-dismissible"><p>Settings saved.</p></div>';
        }

        $enable_xmlrpc            = get_option( 'nullstatesecurity_enable_xmlrpc', 'no' );
        $enable_useragent_bouncer = get_option( 'nullstatesecurity_enable_useragent_bouncer', 'yes' );
        $enable_login_error_hide  = get_option( 'nullstatesecurity_enable_login_error_hide', 'yes' );
        $bruteforce_threshold     = get_option( 'nullstatesecurity_bruteforce_threshold', 5 );
        $lockout_duration         = get_option( 'nullstatesecurity_lockout_duration', 15 );
        $ip_whitelist             = get_option( 'nullstatesecurity_ip_whitelist', '' );
        $ip_blacklist             = NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_blacklist', array() );
        $ip_blacklist_display     = implode( ', ', (array) $ip_blacklist );
        $blocked_countries        = NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_blocked_countries', array() );
        $blocked_countries_display = implode( ', ', (array) $blocked_countries );
        $abuseipdb_key            = (string) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_abuseipdb_key', '' );
        $trusted_proxies          = get_option( 'nullstatesecurity_trusted_proxies', '' );

        ?>
        <div class="wrap">
            <div class="max-w-full mx-auto py-6 sm:px-6 lg:px-8 font-sans">
                <div class="flex items-center mb-6 bg-white p-6 rounded-lg shadow-xs border border-gray-200">
                    <span class="dashicons dashicons-admin-generic text-indigo-600 mr-4" style="font-size:48px;width:48px;height:48px;"></span>
                    <div>
                        <h1 class="text-2xl font-extrabold text-gray-900">Settings</h1>
                        <p class="text-sm text-gray-500">Configure NullState Security™ to match your security needs.</p>
                    </div>
                </div>

                <form method="post" class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
                    <?php wp_nonce_field( 'nullstatesecurity_settings_nonce', 'nullstatesecurity_settings_nonce' ); ?>

                    <div class="space-y-6">
                        <div class="flex items-center justify-between border-b border-gray-200 pb-4">
                            <div>
                                <h3 class="text-lg font-medium text-gray-900">Disable XML-RPC <?php nullstatesecurity_tooltip( __( 'Blocks the XML-RPC endpoint used for pingbacks and brute-force amplification attacks.', 'nullstate-security' ), 'core-hardening' ); ?></h3>
                                <p class="text-sm text-gray-500">Blocks XML-RPC endpoints to prevent brute-force and amplification attacks. (Recommended: ON)</p>
                            </div>
                            <label class="relative inline-flex items-center cursor-pointer">
                                <input type="checkbox" name="nullstatesecurity_enable_xmlrpc" value="yes" class="sr-only peer" <?php checked( $enable_xmlrpc, 'yes' ); ?>>
                                <div class="w-11 h-6 bg-gray-200 peer-focus:ring-2 peer-focus:ring-blue-300 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-0.5 after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-blue-600"></div>
                            </label>
                        </div>

                        <div class="flex items-center justify-between border-b border-gray-200 pb-4">
                            <div>
                                <h3 class="text-lg font-medium text-gray-900">User-Agent Bouncer</h3>
                                <p class="text-sm text-gray-500">Blocks known malicious scanners and bots (e.g., Nuclei, sqlmap).</p>
                            </div>
                            <label class="relative inline-flex items-center cursor-pointer">
                                <input type="checkbox" name="nullstatesecurity_enable_useragent_bouncer" value="yes" class="sr-only peer" <?php checked( $enable_useragent_bouncer, 'yes' ); ?>>
                                <div class="w-11 h-6 bg-gray-200 peer-focus:ring-2 peer-focus:ring-blue-300 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-0.5 after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-blue-600"></div>
                            </label>
                        </div>

                        <div class="flex items-center justify-between border-b border-gray-200 pb-4">
                            <div>
                                <h3 class="text-lg font-medium text-gray-900">Hide Login Errors</h3>
                                <p class="text-sm text-gray-500">Displays a generic "Invalid login credentials" error to prevent username enumeration.</p>
                            </div>
                            <label class="relative inline-flex items-center cursor-pointer">
                                <input type="checkbox" name="nullstatesecurity_enable_login_error_hide" value="yes" class="sr-only peer" <?php checked( $enable_login_error_hide, 'yes' ); ?>>
                                <div class="w-11 h-6 bg-gray-200 peer-focus:ring-2 peer-focus:ring-blue-300 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-0.5 after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-blue-600"></div>
                            </label>
                        </div>

                        <div class="border-b border-gray-200 pb-4">
                            <h3 class="text-lg font-medium text-gray-900">Brute-Force Threshold <?php nullstatesecurity_tooltip( __( 'Number of failed logins from the same IP before it is temporarily locked out.', 'nullstate-security' ), 'brute-force-protection' ); ?></h3>
                            <p class="text-sm text-gray-500 mb-2">Number of failed login attempts before IP is temporarily blocked.</p>
                            <input type="number" name="nullstatesecurity_bruteforce_threshold" value="<?php echo esc_attr( $bruteforce_threshold ); ?>" min="1" max="20" class="w-24 px-3 py-2 border border-gray-300 rounded-md">
                            <span class="ml-2 text-sm text-gray-500">attempts</span>
                        </div>

                        <div class="border-b border-gray-200 pb-4">
                            <h3 class="text-lg font-medium text-gray-900">Lockout Duration</h3>
                            <p class="text-sm text-gray-500 mb-2">How long (in minutes) an IP remains blocked after exceeding the threshold.</p>
                            <input type="number" name="nullstatesecurity_lockout_duration" value="<?php echo esc_attr( $lockout_duration ); ?>" min="1" max="1440" class="w-24 px-3 py-2 border border-gray-300 rounded-md">
                            <span class="ml-2 text-sm text-gray-500">minutes</span>
                        </div>

                        <div class="border-b border-gray-200 pb-4">
                            <h3 class="text-lg font-medium text-gray-900">IP Blacklist <?php nullstatesecurity_tooltip( __( 'Blocked IPs receive a 403 response. Add addresses found in your forensic logs.', 'nullstate-security' ), 'ip-blacklist' ); ?></h3>
                            <p class="text-sm text-gray-500 mb-2">Comma-separated IP addresses that are blocked from accessing the site.</p>
                            <input type="text" name="nullstatesecurity_ip_blacklist" value="<?php echo esc_attr( $ip_blacklist_display ); ?>" placeholder="192.168.1.50, 10.0.0.7" class="w-full px-3 py-2 border border-gray-300 rounded-md">
                            <p class="text-xs text-gray-400 mt-1">Only valid IPv4/IPv6 addresses are saved. Blocked visitors receive a 403 response.</p>

                            <!-- Bulk import / export -->
                            <div class="mt-4 flex flex-wrap items-center gap-3 border border-gray-200 rounded-lg p-4 bg-gray-50">
                                <div>
                                    <p class="text-sm font-medium text-gray-700"><?php esc_html_e( 'Bulk Import / Export', 'nullstate-security' ); ?></p>
                                    <p class="text-xs text-gray-400 mt-0.5"><?php esc_html_e( 'CSV format, one IP per line.', 'nullstate-security' ); ?></p>
                                </div>
                                <div class="flex flex-wrap items-center gap-3">
                                    <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                                        <input type="hidden" name="action" value="nullstatesecurity_export_blacklist">
                                        <?php wp_nonce_field( 'nullstatesecurity_export_blacklist' ); ?>
                                        <button type="submit" class="px-4 py-2 text-sm font-medium text-gray-700 border border-gray-300 rounded-md hover:bg-gray-100"><?php esc_html_e( 'Export CSV', 'nullstate-security' ); ?></button>
                                    </form>
                                    <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" enctype="multipart/form-data" class="flex flex-wrap items-center gap-2">
                                        <input type="hidden" name="action" value="nullstatesecurity_import_blacklist">
                                        <?php wp_nonce_field( 'nullstatesecurity_import_blacklist' ); ?>
                                        <input type="file" name="nullstatesecurity_blacklist_csv" accept=".csv,.txt" class="text-xs" required>
                                        <button type="submit" class="px-4 py-2 text-sm font-medium text-white bg-indigo-600 rounded-md hover:bg-indigo-700"><?php esc_html_e( 'Import CSV', 'nullstate-security' ); ?></button>
                                    </form>
                                </div>
                            </div>
                            <?php if ( isset( $_GET['imported'] ) ) : ?>
                                <p class="text-xs text-green-600 mt-2">
                                    <?php echo esc_html( sprintf(
                                        /* translators: 1: added count, 2: invalid count. */
                                        __( 'Import complete: %1$d IP(s) added, %2$d invalid line(s) skipped.', 'nullstate-security' ),
                                        isset( $_GET['added'] ) ? (int) $_GET['added'] : 0,
                                        isset( $_GET['invalid'] ) ? (int) $_GET['invalid'] : 0
                                    ) ); ?>
                                </p>
                            <?php elseif ( isset( $_GET['import_error'] ) ) : ?>
                                <p class="text-xs text-red-600 mt-2"><?php esc_html_e( 'Import failed: no valid CSV file was uploaded.', 'nullstate-security' ); ?></p>
                            <?php endif; ?>
                        </div>

                        <div class="border-b border-gray-200 pb-4">
                            <h3 class="text-lg font-medium text-gray-900">Country Blocking</h3>
                            <p class="text-sm text-gray-500 mb-2">Comma-separated ISO country codes to block (e.g., RU, CN, KP). Visitors from blocked countries receive a 403 response.</p>
                            <input type="text" name="nullstatesecurity_blocked_countries" value="<?php echo esc_attr( $blocked_countries_display ); ?>" placeholder="RU, CN, KP" class="w-full px-3 py-2 border border-gray-300 rounded-md">
                            <p class="text-xs text-gray-400 mt-1">Uses the MaxMind GeoLite2 Country database (assets/geoip/GeoLite2-Country.mmdb) with the free ip-api.com service as fallback. Logged-in admins and whitelisted IPs are never blocked; unresolvable visitors are allowed.</p>
                        </div>

                        <div class="border-b border-gray-200 pb-4">
                            <h3 class="text-lg font-medium text-gray-900">IP Lookup &amp; Threat Score <?php nullstatesecurity_tooltip( __( 'Adds ISP, location and AbuseIPDB threat-score details to the Live Traffic details modal.', 'nullstate-security' ), 'live-traffic' ); ?></h3>
                            <p class="text-sm text-gray-500 mb-2"><?php esc_html_e( 'AbuseIPDB API key (optional) - enables the threat score in IP lookups.', 'nullstate-security' ); ?></p>
                            <input type="text" name="nullstatesecurity_abuseipdb_key" value="<?php echo esc_attr( $abuseipdb_key ); ?>" placeholder="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" class="w-full px-3 py-2 border border-gray-300 rounded-md">
                            <p class="text-xs text-gray-400 mt-1"><?php esc_html_e( 'Get a free key at abuseipdb.com. Geolocation and ISP details work without a key.', 'nullstate-security' ); ?></p>
                        </div>

                        <div class="border-b border-gray-200 pb-4">
                            <h3 class="text-lg font-medium text-gray-900">IP Whitelist <?php nullstatesecurity_tooltip( __( 'Whitelisted IPs are never blocked by the firewall or country blocking.', 'nullstate-security' ), 'ip-whitelist' ); ?></h3>
                            <p class="text-sm text-gray-500 mb-2">Comma-separated IP addresses that will never be blocked (e.g., your office IP).</p>
                            <input type="text" name="nullstatesecurity_ip_whitelist" value="<?php echo esc_attr( $ip_whitelist ); ?>" placeholder="192.168.1.1, 10.0.0.5" class="w-full px-3 py-2 border border-gray-300 rounded-md">
                        </div>

                        <div class="border-b border-gray-200 pb-4">
                            <h3 class="text-lg font-medium text-gray-900">Trusted Proxies (for IP detection)</h3>
                            <p class="text-sm text-gray-500 mb-2">Comma-separated IPs of your reverse proxies (e.g., Cloudflare). If set, X-Forwarded-For will be trusted.</p>
                            <input type="text" name="nullstatesecurity_trusted_proxies" value="<?php echo esc_attr( $trusted_proxies ); ?>" placeholder="173.245.48.0/20, 103.21.244.0/22" class="w-full px-3 py-2 border border-gray-300 rounded-md">
                            <p class="text-xs text-gray-400 mt-1">Leave empty to use only REMOTE_ADDR (most secure).</p>
                        </div>

                        <!-- Two-Factor Authentication (free) -->
                        <div class="border-b border-gray-200 pb-4">
                            <div class="flex items-center justify-between">
                                <div>
                                    <h3 class="text-lg font-medium text-gray-900">Two-Factor Authentication <?php nullstatesecurity_tooltip( __( 'TOTP-based 2FA (Google Authenticator, Authy, â€¦) with backup codes. Users enable it from their profile page.', 'nullstate-security' ), 'two-factor-authentication' ); ?></h3>
                                    <p class="text-sm text-gray-500 mb-2">Add a time-based one-time password to every login.</p>
                                </div>
                                <label class="relative inline-flex items-center cursor-pointer">
                                    <input type="checkbox" name="nullstatesecurity_enable_2fa" value="yes" class="sr-only peer" <?php checked( get_option( 'nullstatesecurity_enable_2fa', 'no' ), 'yes' ); ?>>
                                    <div class="w-11 h-6 bg-gray-200 peer-focus:ring-2 peer-focus:ring-blue-300 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-0.5 after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-blue-600"></div>
                                </label>
                            </div>
                            <div class="flex items-center justify-between mt-2">
                                <span class="text-sm text-gray-600">Force 2FA for all users</span>
                                <label class="relative inline-flex items-center cursor-pointer">
                                    <input type="checkbox" name="nullstatesecurity_force_2fa" value="yes" class="sr-only peer" <?php checked( get_option( 'nullstatesecurity_force_2fa', 'no' ), 'yes' ); ?>>
                                    <div class="w-11 h-6 bg-gray-200 peer-focus:ring-2 peer-focus:ring-blue-300 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-0.5 after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-blue-600"></div>
                                </label>
                            </div>
                            <p class="text-xs text-gray-400 mt-2"><?php esc_html_e( 'When forced, users without 2FA set up will be prompted to enable it on their profile before logging in.', 'nullstate-security' ); ?></p>
                        </div>

                        <!-- Vulnerability scanner (free) -->
                        <div class="border-b border-gray-200 pb-4">
                            <h3 class="text-lg font-medium text-gray-900">Vulnerability Scanner <?php nullstatesecurity_tooltip( __( 'Scans plugins, themes and core for known vulnerabilities on the Scan page. A free WPScan API token enables detailed vulnerability data.', 'nullstate-security' ), 'vulnerability-scanner' ); ?></h3>
                            <p class="text-sm text-gray-500 mb-2"><?php esc_html_e( 'WPScan API token (optional) - enables detailed vulnerability checks.', 'nullstate-security' ); ?></p>
                            <input type="text" name="nullstatesecurity_wpscan_token" value="<?php echo esc_attr( get_option( 'nullstatesecurity_wpscan_token', '' ) ); ?>" placeholder="<?php esc_attr_e( 'Free token from wpscan.com', 'nullstate-security' ); ?>" class="w-full px-3 py-2 border border-gray-300 rounded-md">
                            <p class="text-xs text-gray-400 mt-1"><?php esc_html_e( 'Without a token, the scanner reports outdated plugins, themes and core instead.', 'nullstate-security' ); ?></p>
                        </div>

                        <div>
                            <button type="submit" name="submit_nullstatesecurity_settings" class="px-6 py-2 bg-gray-900 text-white font-medium rounded shadow-xs hover:bg-gray-800 transition">Save Settings</button>
                        </div>
                    </div>
                </form>
            </div>
        </div>
        <?php
    }

}
