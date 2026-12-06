<?php
/**
 * Plugin Name: NullState WebGuard
 * Description: WordPress security hardening, threat interception, forensic logging, live traffic monitoring, two-factor authentication, and vulnerability scanning.
 * Version:     3.4.8
 * Author:      NullState Security
 * Author URI:  https://nullstatesecurity.net
 * License:     GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: nullstate-security
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit; // Exit if accessed directly
}

// Define Plugin Constants
define( 'NULLSTATESECURITY_VERSION', '3.4.8' );
define( 'NULLSTATESECURITY_PATH', plugin_dir_path( __FILE__ ) );

// Storage directory (wp-content/uploads/nullstate-security/) for JSON data
// files and forensic logs. Protected from web access on every request.
define( 'NULLSTATESECURITY_STORAGE_DIR', wp_upload_dir()['basedir'] . '/nullstate-security/' );
define( 'NULLSTATESECURITY_STORAGE_URL', wp_upload_dir()['baseurl'] . '/nullstate-security/' );

/**
 * Documentation base URL (filterable so integrators can override it).
 *
 * @return string
 */
function nullstatesecurity_docs_url() {
    return apply_filters( 'nullstatesecurity_docs_url', 'https://nullstatesecurity.net/docs/' );
}

/**
 * Render a tooltip helper icon (used next to settings fields).
 *
 * @param string $text Tooltip explanation.
 * @param string $doc_slug Optional documentation slug appended to the docs URL.
 * @return void
 */
function nullstatesecurity_tooltip( $text, $doc_slug = '' ) {
    $link = '';
    if ( '' !== $doc_slug ) {
        $link = esc_url( trailingslashit( nullstatesecurity_docs_url() ) . $doc_slug );
    }
    printf(
        '<span class="nullstatesecurity-tooltip" tabindex="0" data-tooltip="%1$s" data-link="%2$s" data-link-text="%3$s"><span class="dashicons dashicons-editor-help"></span></span>',
        esc_attr( $text ),
        esc_attr( $link ),
        esc_attr__( 'Docs', 'nullstate-security' )
    );
}

// ============================================================
// Country blocking
// ============================================================

/**
 * Enforce the country blocklist on `init` (priority 0).
 *
 * Returns a 403 for requests originating from blocked countries. Logged-in
 * administrators and whitelisted IPs are never blocked (fail-open: when the
 * visitor's country cannot be resolved, the request is allowed).
 *
 * @return void
 */
add_action( 'init', 'nullstatesecurity_enforce_country_blocking', 0 );
function nullstatesecurity_enforce_country_blocking() {
    $blocked = (array) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_blocked_countries', array() );
    if ( empty( $blocked ) ) {
        return;
    }
    if ( wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_ajax() ) {
        return;
    }

    // Never block the site owner.
    if ( is_user_logged_in() && current_user_can( 'manage_options' ) ) {
        return;
    }

    $ip = class_exists( 'NULLSTATESECURITY_Forensic_Logger' ) && method_exists( 'NULLSTATESECURITY_Forensic_Logger', 'get_client_ip' )
        ? NULLSTATESECURITY_Forensic_Logger::get_client_ip()
        : ( isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '' );

    if ( '' === $ip ) {
        return;
    }

    // Respect the IP whitelist (comma-separated option).
    $whitelist = array_map( 'trim', explode( ',', (string) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_whitelist', '' ) ) );
    if ( in_array( $ip, $whitelist, true ) ) {
        return;
    }

    if ( class_exists( 'NULLSTATESECURITY_GeoIP' ) && NULLSTATESECURITY_GeoIP::is_country_blocked( $ip ) ) {
        status_header( 403 );
        wp_die(
            esc_html__( 'Access denied: requests from your country are blocked by the site administrator.', 'nullstate-security' ),
            'Forbidden',
            array( 'response' => 403 )
        );
    }
}

// Load All Modular Includes
require_once NULLSTATESECURITY_PATH . 'includes/class-forensic-logger.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-core-hardening.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-request-filter.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-c2-interceptor.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-rogue-script-blocker.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-brute-force-defender.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-user-agent-bouncer.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-advanced-payload-filter.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-admin-creation-lockdown.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-header-eval-shield.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-transient-dropshell-defender.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-non-php-inclusion-shield.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-xor-hex-defender.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-dynamic-header-rce-shield.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-cookie-autoload-defender.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-temp-directory-lockdown.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-remote-payload-interceptor.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-c2-spoofing-defender.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-js-fingerprint-shield.php';

// GeoIP lookups (country flags + country blocking)
require_once NULLSTATESECURITY_PATH . 'includes/class-geoip.php';

// Security scorecard + notification center
require_once NULLSTATESECURITY_PATH . 'includes/class-security-score.php';
require_once NULLSTATESECURITY_PATH . 'includes/class-notification-center.php';

// Multisite support (network-wide shared settings)
require_once NULLSTATESECURITY_PATH . 'includes/class-nullstatesecurity-multisite.php';

// Two-factor authentication (free)
require_once NULLSTATESECURITY_PATH . 'includes/class-2fa.php';

// Vulnerability scanner (free)
require_once NULLSTATESECURITY_PATH . 'includes/class-vulnerability-scanner.php';

// Optional, explicitly consented installation reporting.
require_once NULLSTATESECURITY_PATH . 'includes/class-install-reporting.php';

// Live Traffic Monitor
require_once NULLSTATESECURITY_PATH . 'includes/class-traffic-logger.php';
require_once NULLSTATESECURITY_PATH . 'admin/class-traffic-settings.php';

// Load Admin Dashboard (handles the main subpages)
require_once NULLSTATESECURITY_PATH . 'admin/class-admin-dashboard.php';

// Support page (contact details + soft pointer to nullstatesecurity.net)
require_once NULLSTATESECURITY_PATH . 'admin/class-support-page.php';

// Onboarding wizard (first-run setup, hidden page)
require_once NULLSTATESECURITY_PATH . 'admin/class-onboarding-wizard.php';

// Load Admin Modules – conditionally, only when needed
if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || ( isset( $_SERVER['REQUEST_METHOD'] ) && $_SERVER['REQUEST_METHOD'] === 'POST' ) ) {
    require_once NULLSTATESECURITY_PATH . 'admin/class-nullstatesecurity-lockdown-manager.php';
    require_once NULLSTATESECURITY_PATH . 'admin/class-nullstatesecurity-uploads-shield.php';
    require_once NULLSTATESECURITY_PATH . 'admin/class-nullstatesecurity-temp-purge.php';
    require_once NULLSTATESECURITY_PATH . 'admin/class-nullstatesecurity-session-terminator.php';
}
// IP blacklist is needed for front‑end enforcement, but init must run conditionally
require_once NULLSTATESECURITY_PATH . 'admin/class-nullstatesecurity-ip-blacklist.php';

/**
 * Activation hook: deploy .htaccess once, migrate legacy storage and set
 * default options.
 */
register_activation_hook( __FILE__, 'nullstatesecurity_activation_setup' );
function nullstatesecurity_activation_setup() {
    if ( class_exists( 'NULLSTATESECURITY_Core_Hardening' ) ) {
        NULLSTATESECURITY_Core_Hardening::enforce_uploads_htaccess();
    }

    // Migrate legacy WP Sentinel Guard (wpsg_*) storage to NullState (nullstatesecurity_*).
    $installed_version = get_option( 'nullstatesecurity_version', '0' );
    $legacy_exists     = nullstatesecurity_legacy_storage_exists();
    if ( version_compare( (string) $installed_version, '3.0.0', '<' ) || $legacy_exists ) {
        nullstatesecurity_migrate_legacy_storage();
    }

    // Migrate any nss_* / nss-* storage from releases before 3.4.6.
    nullstatesecurity_migrate_options();

    // Live Traffic Monitor – default options (all OFF).
    add_option( 'nullstatesecurity_enable_live_traffic', 'no' );
    add_option( 'nullstatesecurity_traffic_cap', 10000 );
    add_option( 'nullstatesecurity_traffic_exclude_ips', '' );
    add_option( 'nullstatesecurity_traffic_exclude_user_agents', '' );

    // Record the installed version (drives future migrations).
    update_option( 'nullstatesecurity_version', NULLSTATESECURITY_VERSION );

    // First-run onboarding: redirect admins to the wizard once.
    if ( ! get_option( 'nullstatesecurity_onboarding_completed', false ) ) {
        set_transient( 'nullstatesecurity_onboarding_redirect', 1, DAY_IN_SECONDS );
    }

    // Protect the storage directory.
    if ( function_exists( 'nullstatesecurity_protect_storage_dir' ) ) {
        nullstatesecurity_protect_storage_dir();
    }
}

/**
 * Whether legacy wpsg_* options still exist in the database.
 *
 * @return bool
 */
function nullstatesecurity_legacy_storage_exists() {
    global $wpdb;
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    return (bool) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE 'wpsg_%'" );
}

/**
 * Migrate all legacy WP Sentinel Guard storage (wpsg_*) to NullState (nullstatesecurity_*):
 * options, transients, user meta, JSON data files and data directories.
 * Old wpsg_* options are deleted after a successful migration.
 *
 * @return void
 */
function nullstatesecurity_migrate_legacy_storage() {
    global $wpdb;

    // -----------------------------------------------------------------
    // 1. Options: copy every wpsg_* option to its nullstatesecurity_* counterpart.
    // -----------------------------------------------------------------
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $rows = $wpdb->get_results(
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE 'wpsg_%'"
    );
    foreach ( (array) $rows as $row ) {
        $new_name = 'nullstatesecurity_' . substr( $row->option_name, 5 ); // 5 = strlen( 'wpsg_' )
        if ( get_option( $new_name, '__nullstatesecurity_not_set__' ) === '__nullstatesecurity_not_set__' ) {
            update_option( $new_name, maybe_unserialize( $row->option_value ) );
        }
    }

    // -----------------------------------------------------------------
    // 2. Transients: rename wpsg_ transients to nullstatesecurity_ via $wpdb.
    // -----------------------------------------------------------------
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query( "UPDATE {$wpdb->options} SET option_name = REPLACE( option_name, '_transient_wpsg_', '_transient_nullstatesecurity_' ) WHERE option_name LIKE '_transient_wpsg_%'" );
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query( "UPDATE {$wpdb->options} SET option_name = REPLACE( option_name, '_transient_timeout_wpsg_', '_transient_timeout_nullstatesecurity_' ) WHERE option_name LIKE '_transient_timeout_wpsg_%'" );

    // -----------------------------------------------------------------
    // 3. JSON data files: rename on disk into the storage directory.
    // -----------------------------------------------------------------
    global $wp_filesystem;
    if ( ! function_exists( 'WP_Filesystem' ) ) {
        require_once ABSPATH . 'wp-admin/includes/file.php';
    }
    WP_Filesystem();

    if ( ! is_dir( NULLSTATESECURITY_STORAGE_DIR ) ) {
        wp_mkdir_p( NULLSTATESECURITY_STORAGE_DIR );
    }

    $file_pairs = array(
        'wpsg-live-traffic.json' => NULLSTATESECURITY_STORAGE_DIR . 'nullstatesecurity-live-traffic.json',
    );

    foreach ( $file_pairs as $old_name => $new_path ) {
        $old_path = trailingslashit( wp_upload_dir()['basedir'] ) . $old_name;
        if ( $wp_filesystem->exists( $old_path ) && ! $wp_filesystem->exists( $new_path ) ) {
            $wp_filesystem->move( $old_path, $new_path );
        }
    }

    // -----------------------------------------------------------------
    // 4. Data directories: rename on disk (contents move with them).
    // -----------------------------------------------------------------
    $dir_pairs = array(
        'wpsg-forensics/' => NULLSTATESECURITY_STORAGE_DIR . 'forensics',
    );
    foreach ( $dir_pairs as $old_name => $new_path ) {
        $old_path = trailingslashit( wp_upload_dir()['basedir'] ) . $old_name;
        if ( $wp_filesystem->is_dir( $old_path ) && ! $wp_filesystem->is_dir( $new_path ) ) {
            $wp_filesystem->move( $old_path, $new_path );
        }
    }

    // -----------------------------------------------------------------
    // 5. Remove the old wpsg_* options (data was copied above).
    // -----------------------------------------------------------------
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'wpsg_%'" );

    // Direct SQL updates bypass the object cache – flush it.
    wp_cache_flush();

    if ( class_exists( 'NULLSTATESECURITY_Forensic_Logger' ) ) {
        NULLSTATESECURITY_Forensic_Logger::log_event( 'STORAGE_MIGRATED', array( 'from' => 'wpsg', 'to' => 'nullstatesecurity' ) );
    }
}

/**
 * Migrate options, transients, user meta and JSON data files that were
 * stored under the old `nss_*` / `nss-*` names (plugin releases before
 * 3.4.6) to the `nullstatesecurity_*` / `nullstatesecurity-*` names.
 *
 * The old names are referenced here on purpose – they are database keys
 * of previously released versions and are only used as migration source.
 *
 * @return void
 */
function nullstatesecurity_migrate_options() {
    global $wpdb;

    // -----------------------------------------------------------------
    // 1. Options: copy the known nss_* options to nullstatesecurity_*.
    // -----------------------------------------------------------------
    $old_options = array(
        'nss_version',
        'nss_enable_live_traffic',
        'nss_traffic_cap',
        'nss_traffic_exclude_ips',
        'nss_traffic_exclude_user_agents',
        'nss_ip_blacklist',
        'nss_ip_whitelist',
        'nss_blocked_countries',
        'nss_abuseipdb_key',
        'nss_trusted_proxies',
        'nss_enable_xmlrpc',
        'nss_enable_useragent_bouncer',
        'nss_enable_login_error_hide',
        'nss_bruteforce_threshold',
        'nss_lockout_duration',
        'nss_enable_2fa',
        'nss_force_2fa',
        'nss_wpscan_token',
        'nss_emergency_lockdown',
        'nss_onboarding_completed',
        'nss_notifications',
        'nss_ai_scan_last_completed',
        'nss_ai_db_version',
        'nss_enable_ddos',
        'nss_enable_fingerprinting',
        'nss_enable_behavioral_limiting',
        'nss_behavioral_threshold',
        'nss_behavioral_decay_rate',
        'nss_enable_auto_remediation',
        'nss_enable_auto_clean',
        'nss_enable_remediation_notifications',
        'nss_remediation_severity_threshold',
        'nss_remediation_backup_days',
        'nss_enable_threat_intel',
        'nss_threat_intel_auto_sync',
        'nss_threat_intel_last_sync',
        'nss_threat_intel_submitted_count',
        'nss_threat_intel_received_count',
        'nss_honeypot_blocked_count',
    );
    foreach ( $old_options as $old ) {
        $new = str_replace( 'nss_', 'nullstatesecurity_', $old );
        if ( get_option( $old ) !== false && get_option( $new ) === false ) {
            update_option( $new, get_option( $old ) );
            delete_option( $old );
        }
    }

    // -----------------------------------------------------------------
    // 2. Catch-all: migrate any other nss_* option rows (safety net).
    // -----------------------------------------------------------------
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $rows = $wpdb->get_results( "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE 'nss\_%'" );
    foreach ( (array) $rows as $row ) {
        $new_name = 'nullstatesecurity_' . substr( $row->option_name, 4 ); // 4 = strlen( 'nss_' )
        if ( get_option( $new_name, '__nullstatesecurity_not_set__' ) === '__nullstatesecurity_not_set__' ) {
            update_option( $new_name, maybe_unserialize( $row->option_value ) );
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->delete( $wpdb->options, array( 'option_name' => $row->option_name ), array( '%s' ) );
    }

    // -----------------------------------------------------------------
    // 3. Transients: rename nss_ transients (and their timeouts).
    // -----------------------------------------------------------------
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query( "UPDATE {$wpdb->options} SET option_name = REPLACE( option_name, '_transient_nss_', '_transient_nullstatesecurity_' ) WHERE option_name LIKE '_transient_nss\_%'" );
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query( "UPDATE {$wpdb->options} SET option_name = REPLACE( option_name, '_transient_timeout_nss_', '_transient_timeout_nullstatesecurity_' ) WHERE option_name LIKE '_transient_timeout_nss\_%'" );

    // -----------------------------------------------------------------
    // 4. User meta: rename nss_* meta keys.
    // -----------------------------------------------------------------
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
    $wpdb->query( "UPDATE {$wpdb->usermeta} SET meta_key = REPLACE( meta_key, 'nss_', 'nullstatesecurity_' ) WHERE meta_key LIKE 'nss\_%'" );

    // -----------------------------------------------------------------
    // 5. JSON data file: rename nss-live-traffic.json on disk.
    // -----------------------------------------------------------------
    global $wp_filesystem;
    if ( ! function_exists( 'WP_Filesystem' ) ) {
        require_once ABSPATH . 'wp-admin/includes/file.php';
    }
    WP_Filesystem();
    
    $old_json = trailingslashit( wp_upload_dir()['basedir'] ) . 'nullstate-security/nss-live-traffic.json';
    $new_json = NULLSTATESECURITY_STORAGE_DIR . 'nullstatesecurity-live-traffic.json';
    if ( $wp_filesystem->exists( $old_json ) && ! $wp_filesystem->exists( $new_json ) ) {
        $wp_filesystem->move( $old_json, $new_json );
    }

    // Direct SQL updates bypass the object cache – flush it.
    wp_cache_flush();
}

/**
 * One-time upgrade routine, run on `plugins_loaded` so existing sites
 * (which do not re-trigger the activation hook on update) also migrate
 * their stored options/transients/user meta to the new prefix.
 *
 * @return void
 */
function nullstatesecurity_maybe_migrate_prefix() {
    $installed_new = get_option( 'nullstatesecurity_version', '' );
    $installed_old = get_option( 'nss_version', '' ); // Old release marker (pre-3.4.6) – migration reference.
    $installed     = ( '' !== $installed_new ) ? $installed_new : ( ( '' !== $installed_old ) ? $installed_old : '0' );

    if ( version_compare( (string) $installed, '3.4.6', '<' ) ) {
        nullstatesecurity_migrate_options();
        update_option( 'nullstatesecurity_version', NULLSTATESECURITY_VERSION );
    }
}
add_action( 'plugins_loaded', 'nullstatesecurity_maybe_migrate_prefix', 9 );

/**
 * Deactivation hook: nothing scheduled by the free version – kept as a
 * safety hook for future use.
 */
register_deactivation_hook( __FILE__, 'nullstatesecurity_deactivation_cleanup' );
function nullstatesecurity_deactivation_cleanup() {
    // No-op in the free version.
}

// ============================================================
// Initialize Sentinel Modules
// ============================================================
add_action( 'plugins_loaded', function() {
    // --- CORE MODULES – ALWAYS LOADED ---
    NULLSTATESECURITY_Forensic_Logger::init();
    NULLSTATESECURITY_Core_Hardening::init();
    NULLSTATESECURITY_Request_Filter::init();
    NULLSTATESECURITY_C2_Interceptor::init();
    NULLSTATESECURITY_Rogue_Script_Blocker::init();
    NULLSTATESECURITY_Brute_Force_Defender::init();
    NULLSTATESECURITY_Admin_Dashboard::init();
    NULLSTATESECURITY_User_Agent_Bouncer::init();
    NULLSTATESECURITY_Advanced_Payload_Filter::init();
    NULLSTATESECURITY_Admin_Creation_Lockdown::init();
    NULLSTATESECURITY_Header_Eval_Shield::init();
    NULLSTATESECURITY_Transient_Dropshell_Defender::init();
    NULLSTATESECURITY_Non_PHP_Inclusion_Shield::init();
    NULLSTATESECURITY_XOR_Hex_Defender::init();
    NULLSTATESECURITY_Dynamic_Header_RCE_Shield::init();
    NULLSTATESECURITY_Cookie_Autoload_Defender::init();
    NULLSTATESECURITY_Temp_Directory_Lockdown::init();
    NULLSTATESECURITY_Remote_Payload_Interceptor::init();
    NULLSTATESECURITY_C2_Spoofing_Defender::init();
    NULLSTATESECURITY_JS_Fingerprint_Shield::init();

    // Two-factor authentication (free).
    NULLSTATESECURITY_Two_Factor::init();

    // Vulnerability scanner (free).
    NULLSTATESECURITY_Vulnerability_Scanner::init();

    // Live Traffic Monitor (free).
    NULLSTATESECURITY_Traffic_Logger::init();

    // --- ADMIN / AJAX MODULES – LOAD ONLY WHEN NEEDED ---
    if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || ( isset( $_SERVER['REQUEST_METHOD'] ) && $_SERVER['REQUEST_METHOD'] === 'POST' ) ) {
        NULLSTATESECURITY_Lockdown_Manager::init();
        NULLSTATESECURITY_Uploads_Shield::init();
        NULLSTATESECURITY_Temp_Purge::init();
        NULLSTATESECURITY_Session_Terminator::init();
        NULLSTATESECURITY_IP_Blacklist::init();
        NULLSTATESECURITY_Traffic_Settings::init();
    }

    // Onboarding wizard (hidden page, first-run only).
    NULLSTATESECURITY_Onboarding_Wizard::init();

    // Support page (submenu under NullState WebGuard).
    NULLSTATESECURITY_Support_Page::init();

    // Notification center (admin bar bell + dropdown).
    NULLSTATESECURITY_Notification_Center::init();

    // Multisite network settings (Network Admin → NullState WebGuard).
    NULLSTATESECURITY_Multisite::init();
});

// ============================================================
// Storage directory protection
// ============================================================

/**
 * Create the storage directory (if missing) and block direct web access
 * with an .htaccess rule and an empty index.php.
 *
 * @return void
 */
function nullstatesecurity_protect_storage_dir() {
    $dir = NULLSTATESECURITY_STORAGE_DIR;
    if ( ! is_dir( $dir ) ) {
        wp_mkdir_p( $dir );
    }
    if ( ! file_exists( $dir . '.htaccess' ) ) {
        file_put_contents( $dir . '.htaccess', "Deny from all\n" );
    }
    if ( ! file_exists( $dir . 'index.php' ) ) {
        file_put_contents( $dir . 'index.php', '<?php // Silence is golden.' );
    }
}
add_action( 'init', 'nullstatesecurity_protect_storage_dir' );
