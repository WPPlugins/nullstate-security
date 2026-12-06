<?php
/**
 * NullState Security module.
 *
 * @package NullStateSecurity
 * @since   3.4.2
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit; // Exit if accessed directly
}
/**
 * Uninstall handler for NullState WebGuard.
 * Cleans up all plugin options, transients, user meta, JSON data files and
 * data directories (all nullstatesecurity_* namespaced storage).
 */

// If uninstall.php is not called by WordPress, die.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
    exit;
}

// Stop any pending optional installation report when the plugin is removed.
wp_clear_scheduled_hook( 'nullstatesecurity_send_install_report' );

// ---------------------------------------------------------------------
// 1. Delete all plugin options from the database (nullstatesecurity_* namespace).
// ---------------------------------------------------------------------
$nullstatesecurity_options = array(
    // Core hardening / lockdown.
    'nullstatesecurity_emergency_lockdown',
    'nullstatesecurity_ip_blacklist',
    'nullstatesecurity_ip_whitelist',
    'nullstatesecurity_blocked_countries',
    'nullstatesecurity_abuseipdb_key',
    'nullstatesecurity_trusted_proxies',
    'nullstatesecurity_enable_xmlrpc',
    'nullstatesecurity_enable_useragent_bouncer',
    'nullstatesecurity_enable_login_error_hide',
    'nullstatesecurity_bruteforce_threshold',
    'nullstatesecurity_lockout_duration',

    // Passkey options.
    'nullstatesecurity_enable_passkeys',
    'nullstatesecurity_passkey_allow_password_fallback',
    'nullstatesecurity_passkey_require_for_admins',
    'nullstatesecurity_passkey_require_all',

    // AI Malware Scanner options.
    'nullstatesecurity_enable_ai_scanner',
    'nullstatesecurity_enable_ai_analysis',
    'nullstatesecurity_ai_auto_quarantine',
    'nullstatesecurity_ai_scheduled_scan',
    'nullstatesecurity_ai_scan_depth',
    'nullstatesecurity_ai_monthly_usage',
    'nullstatesecurity_ai_monthly_limit',
    'nullstatesecurity_ai_last_reset_month',
    'nullstatesecurity_ai_last_scan_id',
    'nullstatesecurity_ai_scan_last_completed',
    'nullstatesecurity_ai_db_version', // legacy MySQL schema marker – may not exist but safe

    // Device Fingerprinting & Behavioral Rate Limiting options.
    'nullstatesecurity_enable_fingerprinting',
    'nullstatesecurity_enable_behavioral_limiting',
    'nullstatesecurity_behavioral_threshold',
    'nullstatesecurity_behavioral_decay_rate',

    // Automated Remediation options.
    'nullstatesecurity_enable_auto_remediation',
    'nullstatesecurity_enable_auto_clean',
    'nullstatesecurity_enable_remediation_notifications',
    'nullstatesecurity_remediation_severity_threshold',
    'nullstatesecurity_remediation_backup_days',

    // Live Traffic options.
    'nullstatesecurity_enable_live_traffic',
    'nullstatesecurity_traffic_cap',
    'nullstatesecurity_traffic_exclude_ips',
    'nullstatesecurity_traffic_exclude_user_agents',

    // Threat Intelligence options.
    'nullstatesecurity_enable_threat_intel',
    'nullstatesecurity_threat_intel_auto_sync',
    'nullstatesecurity_threat_intel_last_sync',
    'nullstatesecurity_threat_intel_submitted_count',
    'nullstatesecurity_threat_intel_received_count',

    // Plugin version marker.
    'nullstatesecurity_version',

    // UI/UX.
    'nullstatesecurity_notifications',
    'nullstatesecurity_onboarding_completed',

    // 2FA / DDoS / Vulnerability scanner.
    'nullstatesecurity_enable_2fa',
    'nullstatesecurity_force_2fa',
    'nullstatesecurity_enable_ddos',
    'nullstatesecurity_wpscan_token',
    'nullstatesecurity_honeypot_blocked_count',
);

foreach ( $nullstatesecurity_options as $option ) {
    delete_option( $option );
}

// Multisite: also remove network-wide shared options.
if ( is_multisite() && function_exists( 'delete_site_option' ) ) {
    foreach ( array( 'nullstatesecurity_ip_blacklist', 'nullstatesecurity_ip_whitelist', 'nullstatesecurity_blocked_countries', 'nullstatesecurity_abuseipdb_key' ) as $site_option ) {
        delete_site_option( $site_option );
    }
}

global $wpdb;

// Catch any other nullstatesecurity_* option rows (including challenge fallbacks and
// anything added by future modules). Escape the underscore so only rows
// actually starting with "nullstatesecurity_" match.

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query( "DELETE FROM $wpdb->options WHERE option_name LIKE 'nullstatesecurity\_%'" );

// ---------------------------------------------------------------------
// 2. Delete forensic, quarantine and backup directories (nullstatesecurity-* names)
//    plus the consolidated storage directory (nullstate-security/).
// ---------------------------------------------------------------------
$upload_dir = wp_upload_dir();
$basedir    = trailingslashit( $upload_dir['basedir'] );

global $wp_filesystem;
if ( ! function_exists( 'WP_Filesystem' ) ) {
    require_once ABSPATH . 'wp-admin/includes/file.php';
}
WP_Filesystem();

foreach ( array( 'nullstatesecurity-forensics', 'nullstatesecurity-quarantine', 'nullstatesecurity-backups', 'nullstate-security' ) as $dir_name ) {
    $dir = $basedir . $dir_name . '/';
    if ( is_dir( $dir ) ) {
        $objects = scandir( $dir );
        if ( ! empty( $objects ) ) {
            foreach ( $objects as $object ) {
                if ( $object != '.' && $object != '..' ) {
                    $file_path = $dir . $object;
                    if ( is_file( $file_path ) || is_link( $file_path ) ) {
                        wp_delete_file( $file_path );
                    }
                }
            }
        }
        $wp_filesystem->rmdir( $dir );
    }
}

// ---------------------------------------------------------------------
// 3. Delete the nullstatesecurity-*.json data files.
// ---------------------------------------------------------------------
foreach ( array(
    'nullstatesecurity-ai-scanner.json',
    'nullstatesecurity-fingerprints.json',
    'nullstatesecurity-remediation.json',
    'nullstatesecurity-backups.json',
    'nullstatesecurity-live-traffic.json',
    'nullstatesecurity-threat-intel.json',
    'nullstatesecurity-remediation-mail.log',
) as $file_name ) {
    $file = $basedir . $file_name;
    if ( file_exists( $file ) ) {
        wp_delete_file( $file );
    }
}

// ---------------------------------------------------------------------
// 4. Clean up nullstatesecurity_* transients (stored as _transient_ rows in options).
// ---------------------------------------------------------------------
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query( "DELETE FROM $wpdb->options WHERE option_name LIKE '_transient_nullstatesecurity\_%' OR option_name LIKE '_transient_timeout_nullstatesecurity\_%'" );

// ---------------------------------------------------------------------
// 5. Clean up passkey user meta, dark-mode preference and leftover
//    brute-force rows.
// ---------------------------------------------------------------------
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query( "DELETE FROM $wpdb->usermeta WHERE meta_key = 'nullstatesecurity_passkeys'" );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query( "DELETE FROM $wpdb->usermeta WHERE meta_key = 'nullstatesecurity_dark_mode'" );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query( "DELETE FROM $wpdb->usermeta WHERE meta_key = 'nullstatesecurity_2fa_secret' OR meta_key = 'nullstatesecurity_2fa_enabled' OR meta_key = 'nullstatesecurity_2fa_backup_codes' OR meta_key = 'nullstatesecurity_2fa_pending'" );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query( "DELETE FROM $wpdb->options WHERE option_name LIKE '%nullstatesecurity_bf_%'" );

// Final safety net: flush any cached option/transient data.
wp_cache_flush();
