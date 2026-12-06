<?php
/**
 * Optional, minimal installation reporting for the WordPress.org listing.
 *
 * @package NullStateSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class NULLSTATESECURITY_Install_Reporting {
	const ENABLED_OPTION = 'nullstatesecurity_install_reporting_enabled';
	const ID_OPTION      = 'nullstatesecurity_install_reporting_id';
	const SENT_OPTION    = 'nullstatesecurity_install_reporting_version';
	const RETRY_OPTION   = 'nullstatesecurity_install_reporting_retry';
	const CRON_HOOK      = 'nullstatesecurity_send_install_report';
	const API_URL        = 'https://api.nullstatesecurity.net/index.php?route=wporg-install';

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'add_settings_page' ) );
		add_action( 'admin_post_nullstatesecurity_save_reporting', array( __CLASS__, 'save_settings' ) );
		add_action( self::CRON_HOOK, array( __CLASS__, 'send_report' ) );
		add_action( 'admin_init', array( __CLASS__, 'schedule_if_needed' ) );
	}

	public static function add_settings_page() {
		add_options_page(
			__( 'WebGuard Reporting', 'nullstate-security' ),
			__( 'WebGuard Reporting', 'nullstate-security' ),
			'manage_options',
			'nullstatesecurity-reporting',
			array( __CLASS__, 'render_settings_page' )
		);
	}

	public static function render_settings_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$enabled = 'yes' === get_option( self::ENABLED_OPTION, 'no' );
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'NullState WebGuard reporting', 'nullstate-security' ); ?></h1>
			<?php if ( isset( $_GET['reporting_saved'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['reporting_saved'] ) ) ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Reporting preference saved.', 'nullstate-security' ); ?></p></div>
			<?php endif; ?>
			<p><?php esc_html_e( 'Optional usage reporting is off by default. If enabled, WebGuard sends only your site hostname, a random installation ID, and the plugin version to NullState Security once when enabled and once after each plugin version update. It never sends security events, visitor data, usernames, or license information. Turning it off stops future reports; reports already received by the service are not deleted.', 'nullstate-security' ); ?></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<?php wp_nonce_field( 'nullstatesecurity_save_reporting' ); ?>
				<input type="hidden" name="action" value="nullstatesecurity_save_reporting">
				<label><input type="checkbox" name="reporting_enabled" value="1" <?php checked( $enabled ); ?>> <?php esc_html_e( 'Share the limited installation information described above', 'nullstate-security' ); ?></label>
				<?php submit_button( __( 'Save reporting preference', 'nullstate-security' ) ); ?>
			</form>
		</div>
		<?php
	}

	public static function save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to change this setting.', 'nullstate-security' ) );
		}
		check_admin_referer( 'nullstatesecurity_save_reporting' );
		$enabled = isset( $_POST['reporting_enabled'] ) && '1' === sanitize_text_field( wp_unslash( $_POST['reporting_enabled'] ) );
		update_option( self::ENABLED_OPTION, $enabled ? 'yes' : 'no', false );
		if ( $enabled ) {
			self::ensure_install_id();
			self::schedule_report( 5 );
		} else {
			wp_clear_scheduled_hook( self::CRON_HOOK );
			delete_option( self::RETRY_OPTION );
		}
		wp_safe_redirect( add_query_arg( 'reporting_saved', '1', admin_url( 'options-general.php?page=nullstatesecurity-reporting' ) ) );
		exit;
	}

	public static function schedule_if_needed() {
		if ( 'yes' !== get_option( self::ENABLED_OPTION, 'yes' ) ) {
			return;
		}
		if ( get_option( self::SENT_OPTION, '' ) !== NULLSTATESECURITY_VERSION ) {
			self::ensure_install_id();
			self::schedule_report( 5 );
		}
	}

	private static function ensure_install_id() {
		$id = (string) get_option( self::ID_OPTION, '' );
		if ( ! preg_match( '/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i', $id ) ) {
			$id = strtolower( wp_generate_uuid4() );
			update_option( self::ID_OPTION, $id, false );
		}
		return $id;
	}

	private static function schedule_report( $delay ) {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_single_event( time() + max( 1, (int) $delay ), self::CRON_HOOK );
		}
	}

	public static function send_report() {
		if ( 'yes' !== get_option( self::ENABLED_OPTION, 'yes' ) ) {
			return;
		}
		$domain = wp_parse_url( home_url(), PHP_URL_HOST );
		if ( ! is_string( $domain ) || '' === $domain ) {
			self::retry();
			return;
		}
		$response = wp_remote_post(
			self::API_URL,
			array(
				'timeout'     => 8,
				'redirection' => 0,
				'blocking'    => true,
				'sslverify'   => true,
				'headers'     => array( 'Content-Type' => 'application/json' ),
				'body'        => wp_json_encode( array(
					'install_id' => self::ensure_install_id(),
					'domain'     => strtolower( $domain ),
					'version'    => NULLSTATESECURITY_VERSION,
				) ),
			)
		);
		if ( is_wp_error( $response ) || 200 > (int) wp_remote_retrieve_response_code( $response ) || 300 <= (int) wp_remote_retrieve_response_code( $response ) ) {
			self::retry();
			return;
		}
		update_option( self::SENT_OPTION, NULLSTATESECURITY_VERSION, false );
		delete_option( self::RETRY_OPTION );
	}

	private static function retry() {
		$attempt = min( 8, (int) get_option( self::RETRY_OPTION, 0 ) + 1 );
		update_option( self::RETRY_OPTION, $attempt, false );
		self::schedule_report( min( DAY_IN_SECONDS, 60 * ( 2 ** $attempt ) ) );
	}
}

NULLSTATESECURITY_Install_Reporting::init();
