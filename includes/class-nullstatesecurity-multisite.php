<?php
/**
 * Multisite support.
 *
 * When the plugin is network-activated, a set of "shared" options
 * (IP blacklist/whitelist, country blocking, AbuseIPDB key) is stored as
 * network-wide site options and read back on every subsite. All other
 * settings remain per-site.
 *
 * A network admin page (Network Admin → NullState Security™) mirrors the
 * IP/Country settings.
 *
 * @package NullStateSecurity
 * @since   3.2.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class NULLSTATESECURITY_Multisite
 */
class NULLSTATESECURITY_Multisite {

	/**
	 * Options shared network-wide when the plugin is network-activated.
	 *
	 * @return array
	 */
	public static function shared_options() {
		return array(
			'nullstatesecurity_ip_blacklist',
			'nullstatesecurity_ip_whitelist',
			'nullstatesecurity_blocked_countries',
			'nullstatesecurity_abuseipdb_key',
		);
	}

	/**
	 * Whether the plugin is network-activated on a Multisite network.
	 *
	 * @return bool
	 */
	public static function is_network_active() {
		if ( ! is_multisite() ) {
			return false;
		}
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		return is_plugin_active_for_network( 'nullstate-security/nullstate-security.php' );
	}

	/**
	 * Read an option – site option first when network-active and shared.
	 *
	 * @param string $option  Option name.
	 * @param mixed  $default Fallback value.
	 * @return mixed
	 */
	public static function get( $option, $default = '' ) {
		if ( self::is_network_active() && in_array( $option, self::shared_options(), true ) ) {
			$value = get_site_option( $option, '__nullstatesecurity_missing__' );
			if ( '__nullstatesecurity_missing__' !== $value ) {
				return $value;
			}
		}
		return get_option( $option, $default );
	}

	/**
	 * Write an option – site option when network-active and shared.
	 *
	 * @param string $option Option name.
	 * @param mixed  $value  New value.
	 * @return bool
	 */
	public static function update( $option, $value ) {
		if ( self::is_network_active() && in_array( $option, self::shared_options(), true ) ) {
			return update_site_option( $option, $value );
		}
		return update_option( $option, $value );
	}

	/**
	 * Delete an option – site option when network-active and shared.
	 *
	 * @param string $option Option name.
	 * @return bool
	 */
	public static function delete( $option ) {
		if ( self::is_network_active() && in_array( $option, self::shared_options(), true ) ) {
			return delete_site_option( $option );
		}
		return delete_option( $option );
	}

	/**
	 * Initialize network admin hooks.
	 *
	 * @return void
	 */
	public static function init() {
		if ( is_multisite() && current_user_can( 'manage_network_options' ) ) {
			add_action( 'network_admin_menu', array( __CLASS__, 'register_network_menu' ) );
			add_action( 'admin_post_nullstatesecurity_network_settings', array( __CLASS__, 'save_network_settings' ) );
		}
	}

	/**
	 * Register the network admin menu page.
	 *
	 * @return void
	 */
	public static function register_network_menu() {
		add_menu_page(
			__( 'NullState Security™', 'nullstate-security' ),
			__( 'NullState Security™', 'nullstate-security' ),
			'manage_network_options',
			'nullstatesecurity-network',
			array( __CLASS__, 'render_network_page' ),
			'dashicons-shield',
			99
		);
	}

	/**
	 * Render the network settings page.
	 *
	 * @return void
	 */
	public static function render_network_page() {
		if ( ! current_user_can( 'manage_network_options' ) ) {
			return;
		}

		$blacklist    = implode( "\n", (array) get_site_option( 'nullstatesecurity_ip_blacklist', array() ) );
		$whitelist    = (string) get_site_option( 'nullstatesecurity_ip_whitelist', '' );
		$countries    = implode( ', ', (array) get_site_option( 'nullstatesecurity_blocked_countries', array() ) );
		$abuseipdb    = (string) get_site_option( 'nullstatesecurity_abuseipdb_key', '' );
		?>
		<div class="wrap">
			<div class="max-w-full mx-auto py-6 sm:px-6 lg:px-8 font-sans">
				<div class="flex items-center mb-6 bg-white p-6 rounded-lg shadow-xs border border-gray-200">
					<span class="dashicons dashicons-shield text-indigo-600 mr-4" style="font-size:48px;width:48px;height:48px;"></span>
					<div>
						<h1 class="text-2xl font-extrabold text-gray-900"><?php esc_html_e( 'NullState Security™ – Network Settings', 'nullstate-security' ); ?></h1>
						<p class="text-sm text-gray-500"><?php esc_html_e( 'Firewall settings shared across the entire network.', 'nullstate-security' ); ?></p>
					</div>
				</div>

				<?php if ( isset( $_GET['updated'] ) ) : ?>
					<div class="mb-4 p-4 rounded-md bg-green-50 text-green-800 border border-green-200">
						<p class="text-sm font-medium"><?php esc_html_e( 'Network settings saved.', 'nullstate-security' ); ?></p>
					</div>
				<?php endif; ?>

				<?php if ( ! NULLSTATESECURITY_Multisite::is_network_active() ) : ?>
					<div class="mb-4 p-4 rounded-md bg-yellow-50 text-yellow-800 border border-yellow-200">
						<p class="text-sm font-medium"><?php esc_html_e( 'The plugin is not network-activated. These settings only take effect on subsites after network activation.', 'nullstate-security' ); ?></p>
					</div>
				<?php endif; ?>

				<div class="bg-white rounded-lg shadow-xs border border-gray-200 overflow-hidden mb-6">
					<div class="px-6 py-4 border-b border-gray-200">
						<h2 class="text-lg font-bold text-gray-900"><?php esc_html_e( 'Network-Wide Firewall Settings', 'nullstate-security' ); ?></h2>
						<p class="text-sm text-gray-500"><?php esc_html_e( 'These values are enforced on every subsite.', 'nullstate-security' ); ?></p>
					</div>
					<div class="p-6 space-y-5">
						<div>
							<label for="nullstatesecurity-ms-blacklist" class="block text-sm font-medium text-gray-700 mb-1"><?php esc_html_e( 'IP Blacklist (one IP per line)', 'nullstate-security' ); ?></label>
							<textarea id="nullstatesecurity-ms-blacklist" name="nullstatesecurity_blacklist" rows="5" class="w-full px-3 py-2 border border-gray-300 rounded-md font-mono text-sm"><?php echo esc_textarea( $blacklist ); ?></textarea>
						</div>
						<div>
							<label for="nullstatesecurity-ms-whitelist" class="block text-sm font-medium text-gray-700 mb-1"><?php esc_html_e( 'IP Whitelist (comma-separated)', 'nullstate-security' ); ?></label>
							<input type="text" id="nullstatesecurity-ms-whitelist" name="nullstatesecurity_whitelist" value="<?php echo esc_attr( $whitelist ); ?>" class="w-full px-3 py-2 border border-gray-300 rounded-md">
						</div>
						<div>
							<label for="nullstatesecurity-ms-countries" class="block text-sm font-medium text-gray-700 mb-1"><?php esc_html_e( 'Blocked Countries (comma-separated ISO codes)', 'nullstate-security' ); ?></label>
							<input type="text" id="nullstatesecurity-ms-countries" name="nullstatesecurity_countries" value="<?php echo esc_attr( $countries ); ?>" placeholder="RU, CN, KP" class="w-full px-3 py-2 border border-gray-300 rounded-md">
						</div>
						<div>
							<label for="nullstatesecurity-ms-abuseipdb" class="block text-sm font-medium text-gray-700 mb-1"><?php esc_html_e( 'AbuseIPDB API Key (optional)', 'nullstate-security' ); ?></label>
							<input type="text" id="nullstatesecurity-ms-abuseipdb" name="nullstatesecurity_abuseipdb_key" value="<?php echo esc_attr( $abuseipdb ); ?>" class="w-full px-3 py-2 border border-gray-300 rounded-md">
						</div>
						<div class="pt-2">
							<button type="submit" class="px-6 py-2 bg-indigo-600 text-white font-medium rounded shadow-xs hover:bg-indigo-700 transition"><?php esc_html_e( 'Save Network Settings', 'nullstate-security' ); ?></button>
						</div>
					</div>
				</form>
			</div>
		</div>
		<?php
	}

	/**
	 * Save the network settings (admin-post handler).
	 *
	 * @return void
	 */
	public static function save_network_settings() {
		if ( ! current_user_can( 'manage_network_options' ) || ! isset( $_POST['nullstatesecurity_network_settings_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['nullstatesecurity_network_settings_nonce'] ) ), 'nullstatesecurity_network_settings' ) ) {
			wp_die( 'Unauthorized.' );
		}

		// IP blacklist (one per line / comma-separated, validated).
		$blacklist = array();
		$raw = isset( $_POST['nullstatesecurity_blacklist'] ) ? sanitize_textarea_field( wp_unslash( $_POST['nullstatesecurity_blacklist'] ) ) : '';
		foreach ( preg_split( '/[\r\n,]+/', $raw ) as $ip ) {
			$ip = trim( $ip );
			if ( '' !== $ip && filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
				$blacklist[] = $ip;
			}
		}
		update_site_option( 'nullstatesecurity_ip_blacklist', array_values( array_unique( $blacklist ) ) );

		update_site_option( 'nullstatesecurity_ip_whitelist', isset( $_POST['nullstatesecurity_whitelist'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_whitelist'] ) ) : '' );

		// Country blocking (2-letter codes).
		$countries = array();
		if ( isset( $_POST['nullstatesecurity_countries'] ) ) {
			foreach ( array_map( 'trim', explode( ',', sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_countries'] ) ) ) ) as $cc ) {
				$cc = strtoupper( $cc );
				if ( 2 === strlen( $cc ) && ctype_alpha( $cc ) ) {
					$countries[] = $cc;
				}
			}
		}
		update_site_option( 'nullstatesecurity_blocked_countries', array_values( array_unique( $countries ) ) );

		update_site_option( 'nullstatesecurity_abuseipdb_key', isset( $_POST['nullstatesecurity_abuseipdb_key'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_abuseipdb_key'] ) ) : '' );

		wp_safe_redirect( add_query_arg( array( 'page' => 'nullstatesecurity-network', 'updated' => 'true' ), network_admin_url( 'admin.php' ) ) );
		exit;
	}
}
