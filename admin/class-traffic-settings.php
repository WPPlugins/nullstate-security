<?php
/**
 * Live traffic admin UI.
 *
 * NullState Security™ → Live Traffic: real-time request feed with filters,
 * pagination, IP blocking, request details, statistics and settings.
 *
 * All AJAX endpoints require manage_options + nonce.
 *
 * @package NullStateSecurity
 * @since   2.5.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class NULLSTATESECURITY_Traffic_Settings
 */
class NULLSTATESECURITY_Traffic_Settings {

	/**
	 * Initialize hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'register_submenu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_assets' ) );

		add_action( 'wp_ajax_nullstatesecurity_traffic_get_logs', array( __CLASS__, 'ajax_get_logs' ) );
		add_action( 'wp_ajax_nullstatesecurity_traffic_block_ip', array( __CLASS__, 'ajax_block_ip' ) );
		add_action( 'wp_ajax_nullstatesecurity_traffic_clear_logs', array( __CLASS__, 'ajax_clear_logs' ) );
		add_action( 'wp_ajax_nullstatesecurity_traffic_get_details', array( __CLASS__, 'ajax_get_details' ) );
		add_action( 'wp_ajax_nullstatesecurity_traffic_save_settings', array( __CLASS__, 'ajax_save_settings' ) );
	}

	/**
	 * Register the submenu page.
	 *
	 * @return void
	 */
	public static function register_submenu() {
		add_submenu_page(
			'nullstatesecurity-dashboard',
			'Live Traffic',
			'Live Traffic',
			'manage_options',
			'nullstatesecurity-traffic',
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Enqueue the traffic script on the Live Traffic page only.
	 *
	 * @param string $hook Current admin screen hook.
	 * @return void
	 */
	public static function enqueue_assets( $hook ) {
		if ( 'nullstate-security_page_nullstatesecurity-traffic' !== $hook ) {
			return;
		}

		wp_enqueue_script(
			'nullstatesecurity-traffic',
			plugin_dir_url( dirname( __DIR__ ) ) . 'nullstate-security/assets/js/traffic.js',
			array(),
			NULLSTATESECURITY_VERSION,
			true
		);

		wp_localize_script( 'nullstatesecurity-traffic', 'nullstatesecurity_traffic', array(
			'ajax_url' => admin_url( 'admin-ajax.php' ),
			'nonce'    => wp_create_nonce( 'nullstatesecurity_traffic_nonce' ),
			'per_page' => 50,
			'poll_ms'  => 5000,
			'i18n'     => array(
				'block_confirm'  => __( 'Block this IP address? It will be added to the IP blacklist.', 'nullstate-security' ),
				'clear_confirm'  => __( 'Clear all traffic logs?', 'nullstate-security' ),
				'no_results'     => __( 'No traffic logged yet.', 'nullstate-security' ),
				'pause'          => __( 'Pause Auto-Refresh', 'nullstate-security' ),
				'resume'         => __( 'Resume Auto-Refresh', 'nullstate-security' ),
			),
		) );
	}

	/**
	 * Render a classification badge.
	 *
	 * @param string $classification human|bot|attack|authenticated.
	 * @return string
	 */
	public static function classification_badge( $classification ) {
		$map = array(
			'human'          => array( 'bg-green-100 text-green-800 border-green-200', 'Human' ),
			'bot'            => array( 'bg-gray-100 text-gray-600 border-gray-200', 'Bot' ),
			'attack'         => array( 'bg-red-100 text-red-800 border-red-200', 'Attack' ),
			'authenticated'  => array( 'bg-blue-100 text-blue-800 border-blue-200', 'Auth' ),
		);
		if ( ! isset( $map[ $classification ] ) ) {
			return '<span class="px-2 py-0.5 text-xs rounded-full bg-gray-100 text-gray-600 border border-gray-200">—</span>';
		}
		list( $cls, $label ) = $map[ $classification ];
		return '<span class="px-2 py-0.5 text-xs font-semibold rounded-full border ' . $cls . '">' . $label . '</span>';
	}

	/**
	 * Render the Live Traffic admin page.
	 *
	 * @return void
	 */
	public static function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$enabled = NULLSTATESECURITY_Traffic_Logger::is_enabled();
		?>
		<div class="wrap">
			<div class="max-w-full mx-auto py-6 sm:px-6 lg:px-8 font-sans">
				<div class="flex items-center mb-6 bg-white p-6 rounded-lg shadow-xs border border-gray-200">
					<span class="dashicons dashicons-rss text-indigo-600 mr-4" style="font-size:48px;width:48px;height:48px;"></span>
					<div>
						<h1 class="text-2xl font-extrabold text-gray-900">Live Traffic Monitor</h1>
						<p class="text-sm text-gray-500">Real-time view of every request to your site. Auto-refreshes every 5 seconds.</p>
					</div>
				</div>

				<?php if ( ! $enabled ) : ?>
					<div class="bg-yellow-50 border border-yellow-200 p-4 rounded-md mb-6">
						<p class="text-yellow-800">Live traffic monitoring is currently <strong>disabled</strong>. Enable it below to start logging requests.</p>
					</div>
				<?php endif; ?>

				<!-- Stats -->
				<div class="grid grid-cols-1 md:grid-cols-4 gap-6 mb-6" id="nullstatesecurity-traffic-stats">
					<div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
						<p class="text-sm text-gray-500">Total Requests</p>
						<p class="text-2xl font-bold text-gray-900 mt-1">–</p>
					</div>
					<div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
						<p class="text-sm text-gray-500">Unique IPs</p>
						<p class="text-2xl font-bold text-gray-900 mt-1">–</p>
					</div>
					<div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
						<p class="text-sm text-gray-500">Top URL</p>
						<p class="text-sm text-gray-700 mt-1 break-all" id="nullstatesecurity-traffic-top-url">–</p>
					</div>
					<div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
						<p class="text-sm text-gray-500">Top IP</p>
						<p class="text-sm text-gray-700 mt-1" id="nullstatesecurity-traffic-top-ip">–</p>
					</div>
				</div>

				<!-- Controls -->
				<div class="bg-white p-6 rounded-lg shadow-xs border border-gray-200 mb-6">
					<div class="flex flex-wrap items-end gap-3">
						<div>
							<label for="tf-ip" class="block text-sm text-gray-600 mb-1">IP</label>
							<input type="text" id="tf-ip" class="px-3 py-2 border border-gray-300 rounded-md w-full sm:w-40">
						</div>
						<div>
							<label for="tf-method" class="block text-sm text-gray-600 mb-1">Method</label>
							<select id="tf-method" class="px-3 py-2 border border-gray-300 rounded-md w-full sm:w-auto">
								<option value="">All</option>
								<option>GET</option>
								<option>POST</option>
								<option>PUT</option>
								<option>DELETE</option>
								<option>HEAD</option>
								<option>OPTIONS</option>
							</select>
						</div>
						<div>
							<label for="tf-status" class="block text-sm text-gray-600 mb-1">Status</label>
							<input type="number" id="tf-status" placeholder="200" class="px-3 py-2 border border-gray-300 rounded-md w-full sm:w-24">
						</div>
						<div class="flex-1 min-w-full sm:min-w-64">
							<label for="tf-url" class="block text-sm text-gray-600 mb-1">URL contains</label>
							<input type="text" id="tf-url" placeholder="e.g. /about-us/" class="w-full px-3 py-2 border border-gray-300 rounded-md">
						</div>
						<div class="flex-1 min-w-full sm:min-w-64">
							<label for="tf-ua" class="block text-sm text-gray-600 mb-1">User agent contains</label>
							<input type="text" id="tf-ua" placeholder="e.g. Chrome" class="w-full px-3 py-2 border border-gray-300 rounded-md">
						</div>
						<div class="flex gap-2">
							<button type="button" id="tf-apply" class="px-4 py-2 bg-gray-800 text-white text-sm font-medium rounded shadow-xs hover:bg-gray-900 transition">Apply Filters</button>
							<button type="button" id="tf-refresh" class="px-4 py-2 bg-gray-200 text-gray-800 text-sm font-medium rounded shadow-xs hover:bg-gray-300 transition">Refresh</button>
							<button type="button" id="tf-pause" class="px-4 py-2 bg-indigo-600 text-white text-sm font-medium rounded shadow-xs hover:bg-indigo-700 transition">Pause Auto-Refresh</button>
							<button type="button" id="tf-clear" class="px-4 py-2 bg-red-600 text-white text-sm font-medium rounded shadow-xs hover:bg-red-700 transition">Clear Logs</button>
						</div>
					</div>
				</div>

				<!-- Table -->
				<div class="bg-white rounded-lg shadow-xs border border-gray-200 overflow-hidden mb-6">
					<div class="overflow-x-auto">
						<table class="min-w-full divide-y divide-gray-200 m-0">
							<thead class="bg-gray-50">
								<tr>
									<th class="px-4 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">Time</th>
									<th class="px-4 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">IP</th>
									<th class="px-4 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">Country</th>
									<th class="px-4 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">Method</th>
									<th class="px-4 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">URL</th>
									<th class="px-4 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">Status</th>
									<!-- NEW: Type column -->
									<th class="px-4 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">Type</th>
									<th class="px-4 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">User Agent</th>
									<th class="px-4 py-3 text-left text-xs font-bold text-gray-500 uppercase tracking-wider">Actions</th>
								</tr>
							</thead>
							<tbody id="tf-body" class="bg-white divide-y divide-gray-200"></tbody>
						</table>
					</div>
					<div id="tf-pagination" class="px-4 py-3 bg-gray-50 border-t border-gray-200 flex items-center justify-between"></div>
				</div>

				<!-- Settings -->
				<form id="tf-settings-form" method="post" class="bg-white p-6 rounded-lg shadow-xs border border-gray-200">
					<h3 class="text-lg font-bold text-gray-900 mb-4">Settings</h3>
					<div class="space-y-4">
						<div class="flex items-center justify-between border-b border-gray-200 pb-4">
							<div>
								<h4 class="text-sm font-medium text-gray-900">Enable Live Traffic Monitor</h4>
								<p class="text-sm text-gray-500">Log every request to the site (admin-ajax, admin-post, cron and login pages are skipped by default).</p>
							</div>
							<label class="relative inline-flex items-center cursor-pointer">
								<input type="checkbox" name="enable_live_traffic" value="1" class="sr-only peer" <?php checked( $enabled ); ?>>
								<div class="w-11 h-6 bg-gray-200 peer-focus:ring-2 peer-focus:ring-blue-300 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-0.5 after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-blue-600"></div>
							</label>
						</div>

						<div class="grid grid-cols-1 md:grid-cols-3 gap-4">
							<div>
								<label for="tf-cap" class="block text-sm text-gray-600 mb-1">Max log entries</label>
								<input type="number" id="tf-cap" name="traffic_cap" value="<?php echo esc_attr( get_option( 'nullstatesecurity_traffic_cap', 10000 ) ); ?>" min="100" max="100000" step="100" class="w-40 px-3 py-2 border border-gray-300 rounded-md">
								<p class="text-xs text-gray-400 mt-1">Oldest 10% trimmed when exceeded.</p>
							</div>
							<div>
								<label class="block text-sm text-gray-600 mb-1">Log retention</label>
								<p class="text-sm font-medium text-gray-900">90 days</p>
								<p class="text-xs text-gray-400 mt-1">Log entries are kept for 90 days and then trimmed automatically.</p>
							</div>
							<div>
								<label for="tf-exclude-ips" class="block text-sm text-gray-600 mb-1">Exclude IPs (comma-separated)</label>
								<input type="text" id="tf-exclude-ips" name="exclude_ips" value="<?php echo esc_attr( get_option( 'nullstatesecurity_traffic_exclude_ips', '' ) ); ?>" placeholder="192.168.1.1, 10.0.0.5" class="w-full px-3 py-2 border border-gray-300 rounded-md">
							</div>
							<div>
								<label for="tf-exclude-uas" class="block text-sm text-gray-600 mb-1">Exclude user agents (comma-separated)</label>
								<input type="text" id="tf-exclude-uas" name="exclude_user_agents" value="<?php echo esc_attr( get_option( 'nullstatesecurity_traffic_exclude_user_agents', '' ) ); ?>" placeholder="Googlebot, Bingbot" class="w-full px-3 py-2 border border-gray-300 rounded-md">
							</div>
						</div>

						<div>
							<button type="submit" class="px-6 py-2 bg-gray-900 text-white font-medium rounded shadow-xs hover:bg-gray-800 transition">Save Settings</button>
						</div>
					</div>
				</form>
			</div>
		</div>

		<!-- Details modal -->
		<div id="tf-modal" class="hidden fixed inset-0 z-50 overflow-y-auto bg-black/50" role="dialog">
			<div class="flex items-center justify-center min-h-full p-4">
				<div class="bg-white rounded-lg shadow-xl max-w-2xl w-full">
					<div class="px-6 py-4 border-b border-gray-200 flex items-center justify-between">
						<h3 class="text-lg font-bold text-gray-900">Request Details</h3>
						<button type="button" id="tf-modal-close" class="text-gray-400 hover:text-gray-600">&times;</button>
					</div>
					<div id="tf-modal-body" class="px-6 py-4 text-sm"></div>
				</div>
			</div>
		</div>
		<?php
	}

	/* ---------------------------------------------------------------------
	 * AJAX handlers
	 * ------------------------------------------------------------------- */

	/**
	 * Shared guard for traffic AJAX requests.
	 *
	 * @return void
	 */
	private static function guard_request() {
		check_ajax_referer( 'nullstatesecurity_traffic_nonce', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'nullstate-security' ) ) );
		}
	}

	/**
	 * AJAX: fetch logs with filters + pagination.
	 *
	 * @return void
	 */
	public static function ajax_get_logs() {
		self::guard_request();

		$page     = isset( $_POST['page'] ) ? max( 1, (int) $_POST['page'] ) : 1;
		$per_page = isset( $_POST['per_page'] ) ? max( 1, min( 200, (int) $_POST['per_page'] ) ) : 50;

		$filters = array(
			'ip'         => isset( $_POST['filter_ip'] ) ? sanitize_text_field( wp_unslash( $_POST['filter_ip'] ) ) : '',
			'method'     => isset( $_POST['filter_method'] ) ? sanitize_text_field( wp_unslash( $_POST['filter_method'] ) ) : '',
			'status'     => isset( $_POST['filter_status'] ) ? sanitize_text_field( wp_unslash( $_POST['filter_status'] ) ) : '',
			'url'        => isset( $_POST['filter_url'] ) ? sanitize_text_field( wp_unslash( $_POST['filter_url'] ) ) : '',
			'user_agent' => isset( $_POST['filter_user_agent'] ) ? sanitize_text_field( wp_unslash( $_POST['filter_user_agent'] ) ) : '',
		);

		$total = NULLSTATESECURITY_Traffic_Logger::get_count( $filters );
		$logs  = NULLSTATESECURITY_Traffic_Logger::get_recent( $per_page, ( $page - 1 ) * $per_page, $filters );

		wp_send_json_success( array(
			'logs'   => $logs,
			'total'  => $total,
			'pages'  => max( 1, (int) ceil( $total / $per_page ) ),
			'page'   => $page,
			'stats'  => NULLSTATESECURITY_Traffic_Logger::get_stats(),
		) );
	}

	/**
	 * AJAX: block an IP (adds it to the nullstatesecurity_ip_blacklist option).
	 *
	 * @return void
	 */
	public static function ajax_block_ip() {
		self::guard_request();

		$ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid IP address.', 'nullstate-security' ) ) );
		}

		$blacklist = (array) NULLSTATESECURITY_Multisite::get( 'nullstatesecurity_ip_blacklist', array() );
		if ( ! in_array( $ip, $blacklist, true ) ) {
			$blacklist[] = $ip;
			NULLSTATESECURITY_Multisite::update( 'nullstatesecurity_ip_blacklist', $blacklist );
		}

		if ( class_exists( 'NULLSTATESECURITY_Forensic_Logger' ) ) {
			NULLSTATESECURITY_Forensic_Logger::log_event( 'TRAFFIC_IP_BLOCKED', array( 'ip' => $ip, 'source' => 'live-traffic' ) );
		}

		/* translators: %s: IP address that was blocked */
		wp_send_json_success( array( 'message' => sprintf( __( 'IP %s blocked.', 'nullstate-security' ), $ip ) ) );
	}

	/**
	 * AJAX: clear all traffic logs.
	 *
	 * @return void
	 */
	public static function ajax_clear_logs() {
		self::guard_request();

		NULLSTATESECURITY_Traffic_Logger::clear_logs();

		wp_send_json_success( array( 'message' => __( 'Traffic logs cleared.', 'nullstate-security' ) ) );
	}

	/**
	 * AJAX: fetch a single request's full details.
	 *
	 * @return void
	 */
	public static function ajax_get_details() {
		self::guard_request();

		$id = isset( $_POST['id'] ) ? (int) $_POST['id'] : 0;
		$entry = NULLSTATESECURITY_Traffic_Logger::get_entry( $id );

		if ( ! $entry ) {
			wp_send_json_error( array( 'message' => __( 'Entry not found.', 'nullstate-security' ) ) );
		}

		// Attach enriched IP details (geo + ISP + optional threat score).
		$response = array( 'entry' => $entry );
		if ( class_exists( 'NULLSTATESECURITY_GeoIP' ) && ! empty( $entry['ip'] ) ) {
			$response['ip_details'] = NULLSTATESECURITY_GeoIP::get_ip_details( $entry['ip'] );
		}

		wp_send_json_success( $response );
	}

	/**
	 * AJAX: save traffic monitor settings.
	 *
	 * @return void
	 */
	public static function ajax_save_settings() {
		self::guard_request();

		$cap = isset( $_POST['traffic_cap'] ) ? (int) $_POST['traffic_cap'] : 10000;
		$cap = max( 100, min( 100000, $cap ) );

		update_option( 'nullstatesecurity_enable_live_traffic', ( isset( $_POST['enable_live_traffic'] ) && '1' === $_POST['enable_live_traffic'] ) ? 'yes' : 'no' );
		update_option( 'nullstatesecurity_traffic_cap', $cap );
		update_option( 'nullstatesecurity_traffic_exclude_ips', isset( $_POST['exclude_ips'] ) ? sanitize_text_field( wp_unslash( $_POST['exclude_ips'] ) ) : '' );
		update_option( 'nullstatesecurity_traffic_exclude_user_agents', isset( $_POST['exclude_user_agents'] ) ? sanitize_text_field( wp_unslash( $_POST['exclude_user_agents'] ) ) : '' );

		// Enforce the new cap immediately.
		NULLSTATESECURITY_Traffic_Logger::enforce_cap();

		wp_send_json_success( array( 'message' => __( 'Traffic settings saved.', 'nullstate-security' ) ) );
	}
}