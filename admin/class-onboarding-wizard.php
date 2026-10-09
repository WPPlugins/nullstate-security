<?php
/**
 * Onboarding wizard.
 *
 * First-run setup wizard for admins: a full-screen, multi-step walkthrough
 * of NullState Security™'s free features with a final step that saves user
 * choices. Triggered once via the `nullstatesecurity_onboarding_redirect` transient which
 * is set on plugin activation and cleared on completion.
 *
 * @package NullStateSecurity
 * @since   3.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class NULLSTATESECURITY_Onboarding_Wizard
 */
class NULLSTATESECURITY_Onboarding_Wizard {

	/**
	 * Initialize hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'register_page' ) );
		add_action( 'admin_init', array( __CLASS__, 'maybe_redirect' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_assets' ) );
		add_action( 'admin_post_nullstatesecurity_onboarding_finish', array( __CLASS__, 'handle_submit' ) );
	}

	/**
	 * Register the wizard page (no submenu entry – hidden).
	 *
	 * @return void
	 */
	public static function register_page() {
		add_submenu_page(
			null,
			__( 'Welcome to NullState Security™', 'nullstate-security' ),
			__( 'Onboarding', 'nullstate-security' ),
			'manage_options',
			'nullstatesecurity-onboarding',
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Whether the wizard is pending (transient set, not yet completed).
	 *
	 * @return bool
	 */
	public static function is_pending() {
		return get_transient( 'nullstatesecurity_onboarding_redirect' ) && ! get_option( 'nullstatesecurity_onboarding_completed', false );
	}

	/**
	 * Redirect admins to the wizard on their first visit after activation.
	 *
	 * @return void
	 */
	public static function maybe_redirect() {
		// Force finish via URL parameter (finish button is a direct link).
		if ( isset( $_GET['nullstatesecurity_force_finish'] ) ) {
			delete_transient( 'nullstatesecurity_onboarding_redirect' );
			update_option( 'nullstatesecurity_onboarding_completed', true, false );
			wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-dashboard&onboarded=1' ) );
			exit;
		}

		// If the user just finished onboarding, don't redirect again.
		if ( isset( $_GET['onboarded'] ) ) {
			return;
		}

		if ( ! self::is_pending() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		// Never redirect from the wizard itself or from AJAX.
		if ( wp_doing_ajax() || ( isset( $_GET['page'] ) && 'nullstatesecurity-onboarding' === $_GET['page'] ) ) {
			return;
		}
		wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-onboarding' ) );
		exit;
	}

	/**
	 * Enqueue wizard assets on the wizard page only.
	 *
	 * @param string $hook Current admin screen hook.
	 * @return void
	 */
	public static function enqueue_assets( $hook ) {
		if ( false === strpos( $hook, 'nullstatesecurity-onboarding' ) ) {
			return;
		}
		wp_enqueue_script( 'nullstatesecurity-onboarding', plugin_dir_url( dirname( __DIR__ ) ) . 'nullstate-security/assets/js/onboarding.js', array(), NULLSTATESECURITY_VERSION, true );
	}

	/**
	 * Handle the final step submission.
	 *
	 * @return void
	 */
	private static function handle_submit() {
		// Check if this is a POST request with our nonce.
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
			return;
		}
		if ( ! isset( $_POST['nullstatesecurity_onboarding_nonce'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['nullstatesecurity_onboarding_nonce'] ) ), 'nullstatesecurity_onboarding' ) ) {
			return;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		// Save the "enable live traffic" choice (defaults to off).
		update_option( 'nullstatesecurity_enable_live_traffic', isset( $_POST['nullstatesecurity_onboarding_live_traffic'] ) ? 'yes' : 'no' );

		// Mark onboarding as completed.
		delete_transient( 'nullstatesecurity_onboarding_redirect' );
		update_option( 'nullstatesecurity_onboarding_completed', true, false );

		// Redirect to dashboard.
		wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-dashboard&onboarded=1' ) );
		exit;
	}

	/**
	 * Render the wizard.
	 *
	 * @return void
	 */
	public static function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( ! self::is_pending() ) {
			wp_safe_redirect( admin_url( 'admin.php?page=nullstatesecurity-dashboard' ) );
			exit;
		}

		self::handle_submit();

		$steps = array(
			array(
				'title' => __( 'Welcome', 'nullstate-security' ),
				'icon'  => 'dashicons-shield',
			),
			array(
				'title' => __( 'Core Features', 'nullstate-security' ),
				'icon'  => 'dashicons-lock',
			),
			array(
				'title' => __( 'Live Traffic', 'nullstate-security' ),
				'icon'  => 'dashicons-chart-area',
			),
			array(
				'title' => __( 'You are ready', 'nullstate-security' ),
				'icon'  => 'dashicons-yes-alt',
			),
		);
		$total_steps = count( $steps );
		?>
		<div class="wrap nullstatesecurity-onboarding-wrap">
			<div class="min-h-screen flex items-center justify-center bg-gray-50 py-10 px-4">
				<div class="w-full max-w-2xl bg-white rounded-xl shadow-lg border border-gray-200 overflow-hidden">

					<!-- Progress bar -->
					<div class="px-6 pt-6">
						<div class="flex items-center justify-between mb-3">
							<?php foreach ( $steps as $i => $step ) : ?>
								<div class="nullstatesecurity-ob-step <?php echo 0 === $i ? 'nullstatesecurity-ob-step-active' : ''; ?>" data-step="<?php echo esc_attr( $i ); ?>">
									<span class="dashicons <?php echo esc_attr( $step['icon'] ); ?>"></span>
									<span class="text-xs font-medium text-gray-600 hidden sm:inline"><?php echo esc_html( $step['title'] ); ?></span>
								</div>
							<?php endforeach; ?>
						</div>
						<div class="w-full bg-gray-200 rounded-full h-2">
							<div id="nullstatesecurity-ob-progress" class="bg-indigo-600 h-2 rounded-full transition-all duration-300" style="width: <?php echo esc_attr( ( 1 / $total_steps ) * 100 ); ?>%"></div>
						</div>
					</div>

					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" id="nullstatesecurity-onboarding-form">
						<input type="hidden" name="action" value="nullstatesecurity_onboarding_finish">
						<?php wp_nonce_field( 'nullstatesecurity_onboarding', 'nullstatesecurity_onboarding_nonce' ); ?>

						<!-- Step 1: Welcome -->
						<div class="nullstatesecurity-ob-panel nullstatesecurity-ob-panel-active px-6 py-8 text-center" data-panel="0">
							<span class="dashicons dashicons-shield-alt text-indigo-600" style="font-size:64px;width:64px;height:64px;"></span>
							<h2 class="text-2xl font-extrabold text-gray-900 mt-4"><?php esc_html_e( 'Welcome to NullState Security™', 'nullstate-security' ); ?></h2>
							<p class="text-sm text-gray-500 mt-3 max-w-md mx-auto">
								<?php esc_html_e( 'Your all-in-one WordPress security suite. In the next few steps we will show you the core protections that are active right now and help you turn on the optional free monitoring.', 'nullstate-security' ); ?>
							</p>
							<div class="mt-6 grid grid-cols-1 sm:grid-cols-3 gap-4">
								<div class="p-4 bg-indigo-50 border border-indigo-100 rounded-lg">
									<span class="dashicons dashicons-shield text-indigo-600"></span>
									<p class="text-xs font-semibold text-indigo-900 mt-2"><?php esc_html_e( 'Core Hardening', 'nullstate-security' ); ?></p>
								</div>
								<div class="p-4 bg-green-50 border border-green-100 rounded-lg">
									<span class="dashicons dashicons-search text-green-600"></span>
									<p class="text-xs font-semibold text-green-900 mt-2"><?php esc_html_e( 'Malware Scanning', 'nullstate-security' ); ?></p>
								</div>
								<div class="p-4 bg-yellow-50 border border-yellow-100 rounded-lg">
									<span class="dashicons dashicons-visibility text-yellow-600"></span>
									<p class="text-xs font-semibold text-yellow-900 mt-2"><?php esc_html_e( 'Live Monitoring', 'nullstate-security' ); ?></p>
								</div>
							</div>
						</div>

						<!-- Step 2: Core features -->
						<div class="nullstatesecurity-ob-panel hidden px-6 py-8" data-panel="1">
							<h2 class="text-xl font-extrabold text-gray-900"><?php esc_html_e( 'Your core protections are already active', 'nullstate-security' ); ?></h2>
							<p class="text-sm text-gray-500 mt-2"><?php esc_html_e( 'These free protections run automatically in the background:', 'nullstate-security' ); ?></p>
							<ul class="mt-4 space-y-2 text-sm text-gray-700">
								<li class="flex items-start gap-2"><span class="text-green-600 font-bold">&#10004;</span> <?php esc_html_e( 'Brute-force protection with automatic IP lockout', 'nullstate-security' ); ?></li>
								<li class="flex items-start gap-2"><span class="text-green-600 font-bold">&#10004;</span> <?php esc_html_e( 'Request filtering and malware signature detection', 'nullstate-security' ); ?></li>
								<li class="flex items-start gap-2"><span class="text-green-600 font-bold">&#10004;</span> <?php esc_html_e( 'User-agent bouncer that blocks known scanners', 'nullstate-security' ); ?></li>
								<li class="flex items-start gap-2"><span class="text-green-600 font-bold">&#10004;</span> <?php esc_html_e( 'Forensic logging of every security event', 'nullstate-security' ); ?></li>
								<li class="flex items-start gap-2"><span class="text-green-600 font-bold">&#10004;</span> <?php esc_html_e( 'Uploads shield and temp-directory lockdown', 'nullstate-security' ); ?></li>
							</ul>
						</div>

						<!-- Step 3: Live traffic -->
						<div class="nullstatesecurity-ob-panel hidden px-6 py-8" data-panel="2">
							<h2 class="text-xl font-extrabold text-gray-900"><?php esc_html_e( 'Live Traffic Monitor', 'nullstate-security' ); ?></h2>
							<p class="text-sm text-gray-500 mt-2"><?php esc_html_e( 'See every request to your site in real time – classified as human, bot, or attack – with country flags and one-click IP blocking.', 'nullstate-security' ); ?></p>

							<div class="mt-6 p-4 border border-gray-200 rounded-lg bg-blue-50">
								<p class="text-sm text-gray-700">
									<span class="dashicons dashicons-info-outline text-blue-600" style="font-size:20px;width:20px;height:20px;vertical-align:middle;"></span>
									<?php esc_html_e( 'To enable Live Traffic:', 'nullstate-security' ); ?>
								</p>
								<ol class="mt-2 text-sm text-gray-600 list-decimal list-inside space-y-1">
									<li><?php esc_html_e( 'Go to ', 'nullstate-security' ); ?><strong>NullState Security™ → Live Traffic</strong></li>
									<li><?php esc_html_e( 'Scroll down to the Settings section', 'nullstate-security' ); ?></li>
									<li><?php esc_html_e( 'Toggle ON the "Enable Live Traffic Monitor" switch', 'nullstate-security' ); ?></li>
								</ol>
							</div>
						</div>

						<!-- Step 4: Done -->
						<div class="nullstatesecurity-ob-panel hidden px-6 py-8 text-center" data-panel="3">
							<span class="dashicons dashicons-yes-alt text-green-500" style="font-size:64px;width:64px;height:64px;"></span>
							<h2 class="text-2xl font-extrabold text-gray-900 mt-4"><?php esc_html_e( 'You are all set!', 'nullstate-security' ); ?></h2>
							<p class="text-sm text-gray-500 mt-3 max-w-md mx-auto">
								<?php esc_html_e( 'NullState Security™ is now protecting your site. Visit the dashboard to see your security score, live charts and quick actions.', 'nullstate-security' ); ?>
							</p>
						</div>

						<!-- Footer navigation -->
						<div class="px-6 py-4 border-t border-gray-200 flex items-center justify-between bg-gray-50">
							<button type="button" id="nullstatesecurity-ob-prev" class="px-4 py-2 text-sm font-medium text-gray-600 border border-gray-300 rounded-md hover:bg-gray-100 disabled:opacity-40" disabled>
								<?php esc_html_e( 'Previous', 'nullstate-security' ); ?>
							</button>
							<span id="nullstatesecurity-ob-counter" class="text-xs text-gray-500"></span>
							<div class="flex gap-2">
								<button type="button" id="nullstatesecurity-ob-next" class="px-5 py-2 text-sm font-medium text-white bg-indigo-600 rounded-md hover:bg-indigo-700">
									<?php esc_html_e( 'Next', 'nullstate-security' ); ?>
								</button>
								<a href="<?php echo esc_url( admin_url( 'admin.php?page=nullstatesecurity-dashboard&onboarded=1&nullstatesecurity_force_finish=1' ) ); ?>" id="nullstatesecurity-ob-finish" class="hidden px-5 py-2 text-sm font-medium text-white bg-green-600 rounded-md hover:bg-green-700" style="text-decoration: none; color: white;">
									<?php esc_html_e( 'Finish &amp; Go to Dashboard', 'nullstate-security' ); ?>
								</a>
							</div>
						</div>
					</form>
				</div>
			</div>
		</div>
		<?php
	}
}
