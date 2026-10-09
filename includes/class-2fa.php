<?php
/**
 * Two-Factor Authentication (TOTP) – free feature.
 *
 * RFC 6238 TOTP with a 30-second window and ±1 step tolerance (Google
 * Authenticator, Authy, etc. compatible). Users enable 2FA from their
 * profile page; the login flow asks for the code after the password is
 * verified. Ten hashed backup codes are provided for emergencies.
 *
 * @package NullStateSecurity
 * @since   3.4.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class NULLSTATESECURITY_Two_Factor
 */
class NULLSTATESECURITY_Two_Factor {

	const SECRET_META      = 'nullstatesecurity_2fa_secret';
	const ENABLED_META     = 'nullstatesecurity_2fa_enabled';
	const BACKUP_CODES_META = 'nullstatesecurity_2fa_backup_codes';
	const PENDING_META     = 'nullstatesecurity_2fa_pending';

	/**
	 * Initialize hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'show_user_profile', array( __CLASS__, 'render_profile_section' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'render_profile_section' ) );
		add_action( 'personal_options_update', array( __CLASS__, 'save_profile' ) );
		add_action( 'edit_user_profile_update', array( __CLASS__, 'save_profile' ) );
		add_filter( 'authenticate', array( __CLASS__, 'validate_2fa_login' ), 50, 3 );
		add_action( 'login_form', array( __CLASS__, 'login_2fa_field' ) );
	}

	/**
	 * Whether 2FA is enabled globally.
	 *
	 * @return bool
	 */
	public static function is_enabled_globally() {
		return ( 'yes' === get_option( 'nullstatesecurity_enable_2fa', 'no' ) );
	}

	/**
	 * Whether 2FA is forced for all users.
	 *
	 * @return bool
	 */
	public static function is_forced() {
		return ( 'yes' === get_option( 'nullstatesecurity_force_2fa', 'no' ) );
	}

	/**
	 * Whether a user has 2FA enabled.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function user_enabled( $user_id ) {
		return ( '1' === (string) get_user_meta( (int) $user_id, self::ENABLED_META, true ) );
	}

	/* ---------------------------------------------------------------------
	 * TOTP primitives
	 * ------------------------------------------------------------------- */

	/**
	 * Generate a new base32 secret (16 random bytes).
	 *
	 * @return string
	 */
	public static function generate_secret() {
		return self::base32_encode( random_bytes( 16 ) );
	}

	/**
	 * Compute the current TOTP code for a secret.
	 *
	 * @param string   $secret    Base32 secret.
	 * @param int|null $timestamp Unix timestamp (defaults to now).
	 * @return string 6-digit code.
	 */
	public static function totp_code( $secret, $timestamp = null ) {
		$timestamp   = null === $timestamp ? time() : (int) $timestamp;
		$counter     = floor( $timestamp / 30 );
		$bin_counter = pack( 'N*', 0 ) . pack( 'N*', $counter );
		$hash        = hash_hmac( 'sha1', $bin_counter, self::base32_decode( $secret ), true );
		$offset      = ord( $hash[19] ) & 0x0F;

		$value = ( ( ord( $hash[ $offset ] ) & 0x7F ) << 24 )
			| ( ( ord( $hash[ $offset + 1 ] ) & 0xFF ) << 16 )
			| ( ( ord( $hash[ $offset + 2 ] ) & 0xFF ) << 8 )
			| ( ord( $hash[ $offset + 3 ] ) & 0xFF );

		return str_pad( (string) ( $value % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Verify a TOTP code (accepts ±1 window for clock skew).
	 *
	 * @param string $secret Base32 secret.
	 * @param string $code   Submitted code.
	 * @return bool
	 */
	public static function verify_code( $secret, $code ) {
		if ( ! is_string( $secret ) || '' === $secret || ! is_string( $code ) ) {
			return false;
		}
		$code = preg_replace( '/\s+/', '', $code );
		if ( ! preg_match( '/^\d{6}$/', $code ) ) {
			return false;
		}
		for ( $i = -1; $i <= 1; $i++ ) {
			if ( hash_equals( self::totp_code( $secret, time() + ( $i * 30 ) ), $code ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * otpauth:// URL used for QR code generation.
	 *
	 * @param int    $user_id User ID.
	 * @param string $secret  Base32 secret.
	 * @return string
	 */
	public static function get_otp_url( $user_id, $secret ) {
		$user     = get_userdata( (int) $user_id );
		$issuer   = rawurlencode( get_bloginfo( 'name' ) );
		$account  = rawurlencode( $user ? $user->user_login : (string) $user_id );
		return 'otpauth://totp/' . $issuer . ':' . $account . '?secret=' . rawurlencode( $secret ) . '&issuer=' . $issuer;
	}

	/**
	 * QR code image URL (free api.qrserver.com service).
	 *
	 * @param int    $user_id User ID.
	 * @param string $secret  Base32 secret.
	 * @return string
	 */
	public static function get_qr_url( $user_id, $secret ) {
		return 'https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=' . rawurlencode( self::get_otp_url( $user_id, $secret ) );
	}

	/**
	 * Generate 10 backup codes (returned plain, stored hashed).
	 *
	 * @return array
	 */
	public static function generate_backup_codes() {
		$codes = array();
		for ( $i = 0; $i < 10; $i++ ) {
			$codes[] = strtoupper( wp_generate_password( 8, false, false ) );
		}
		return $codes;
	}

	/**
	 * Verify (and consume) a backup code.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Submitted code.
	 * @return bool
	 */
	private static function verify_backup_code( $user_id, $code ) {
		$codes = get_user_meta( $user_id, self::BACKUP_CODES_META, true );
		if ( ! is_array( $codes ) || empty( $codes ) ) {
			return false;
		}
		$code = strtoupper( trim( $code ) );
		foreach ( $codes as $i => $stored ) {
			if ( hash_equals( $stored, wp_hash( $code ) ) ) {
				unset( $codes[ $i ] );
				update_user_meta( $user_id, self::BACKUP_CODES_META, array_values( $codes ) );
				return true;
			}
		}
		return false;
	}

	/* ---------------------------------------------------------------------
	 * Login flow
	 * ------------------------------------------------------------------- */

	/**
	 * Filter: authenticate – require the TOTP code after password verification.
	 *
	 * @param WP_User|WP_Error|null $user     Authenticated user (or error).
	 * @param string                $username Username.
	 * @param string                $password Password.
	 * @return WP_User|WP_Error|null
	 */
	public static function validate_2fa_login( $user, $username, $password ) {
		if ( ! self::is_enabled_globally() || ! ( $user instanceof WP_User ) ) {
			return $user;
		}

		$user_id = $user->ID;

		if ( self::is_forced() && ! self::user_enabled( $user_id ) ) {
			return new WP_Error(
				'nullstatesecurity_2fa_required_setup',
				__( 'Two-factor authentication is required on this site. Enable it in your profile before logging in.', 'nullstate-security' )
			);
		}

		if ( ! self::user_enabled( $user_id ) ) {
			return $user;
		}

		$code = isset( $_POST['nullstatesecurity_2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_2fa_code'] ) ) : '';
		if ( '' === $code ) {
			return new WP_Error(
				'nullstatesecurity_2fa_required',
				__( 'Enter your two-factor authentication code to continue.', 'nullstate-security' )
			);
		}

		$secret = (string) get_user_meta( $user_id, self::SECRET_META, true );
		if ( self::verify_code( $secret, $code ) || self::verify_backup_code( $user_id, $code ) ) {
			return $user;
		}

		return new WP_Error(
			'nullstatesecurity_2fa_invalid',
			__( 'Invalid two-factor authentication code.', 'nullstate-security' )
		);
	}

	/**
	 * Action: login_form – add the TOTP code field to the login form.
	 *
	 * @return void
	 */
	public static function login_2fa_field() {
		if ( ! self::is_enabled_globally() ) {
			return;
		}
		echo '<p>';
		echo '<label for="nullstatesecurity_2fa_code">' . esc_html__( 'Authentication Code', 'nullstate-security' ) . '<br />';
		echo '<input type="text" name="nullstatesecurity_2fa_code" id="nullstatesecurity_2fa_code" class="input" value="" size="20" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]*"></label>';
		echo '</p>';
	}

	/* ---------------------------------------------------------------------
	 * Profile section
	 * ------------------------------------------------------------------- */

	/**
	 * Render the 2FA settings section on the user profile page.
	 *
	 * @param WP_User $user Current profile user.
	 * @return void
	 */
	public static function render_profile_section( $user ) {
		if ( ! self::is_enabled_globally() ) {
			return;
		}

		$user_id    = (int) $user->ID;
		$enabled    = self::user_enabled( $user_id );
		$pending    = get_user_meta( $user_id, self::PENDING_META, true );
		$backup_cnt = count( (array) get_user_meta( $user_id, self::BACKUP_CODES_META, true ) );

		?>
		<h2 id="nullstatesecurity-2fa-section"><?php esc_html_e( 'Two-Factor Authentication', 'nullstate-security' ); ?></h2>
		<table class="form-table">
			<tr>
				<th><label><?php esc_html_e( 'Status', 'nullstate-security' ); ?></label></th>
				<td>
					<?php if ( $enabled ) : ?>
						<p><strong style="color:#1a7f37;"><?php esc_html_e( 'Enabled', 'nullstate-security' ); ?></strong></p>
						<p class="description"><?php esc_html_e( 'You will be asked for a code on every login. Backup codes remaining:', 'nullstate-security' ); ?> <?php echo esc_html( $backup_cnt ); ?>/10</p>
						<label>
							<?php esc_html_e( 'Enter your current code to disable 2FA:', 'nullstate-security' ); ?>
							<input type="text" name="nullstatesecurity_2fa_disable_code" value="" size="8" autocomplete="one-time-code">
						</label>
						<input type="hidden" name="nullstatesecurity_2fa_action" value="disable">
					<?php elseif ( is_array( $pending ) && ! empty( $pending['secret'] ) ) : ?>
						<p><strong><?php esc_html_e( 'Setup in progress', 'nullstate-security' ); ?></strong></p>
						<p><?php esc_html_e( 'Scan this QR code with your authenticator app (Google Authenticator, Authy, …) or enter the secret manually:', 'nullstate-security' ); ?></p>
						<p>
							<img src="<?php echo esc_url( self::get_qr_url( $user_id, $pending['secret'] ) ); ?>" width="200" height="200" alt="QR Code">
						</p>
						<p class="description"><?php esc_html_e( 'Secret:', 'nullstate-security' ); ?> <code><?php echo esc_html( $pending['secret'] ); ?></code></p>
						<p class="description"><?php esc_html_e( 'Backup codes (save these – each can be used once):', 'nullstate-security' ); ?></p>
						<p><code><?php echo esc_html( implode( '  ', $pending['codes'] ) ); ?></code></p>
						<label>
							<?php esc_html_e( 'Enter the 6-digit code from your app to confirm:', 'nullstate-security' ); ?>
							<input type="text" name="nullstatesecurity_2fa_confirm_code" value="" size="8" autocomplete="one-time-code">
						</label>
						<input type="hidden" name="nullstatesecurity_2fa_action" value="confirm">
					<?php else : ?>
						<p><strong><?php esc_html_e( 'Disabled', 'nullstate-security' ); ?></strong></p>
						<p class="description"><?php esc_html_e( 'Add an extra layer of security to your account with a time-based one-time password (Google Authenticator, Authy, 1Password, …).', 'nullstate-security' ); ?></p>
						<input type="hidden" name="nullstatesecurity_2fa_action" value="setup">
						<button type="submit" class="button"><?php esc_html_e( 'Set up Two-Factor Authentication', 'nullstate-security' ); ?></button>
					<?php endif; ?>
				</td>
			</tr>
		</table>
		<?php
	}

	/**
	 * Handle profile save actions (setup / confirm / disable).
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function save_profile( $user_id ) {
		if ( ! self::is_enabled_globally() ) {
			return;
		}
		if ( ! current_user_can( 'edit_user', (int) $user_id ) ) {
			return;
		}

		$action = isset( $_POST['nullstatesecurity_2fa_action'] ) ? sanitize_key( wp_unslash( $_POST['nullstatesecurity_2fa_action'] ) ) : '';

		if ( 'setup' === $action ) {
			$pending = array(
				'secret' => self::generate_secret(),
				'codes'  => self::generate_backup_codes(),
			);
			update_user_meta( (int) $user_id, self::PENDING_META, $pending );
			return;
		}

		if ( 'confirm' === $action ) {
			$pending = get_user_meta( (int) $user_id, self::PENDING_META, true );
			if ( ! is_array( $pending ) || empty( $pending['secret'] ) ) {
				return;
			}
			$code = isset( $_POST['nullstatesecurity_2fa_confirm_code'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_2fa_confirm_code'] ) ) : '';
			if ( ! self::verify_code( $pending['secret'], $code ) ) {
				return; // Keep pending; user must retry with a valid code.
			}
			$hashed = array_map( 'wp_hash', $pending['codes'] );
			update_user_meta( (int) $user_id, self::SECRET_META, $pending['secret'] );
			update_user_meta( (int) $user_id, self::BACKUP_CODES_META, $hashed );
			update_user_meta( (int) $user_id, self::ENABLED_META, '1' );
			delete_user_meta( (int) $user_id, self::PENDING_META );
			return;
		}

		if ( 'disable' === $action ) {
			$code = isset( $_POST['nullstatesecurity_2fa_disable_code'] ) ? sanitize_text_field( wp_unslash( $_POST['nullstatesecurity_2fa_disable_code'] ) ) : '';
			$secret = (string) get_user_meta( (int) $user_id, self::SECRET_META, true );
			if ( self::verify_code( $secret, $code ) || self::verify_backup_code( (int) $user_id, $code ) ) {
				delete_user_meta( (int) $user_id, self::SECRET_META );
				delete_user_meta( (int) $user_id, self::BACKUP_CODES_META );
				delete_user_meta( (int) $user_id, self::ENABLED_META );
				delete_user_meta( (int) $user_id, self::PENDING_META );
			}
		}
	}

	/* ---------------------------------------------------------------------
	 * Base32 helpers
	 * ------------------------------------------------------------------- */

	/**
	 * Encode binary data as base32 (RFC 4648, no padding).
	 *
	 * @param string $data Binary string.
	 * @return string
	 */
	private static function base32_encode( $data ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$binary   = '';
		foreach ( str_split( $data ) as $char ) {
			$binary .= str_pad( decbin( ord( $char ) ), 8, '0', STR_PAD_LEFT );
		}
		$base32 = '';
		foreach ( str_split( $binary, 5 ) as $chunk ) {
			$base32 .= $alphabet[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $base32;
	}

	/**
	 * Decode a base32 string back to binary.
	 *
	 * @param string $base32 Base32 string.
	 * @return string
	 */
	private static function base32_decode( $base32 ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$base32   = strtoupper( trim( (string) $base32 ) );
		$binary   = '';
		foreach ( str_split( $base32 ) as $char ) {
			$pos = strpos( $alphabet, $char );
			if ( false === $pos ) {
				continue;
			}
			$binary .= str_pad( decbin( $pos ), 5, '0', STR_PAD_LEFT );
		}
		$data = '';
		foreach ( str_split( $binary, 8 ) as $chunk ) {
			if ( 8 === strlen( $chunk ) ) {
				$data .= chr( bindec( $chunk ) );
			}
		}
		return $data;
	}
}
