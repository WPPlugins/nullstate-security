<?php
/**
 * Notification center.
 *
 * Centralised store for admin notifications (scan results,
 * remediation events, …). Notifications live in the `nullstatesecurity_notifications`
 * option as a capped array and are surfaced through the admin bar bell icon
 * with an unread badge.
 *
 * @package NullStateSecurity
 * @since   3.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class NULLSTATESECURITY_Notification_Center
 */
class NULLSTATESECURITY_Notification_Center {

	/**
	 * Max number of stored notifications (oldest dropped first).
	 *
	 * @var int
	 */
	const MAX_NOTIFICATIONS = 100;

	/**
	 * Initialize admin bar + AJAX hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'admin_bar_menu', array( __CLASS__, 'add_admin_bar_bell' ), 999 );
		add_action( 'wp_ajax_nullstatesecurity_notifications_read', array( __CLASS__, 'ajax_mark_read' ) );
		add_action( 'wp_ajax_nullstatesecurity_notifications_read_all', array( __CLASS__, 'ajax_mark_all_read' ) );
		add_action( 'wp_ajax_nullstatesecurity_notifications_clear', array( __CLASS__, 'ajax_clear' ) );
	}

	/**
	 * Add a notification.
	 *
	 * @param string $title   Short title.
	 * @param string $message Body text.
	 * @param string $type    info|success|warning|error.
	 * @param string $link    Optional admin URL.
	 * @return int|false New notification ID, or false when not admin-relevant.
	 */
	public static function add( $title, $message, $type = 'info', $link = '' ) {
		$title   = sanitize_text_field( $title );
		$message = sanitize_text_field( $message );
		$type    = in_array( $type, array( 'info', 'success', 'warning', 'error' ), true ) ? $type : 'info';

		// Dedupe: skip identical unread notifications.
		$notifications = self::get_all();
		foreach ( $notifications as $n ) {
			if ( ! empty( $n['read'] ) && $n['title'] === $title && $n['message'] === $message ) {
				return false;
			}
		}

		$id = uniqid( 'nullstatesecurity_ntf_', true );

		$notifications[] = array(
			'id'        => $id,
			'title'     => $title,
			'message'   => $message,
			'type'      => $type,
			'link'      => esc_url_raw( $link ),
			'time'      => time(),
			'read'      => false,
		);

		if ( count( $notifications ) > self::MAX_NOTIFICATIONS ) {
			$notifications = array_slice( $notifications, -self::MAX_NOTIFICATIONS );
		}

		update_option( 'nullstatesecurity_notifications', $notifications, false );

		return $id;
	}

	/**
	 * All stored notifications (newest first).
	 *
	 * @return array
	 */
	public static function get_all() {
		$notifications = get_option( 'nullstatesecurity_notifications', array() );
		if ( ! is_array( $notifications ) ) {
			return array();
		}
		usort( $notifications, function( $a, $b ) {
			return (int) ( isset( $b['time'] ) ? $b['time'] : 0 ) - (int) ( isset( $a['time'] ) ? $a['time'] : 0 );
		} );
		return $notifications;
	}

	/**
	 * Count of unread notifications.
	 *
	 * @return int
	 */
	public static function unread_count() {
		$count = 0;
		foreach ( self::get_all() as $n ) {
			if ( empty( $n['read'] ) ) {
				$count++;
			}
		}
		return $count;
	}

	/**
	 * Mark a notification as read.
	 *
	 * @param string $id Notification ID.
	 * @return bool
	 */
	public static function mark_read( $id ) {
		$notifications = self::get_all();
		$changed       = false;
		foreach ( $notifications as &$n ) {
			if ( isset( $n['id'] ) && $n['id'] === $id && empty( $n['read'] ) ) {
				$n['read'] = true;
				$changed   = true;
				break;
			}
		}
		if ( $changed ) {
			update_option( 'nullstatesecurity_notifications', $notifications, false );
		}
		return $changed;
	}

	/**
	 * Mark all notifications as read.
	 *
	 * @return void
	 */
	public static function mark_all_read() {
		$notifications = self::get_all();
		foreach ( $notifications as &$n ) {
			$n['read'] = true;
		}
		update_option( 'nullstatesecurity_notifications', $notifications, false );
	}

	/**
	 * Clear all notifications.
	 *
	 * @return void
	 */
	public static function clear_all() {
		delete_option( 'nullstatesecurity_notifications' );
	}

	/**
	 * Render the admin bar bell node with an unread badge + dropdown.
	 *
	 * @param WP_Admin_Bar $wp_admin_bar Admin bar instance.
	 * @return void
	 */
	public static function add_admin_bar_bell( $wp_admin_bar ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$unread = self::unread_count();
		$badge  = $unread
			? '<span class="nullstatesecurity-ntf-badge">' . esc_html( min( 99, $unread ) ) . '</span>'
			: '';

		$wp_admin_bar->add_node( array(
			'id'     => 'nullstatesecurity-notifications',
			'title'  => '<span class="nullstatesecurity-ntf-bell dashicons dashicons-bell" style="font-size: 18px; line-height: 32px; color: white; font-family: dashicons !important;" title="' . esc_attr__( 'NullState Notifications', 'nullstate-security' ) . '">' . $badge . '</span>',
			'href'   => false,
			'parent' => false,
		) );

		// Dropdown content rendered on admin_footer (avoids HTML inside bar node).
		add_action( 'admin_footer', array( __CLASS__, 'render_dropdown' ) );
	}

	/**
	 * Render the notifications dropdown (admin_footer).
	 *
	 * @return void
	 */
	public static function render_dropdown() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$notifications = self::get_all();
		$unread        = self::unread_count();
		?>
		<div id="nullstatesecurity-notifications-dropdown" class="nullstatesecurity-ntf-dropdown hidden">
			<div class="nullstatesecurity-ntf-dropdown-header">
				<span><?php esc_html_e( 'Notifications', 'nullstate-security' ); ?></span>
				<button type="button" id="nullstatesecurity-ntf-read-all"><?php esc_html_e( 'Mark all read', 'nullstate-security' ); ?></button>
			</div>
			<div class="nullstatesecurity-ntf-dropdown-list">
				<?php if ( empty( $notifications ) ) : ?>
					<p class="nullstatesecurity-ntf-empty"><?php esc_html_e( 'No notifications.', 'nullstate-security' ); ?></p>
				<?php else : ?>
					<?php foreach ( array_slice( $notifications, 0, 20 ) as $n ) : ?>
						<?php
						$type_class = isset( $n['type'] ) && in_array( $n['type'], array( 'info', 'success', 'warning', 'error' ), true ) ? $n['type'] : 'info';
						$is_unread  = empty( $n['read'] );
						$time       = isset( $n['time'] ) ? sprintf(
							/* translators: %s: human-readable time difference. */
							__( '%s ago', 'nullstate-security' ),
							human_time_diff( $n['time'], time() )
						) : '';
						?>
						<div class="nullstatesecurity-ntf-item nullstatesecurity-ntf-<?php echo esc_attr( $type_class ); ?><?php echo $is_unread ? ' nullstatesecurity-ntf-unread' : ''; ?>" data-ntf-id="<?php echo esc_attr( $n['id'] ); ?>">
							<p class="nullstatesecurity-ntf-title"><?php echo esc_html( $n['title'] ); ?></p>
							<p class="nullstatesecurity-ntf-msg"><?php echo esc_html( $n['message'] ); ?></p>
							<p class="nullstatesecurity-ntf-time">
								<?php echo esc_html( $time ); ?>
								<?php if ( ! empty( $n['link'] ) ) : ?>
									<a href="<?php echo esc_url( $n['link'] ); ?>"><?php esc_html_e( 'View', 'nullstate-security' ); ?></a>
								<?php endif; ?>
							</p>
						</div>
					<?php endforeach; ?>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}

	/**
	 * AJAX: mark a single notification as read.
	 *
	 * @return void
	 */
	public static function ajax_mark_read() {
		check_ajax_referer( 'nullstatesecurity_notifications_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error();
		}
		$id = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		if ( '' !== $id ) {
			self::mark_read( $id );
		}
		wp_send_json_success( array( 'unread' => self::unread_count() ) );
	}

	/**
	 * AJAX: mark all notifications as read.
	 *
	 * @return void
	 */
	public static function ajax_mark_all_read() {
		check_ajax_referer( 'nullstatesecurity_notifications_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error();
		}
		self::mark_all_read();
		wp_send_json_success( array( 'unread' => 0 ) );
	}

	/**
	 * AJAX: clear all notifications.
	 *
	 * @return void
	 */
	public static function ajax_clear() {
		check_ajax_referer( 'nullstatesecurity_notifications_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error();
		}
		self::clear_all();
		wp_send_json_success( array( 'unread' => 0 ) );
	}
}
