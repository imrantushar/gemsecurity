<?php
/**
 * Two-factor challenge form.
 *
 * @var string $token
 * @var bool   $is_email
 * @var string $notice
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<form name="gemsec_2fa_form" id="loginform" action="<?php echo esc_url( site_url( 'wp-login.php?action=gemsec_2fa', 'login_post' ) ); ?>" method="post">
	<?php if ( $notice ) : ?>
		<p class="message"><?php echo esc_html( $notice ); ?></p>
	<?php endif; ?>
	<p class="gemsec-login__lead">
		<?php
		echo esc_html(
			$is_email
				? __( 'Enter the 6-digit code we just emailed you.', 'gemsecurity' )
				: __( 'Open your authenticator app and enter the current 6-digit code. You can also use a backup code.', 'gemsecurity' )
		);
		?>
	</p>
	<p>
		<label for="gemsec_2fa_code"><?php esc_html_e( 'Authentication code', 'gemsecurity' ); ?></label>
		<input type="text" name="gemsec_2fa_code" id="gemsec_2fa_code" class="input" autocomplete="one-time-code"
			inputmode="numeric" autofocus="autofocus" autocapitalize="off" />
	</p>
	<input type="hidden" name="gemsec_2fa_token" value="<?php echo esc_attr( $token ); ?>" />
	<p class="submit">
		<input type="submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Verify', 'gemsecurity' ); ?>" />
	</p>
	<?php if ( $is_email ) : ?>
		<p class="gemsec-login__center">
			<button type="submit" name="gemsec_2fa_resend" value="1" class="button-link"><?php esc_html_e( 'Resend code', 'gemsecurity' ); ?></button>
		</p>
	<?php endif; ?>
</form>
<p id="backtoblog">
	<a href="<?php echo esc_url( wp_login_url() ); ?>"><?php esc_html_e( '← Back to login', 'gemsecurity' ); ?></a>
</p>
