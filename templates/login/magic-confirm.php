<?php
/**
 * Magic-link confirmation form.
 *
 * @var WP_User $user
 * @var string  $key
 * @var string  $redirect
 * @var string  $confirm
 * @var string  $action
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<form name="gemsec_magic_confirm" id="loginform" action="<?php echo esc_url( $action ); ?>" method="post">
	<p class="gemsec-login__lead">
		<?php
		echo esc_html(
			sprintf(
				/* translators: %s: user display name. */
				__( 'Sign in as %s?', 'gemsecurity' ),
				$user->display_name
			)
		);
		?>
	</p>
	<input type="hidden" name="gemsec_magic_uid" value="<?php echo esc_attr( $user->ID ); ?>" />
	<input type="hidden" name="gemsec_magic_key" value="<?php echo esc_attr( $key ); ?>" />
	<input type="hidden" name="gemsec_magic_confirm" value="<?php echo esc_attr( $confirm ); ?>" />
	<?php if ( $redirect ) : ?>
		<input type="hidden" name="redirect_to" value="<?php echo esc_url( $redirect ); ?>" />
	<?php endif; ?>
	<p class="forgetmenot">
		<input name="rememberme" type="checkbox" id="rememberme" value="forever" />
		<label for="rememberme"><?php esc_html_e( 'Remember Me', 'gemsecurity' ); ?></label>
	</p>
	<p class="submit">
		<input type="submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Sign in', 'gemsecurity' ); ?>" />
	</p>
</form>
