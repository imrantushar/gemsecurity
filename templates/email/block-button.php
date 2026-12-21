<?php
/** @var string $url @var string $label @var string $accent */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<p style="margin:20px 0 0;"><a href="<?php echo esc_url( $url ); ?>" style="display:inline-block;padding:11px 20px;background:<?php echo esc_attr( $accent ); ?>;color:#ffffff;font-size:14px;font-weight:600;text-decoration:none;border-radius:8px;"><?php echo esc_html( $label ); ?></a></p>
