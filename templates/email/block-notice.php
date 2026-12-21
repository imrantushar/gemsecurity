<?php
/** @var string $bg @var string $border @var string $color @var string $text */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<div style="margin:18px 0 0;padding:12px 14px;background:<?php echo esc_attr( $bg ); ?>;border:1px solid <?php echo esc_attr( $border ); ?>;border-radius:8px;color:<?php echo esc_attr( $color ); ?>;font-size:14px;line-height:1.6;"><?php echo wp_kses_post( $text ); ?></div>
