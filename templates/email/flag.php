<?php
/** @var string $label @var string $color */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<span style="color:<?php echo esc_attr( $color ); ?>;font-weight:700;"><?php echo esc_html( $label ); ?></span>
