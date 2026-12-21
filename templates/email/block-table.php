<?php
/** @var string $heading_html @var array $columns @var array $rows */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
echo $heading_html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
?>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:10px 0 0;border-collapse:collapse;font-size:13px;">
<?php if ( ! empty( $columns ) ) : ?>
<tr>
<?php foreach ( $columns as $col ) : ?>
<th align="left" style="padding:8px 10px;background:#f7f9fc;border-bottom:1px solid #e6eaf2;color:#5b6474;font-size:11px;text-transform:uppercase;letter-spacing:.04em;"><?php echo esc_html( (string) $col ); ?></th>
<?php endforeach; ?>
</tr>
<?php endif; ?>
<?php foreach ( $rows as $row ) : ?>
<tr>
<?php foreach ( (array) $row as $cell ) : ?>
<td style="padding:9px 10px;border-bottom:1px solid #eef1f6;color:#1e2533;line-height:1.5;"><?php echo wp_kses_post( (string) $cell ); ?></td>
<?php endforeach; ?>
</tr>
<?php endforeach; ?>
</table>
