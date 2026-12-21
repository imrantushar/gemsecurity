<?php
/** @var array $items label => value */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:18px 0 0;"><tr>
<?php foreach ( $items as $label => $value ) : ?>
<td style="padding:12px 14px;background:#f7f9fc;border:1px solid #e6eaf2;border-radius:8px;" align="center"><div style="font-size:22px;font-weight:700;color:#1e2533;line-height:1.2;"><?php echo esc_html( (string) $value ); ?></div><div style="font-size:11px;color:#78808f;text-transform:uppercase;letter-spacing:.04em;margin-top:2px;"><?php echo esc_html( (string) $label ); ?></div></td><td style="width:8px;"></td>
<?php endforeach; ?>
</tr></table>
