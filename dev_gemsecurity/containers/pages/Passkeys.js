import React from 'react';
import { __ } from '@wordpress/i18n';
import { Link } from 'react-router-dom';
import { GS } from '@Utils/api';
import { pageUrl } from '@Utils/nav';
import useSettingsForm from '@Utils/useSettingsForm';
import { Card, Toggle, Field, TextInput, Button, MultiSelect, toOptions } from '@Components/ui/Controls';
import Icon from '@Components/ui/Icon';
import { useToast } from '@Components/ui/Toast';

const KEYS = [ 'passkeys_enabled', 'passkeys_roles', 'passkeys_usernameless' ];
const SHORTCODE = '[gemsecurity_passkeys]';

/** Passkeys need a secure context; localhost is the only plain-HTTP exception. */
function needsHttps() {
	const { protocol, hostname } = window.location;
	return 'https:' !== protocol && ! [ 'localhost', '127.0.0.1', '[::1]' ].includes( hostname ) && ! hostname.endsWith( '.localhost' );
}

export default function Passkeys() {
	const { form, setField } = useSettingsForm( KEYS );
	const toast = useToast();
	const roles = GS.roles || {};
	const enabled = !! form.passkeys_enabled;

	return (
		<div className="gs-page">
			<Card
				title={ __( 'Passkey sign-in', 'gemsecurity' ) }
				description={ __( 'Let people sign in with Face ID, Touch ID, Windows Hello, their phone or a security key. A passkey already proves who they are, so it replaces the second step.', 'gemsecurity' ) }
			>
				{ enabled && needsHttps() && (
					<div className="gs-alert gs-alert--warning">
						{ __( 'This site is not using HTTPS, and browsers only allow passkeys on secure sites. Switch to HTTPS before relying on them.', 'gemsecurity' ) }
					</div>
				) }
				<Toggle
					label={ __( 'Enable passkey sign-in', 'gemsecurity' ) }
					description={ __( 'Adds a "Sign in with a passkey" button to the login page and a Passkeys section to each profile. Requires HTTPS.', 'gemsecurity' ) }
					checked={ enabled }
					onChange={ ( v ) => setField( 'passkeys_enabled', v ) }
				/>
				<Toggle
					label={ __( 'Allow sign-in without typing a username', 'gemsecurity' ) }
					description={ __( 'Stores the passkey on the device so the browser can offer it straight away. Applies to passkeys added from now on.', 'gemsecurity' ) }
					checked={ !! form.passkeys_usernameless }
					onChange={ ( v ) => setField( 'passkeys_usernameless', v ) }
					disabled={ ! enabled }
				/>
				<Field
					label={ __( 'Roles that can use passkeys', 'gemsecurity' ) }
					description={ __( 'Leave empty to allow every role.', 'gemsecurity' ) }
				>
					<MultiSelect
						options={ toOptions( roles ) }
						value={ form.passkeys_roles || [] }
						onChange={ ( next ) => setField( 'passkeys_roles', next ) }
						placeholder={ __( 'All roles', 'gemsecurity' ) }
						disabled={ ! enabled }
					/>
				</Field>
			</Card>

			<Card
				title={ __( 'Where people add passkeys', 'gemsecurity' ) }
				description={ __( 'Each person registers their own passkey; nothing is created for them.', 'gemsecurity' ) }
			>
				<Field
					label={ __( 'In the dashboard', 'gemsecurity' ) }
					description={ __( 'Open Users → Profile and use the Passkeys section. Add your own first, then test it in a private window.', 'gemsecurity' ) }
				>
					<a className="gs-btn gs-btn--secondary" href={ `${ GS.admin_url || '' }profile.php#gemsec-passkeys-profile` }>
						<Icon name="fingerprint" size={ 16 } /> { __( 'Open my profile', 'gemsecurity' ) }
					</a>
				</Field>
				<Field
					label={ __( 'On the front end', 'gemsecurity' ) }
					description={ __( 'Place this shortcode on any page so members can manage their passkeys without entering wp-admin.', 'gemsecurity' ) }
				>
					<div style={ { display: 'flex', gap: 8, alignItems: 'center' } }>
						<TextInput readOnly value={ SHORTCODE } onFocus={ ( e ) => e.target.select() } />
						<Button
							variant="secondary"
							type="button"
							aria-label={ __( 'Copy shortcode', 'gemsecurity' ) }
							onClick={ () => {
								navigator.clipboard?.writeText( SHORTCODE );
								toast( __( 'Shortcode copied.', 'gemsecurity' ), 'success' );
							} }
						>
							{ __( 'Copy', 'gemsecurity' ) }
						</Button>
					</div>
				</Field>
			</Card>

			<Card title={ __( 'Related', 'gemsecurity' ) }>
				<p style={ { margin: '0 0 12px' } }>
					{ __( 'Passkeys sit beside the other ways to sign in. Two-factor, magic links and social login have their own pages.', 'gemsecurity' ) }
				</p>
				<Link className="gs-btn gs-btn--secondary" to={ pageUrl( 'gemsecurity-two-factor' ) }>{ __( 'Two-Factor settings', 'gemsecurity' ) }</Link>
			</Card>
		</div>
	);
}
