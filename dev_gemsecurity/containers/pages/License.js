import React, { Fragment, useCallback, useEffect, useState } from 'react';
import { __, sprintf } from '@wordpress/i18n';
import api from '@Utils/api';
import { getSdk } from '@Utils/license';
import { TextInput, Button } from '@Components/ui/Controls';
import Icon from '@Components/ui/Icon';
import Logo from '@Components/ui/Logo';
import { useToast } from '@Components/ui/Toast';

/*
 * The License section of Settings. It talks to the StoreEngine SDK's own REST
 * routes (storeengine-sdk/v1/<slug>/…), which only the Pro add-on registers.
 */

const get = ( path, params ) => api.get( getSdk().rest_url + path, { params } );
const post = ( path, data ) => api.post( getSdk().rest_url + path, data );
const errorMessage = ( e, fallback ) => e?.response?.data?.message || fallback;

/** The SDK sends UTC "Y-m-d H:i:s" strings, or 0 when there is no date. */
function formatDate( value, fallback ) {
	if ( ! value ) {
		return fallback;
	}
	const date = new Date( `${ String( value ).replace( ' ', 'T' ) }Z` );
	return Number.isNaN( date.getTime() ) ? String( value ) : date.toLocaleString();
}

function compareVersions( a, b ) {
	return String( a ).localeCompare( String( b ), undefined, { numeric: true } );
}

/** "5 min ago" for a unix timestamp. */
function timeAgo( unix ) {
	if ( ! unix ) {
		return __( 'never', 'gemsecurity' );
	}
	const seconds = Math.max( 0, Math.floor( Date.now() / 1000 - unix ) );
	if ( seconds < 60 ) {
		return __( 'just now', 'gemsecurity' );
	}
	if ( seconds < 3600 ) {
		return sprintf( /* translators: %d: minutes. */ __( '%d min ago', 'gemsecurity' ), Math.floor( seconds / 60 ) );
	}
	if ( seconds < 86400 ) {
		return sprintf( /* translators: %d: hours. */ __( '%d hr ago', 'gemsecurity' ), Math.floor( seconds / 3600 ) );
	}
	return sprintf( /* translators: %d: days. */ __( '%d days ago', 'gemsecurity' ), Math.floor( seconds / 86400 ) );
}

function Check( { label, checked, onChange, disabled } ) {
	return (
		<label className="gs-license__check">
			<input type="checkbox" checked={ checked } disabled={ disabled } onChange={ ( e ) => onChange( e.target.checked ) } />
			<span>{ label }</span>
		</label>
	);
}

function Pill( { tone = 'muted', children } ) {
	return <span className={ `gs-license__pill is-${ tone }` }>{ children }</span>;
}

export default function License() {
	const sdk = getSdk();
	const toast = useToast();
	const [ license, setLicense ] = useState( sdk.license || {} );
	const [ optedIn, setOptedIn ] = useState( !! sdk.optin?.allowed );
	const [ key, setKey ] = useState( '' );
	const [ busy, setBusy ] = useState( '' );

	const [ update, setUpdate ] = useState( null );
	const [ versions, setVersions ] = useState( null );
	const [ versionsError, setVersionsError ] = useState( '' );
	const [ loadingVersions, setLoadingVersions ] = useState( false );
	const [ installLog, setInstallLog ] = useState( [] );
	const [ confirming, setConfirming ] = useState( null );

	const isActive = license.status === 'active';
	// The update routes exist only when the SDK client has updates switched on.
	const hasUpdates = !! sdk.package;

	const loadUpdate = useCallback( async () => {
		try {
			const { data } = await get( 'updates/status' );
			setUpdate( data );
		} catch ( e ) {
			// The panel simply shows no version details.
		}
	}, [] );

	const loadVersions = useCallback( async ( force ) => {
		setLoadingVersions( true );
		setVersionsError( '' );
		try {
			const { data } = await get( 'updates/versions', force ? { force: true } : undefined );
			setVersions( data?.versions || [] );
		} catch ( e ) {
			setVersions( [] );
			setVersionsError( errorMessage( e, __( 'Could not load version history.', 'gemsecurity' ) ) );
		}
		setLoadingVersions( false );
	}, [] );

	useEffect( () => {
		if ( isActive && hasUpdates ) {
			loadUpdate();
			loadVersions();
		}
	}, [ isActive, hasUpdates, loadUpdate, loadVersions ] );

	const run = async ( name, task, fallback ) => {
		setBusy( name );
		try {
			await task();
		} catch ( e ) {
			toast( errorMessage( e, fallback ), 'error' );
		}
		setBusy( '' );
	};

	const activate = ( e ) => {
		e.preventDefault();
		if ( ! key.trim() ) {
			toast( __( 'Please enter a license key.', 'gemsecurity' ), 'error' );
			return;
		}
		run( 'activate', async () => {
			const { data } = await post( 'license/activate', { license: key.trim() } );
			setLicense( data.license );
			setKey( '' );
			toast( __( 'License activated successfully.', 'gemsecurity' ), 'success' );
		}, __( 'Failed to activate license.', 'gemsecurity' ) );
	};

	const deactivate = () => run( 'deactivate', async () => {
		const { data } = await post( 'license/deactivate' );
		setLicense( data.license );
		toast( __( 'License deactivated successfully.', 'gemsecurity' ), 'success' );
	}, __( 'Failed to deactivate license.', 'gemsecurity' ) );

	const refreshStatus = () => run( 'status', async () => {
		const { data } = await get( 'license/status', { force: true } );
		setLicense( data );
	}, __( 'Failed to fetch license status.', 'gemsecurity' ) );

	const setOptin = ( value ) => run( 'optin', async () => {
		const { data } = await post( 'insights/optin', { opt_in: value } );
		setOptedIn( !! data.allowed );
	}, __( 'Failed to update opt-in setting.', 'gemsecurity' ) );

	const setBeta = ( enabled ) => run( 'beta', async () => {
		await post( 'settings/beta-channel', { enabled } );
		setUpdate( ( state ) => ( { ...state, beta_enabled: enabled } ) );
		await loadUpdate();
	}, __( 'Could not save beta setting.', 'gemsecurity' ) );

	const checkNow = () => run( 'check', async () => {
		const { data } = await post( 'updates/check-now' );
		setUpdate( data );
		toast(
			data.update_available
				? sprintf( /* translators: %s: version number. */ __( 'Update available: v%s', 'gemsecurity' ), data.latest_version )
				: __( 'You’re up to date.', 'gemsecurity' ),
			'success'
		);
	}, __( 'Could not check for updates.', 'gemsecurity' ) );

	/** Install a version, or the latest one when none is given. */
	const install = ( version ) => run( 'install', async () => {
		setConfirming( null );
		setInstallLog( [] );
		try {
			const { data } = await post( 'updates/install', version ? { version } : {} );
			setInstallLog( data?.log || [] );
			toast(
				sprintf( /* translators: %s: version number. */ __( 'Installed v%s. Reloading…', 'gemsecurity' ), data.target_version ),
				'success'
			);
			// The plugin code on disk changed; reload to run it.
			setTimeout( () => window.location.reload(), 1500 );
		} catch ( e ) {
			setInstallLog( e?.response?.data?.data?.log || [] );
			throw e;
		}
	}, __( 'Install failed.', 'gemsecurity' ) );

	const installing = busy === 'install';
	const showUpdates = isActive && hasUpdates;
	const currentVersion = update?.current_version || sdk.package?.version;
	const statusTones = { released: 'success', 'beta-released': 'warning' };

	return (
		<div className="gs-license">
			{ showUpdates && (
				<div className="gs-license__box">
					<div className="gs-license__bar">
						<div className="gs-license__versions">
							<div className="gs-license__version">
								<span>{ __( 'Installed', 'gemsecurity' ) }</span>
								<strong>{ currentVersion || '—' }</strong>
							</div>
							{ update?.update_available && (
								<>
									<Icon name="arrow-right" size={ 22 } />
									<div className="gs-license__version is-latest">
										<span>{ __( 'Latest', 'gemsecurity' ) }</span>
										<strong>{ update.latest_version }</strong>
									</div>
								</>
							) }
						</div>
						<div className="gs-license__actions">
							<span className="gs-license__muted">
								{ sprintf( /* translators: %s: time since the last check. */ __( 'Checked %s', 'gemsecurity' ), timeAgo( update?.last_checked_at ) ) }
							</span>
							<Button loading={ busy === 'check' } onClick={ checkNow }>{ __( 'Check for updates', 'gemsecurity' ) }</Button>
						</div>
					</div>

					{ update?.update_available && (
						<div className="gs-license__banner">
							<div>
								<strong>{ sprintf( /* translators: %s: version number. */ __( 'Version %s is available', 'gemsecurity' ), update.latest_version ) }</strong>
								<p>{ update.changelog || __( 'Your settings and data stay intact.', 'gemsecurity' ) }</p>
							</div>
							<Button loading={ installing } onClick={ () => install() }>
								{ sprintf( /* translators: %s: version number. */ __( 'Update to %s', 'gemsecurity' ), update.latest_version ) }
							</Button>
						</div>
					) }

					{ update?.previous_version && (
						<div className="gs-license__banner is-rollback">
							<div>
								<strong>{ sprintf( /* translators: %s: version number. */ __( 'Quick rollback to v%s', 'gemsecurity' ), update.previous_version ) }</strong>
								<p>{ __( 'Return to the previously installed version if the latest update causes problems.', 'gemsecurity' ) }</p>
							</div>
							<Button variant="secondary" loading={ installing } onClick={ () => install( update.previous_version ) }>
								{ sprintf( /* translators: %s: version number. */ __( 'Roll back to v%s', 'gemsecurity' ), update.previous_version ) }
							</Button>
						</div>
					) }

					{ installLog.length > 0 && (
						<ul className="gs-license__log">
							{ installLog.map( ( entry, i ) => (
								<li key={ i } className={ `is-${ entry.level }` }>{ entry.message }</li>
							) ) }
						</ul>
					) }
				</div>
			) }

			<div className="gs-license__box gs-license__hero">
				<h3>
					{ isActive
						? __( 'GemSecurity Pro — License Active', 'gemsecurity' )
						: __( 'Activate GemSecurity Pro for updates & support.', 'gemsecurity' ) }
				</h3>
				<p className="gs-license__lead">
					{ isActive
						? __( 'You have access to automatic updates, priority support, and all pro tools.', 'gemsecurity' )
						: __( 'Activate GemSecurity Pro to unlock automatic updates and priority support.', 'gemsecurity' ) }
				</p>

				<div className="gs-license__emblem" aria-hidden="true">
					<Logo size={ 24 } />
					<Icon name="link" size={ 24 } />
					<Icon name="key" size={ 24 } />
				</div>

				<form className="gs-license__key" onSubmit={ activate }>
					<TextInput
						aria-label={ __( 'License key', 'gemsecurity' ) }
						value={ isActive ? license.license || '' : key }
						onChange={ ( e ) => setKey( e.target.value ) }
						placeholder={ __( 'Enter your license key', 'gemsecurity' ) }
						readOnly={ isActive }
						autoComplete="off"
						spellCheck={ false }
					/>
					{ isActive ? (
						<Button type="button" variant="danger" loading={ busy === 'deactivate' } onClick={ deactivate }>
							{ __( 'Deactivate License', 'gemsecurity' ) }
						</Button>
					) : (
						<Button type="submit" loading={ busy === 'activate' }>{ __( 'Activate License', 'gemsecurity' ) }</Button>
					) }
					{ isActive && sdk.store_dashboard_url && (
						<a className="gs-btn gs-btn--primary" href={ sdk.store_dashboard_url } target="_blank" rel="noopener noreferrer">
							{ __( 'Manage License', 'gemsecurity' ) }
						</a>
					) }
				</form>

				{ ! isActive && sdk.purchase_url && (
					<p className="gs-license__muted">
						{ __( 'Don’t have a license key?', 'gemsecurity' ) }{ ' ' }
						<a href={ sdk.purchase_url } target="_blank" rel="noopener noreferrer">{ __( 'Purchase one here', 'gemsecurity' ) }</a>
					</p>
				) }

				{ sdk.optin && (
					<Check
						label={ __( 'Allow usage tracking to help improve GemSecurity Pro.', 'gemsecurity' ) }
						checked={ optedIn }
						onChange={ setOptin }
						disabled={ busy === 'optin' }
					/>
				) }
				{ showUpdates && (
					<Check
						label={ __( 'Receive beta updates (includes pre-release versions).', 'gemsecurity' ) }
						checked={ !! update?.beta_enabled }
						onChange={ setBeta }
						disabled={ ! update || busy === 'beta' }
					/>
				) }

				{ isActive && (
					<dl className="gs-license__facts">
						<div>
							<dt>{ __( 'Status:', 'gemsecurity' ) }</dt>
							<dd className="is-success">{ __( 'Active', 'gemsecurity' ) }</dd>
						</div>
						<div>
							<dt>{ __( 'Last Checked:', 'gemsecurity' ) }</dt>
							<dd>
								{ formatDate( license.updated_at, __( 'Never', 'gemsecurity' ) ) }
								<button
									type="button"
									className={ `gs-license__refresh ${ busy === 'status' ? 'is-loading' : '' }` }
									onClick={ refreshStatus }
									disabled={ busy === 'status' }
									aria-label={ __( 'Refresh status', 'gemsecurity' ) }
								>
									<Icon name="refresh" size={ 13 } />
								</button>
							</dd>
						</div>
						<div>
							<dt>{ __( 'Expires:', 'gemsecurity' ) }</dt>
							<dd>{ formatDate( license.expires, __( 'N/A', 'gemsecurity' ) ) }</dd>
						</div>
						<div>
							<dt>{ __( 'Activation Remaining:', 'gemsecurity' ) }</dt>
							<dd>
								{ license.unlimited
									? __( 'Unlimited', 'gemsecurity' )
									: sprintf( /* translators: 1: remaining activations, 2: limit. */ __( '%1$d out of %2$d', 'gemsecurity' ), license.remaining, license.limit ) }
							</dd>
						</div>
						{ update && (
							<div>
								<dt>{ __( 'WP Auto-update:', 'gemsecurity' ) }</dt>
								<dd className={ update.auto_update_enabled ? 'is-success' : 'is-muted' }>
									{ update.auto_update_enabled ? __( 'Enabled', 'gemsecurity' ) : __( 'Disabled', 'gemsecurity' ) }
								</dd>
							</div>
						) }
					</dl>
				) }
			</div>

			{ showUpdates && (
				<div className="gs-license__box">
					<div className="gs-license__head">
						<div>
							<h3>{ __( 'Version history', 'gemsecurity' ) }</h3>
							<p>{ __( 'Install or roll back to any released version of this plugin.', 'gemsecurity' ) }</p>
						</div>
						<Button loading={ loadingVersions } onClick={ () => loadVersions( true ) }>{ __( 'Refresh', 'gemsecurity' ) }</Button>
					</div>

					{ ! versions?.length ? (
						<p className="gs-license__empty">
							{ loadingVersions
								? __( 'Loading version history…', 'gemsecurity' )
								: versionsError || __( 'No versions are available yet.', 'gemsecurity' ) }
						</p>
					) : (
						<div className="gs-license__scroll">
							<table className="gs-license__table">
								<thead>
									<tr>
										<th>{ __( 'Version', 'gemsecurity' ) }</th>
										<th>{ __( 'Status', 'gemsecurity' ) }</th>
										<th>{ __( 'Released', 'gemsecurity' ) }</th>
										<th aria-label={ __( 'Actions', 'gemsecurity' ) } />
									</tr>
								</thead>
								<tbody>
									{ versions.map( ( v ) => {
										const isDowngrade = compareVersions( v.version, currentVersion ) < 0;
										return (
											<Fragment key={ v.id }>
												<tr>
													<td>
														<code>{ v.version }</code>
														{ v.is_current && <Pill tone="current">{ __( 'Current', 'gemsecurity' ) }</Pill> }
													</td>
													<td><Pill tone={ statusTones[ v.status ] }>{ v.status }</Pill></td>
													<td>{ v.deployed_at || '—' }</td>
													<td>
														{ ! v.is_current && isDowngrade && ! v.allow_rollback && (
															<span className="gs-license__muted">{ __( 'Rollback blocked', 'gemsecurity' ) }</span>
														) }
														{ ! v.is_current && ( ! isDowngrade || v.allow_rollback ) && (
															<Button
																disabled={ installing }
																onClick={ () => ( v.breaking_changes ? setConfirming( v ) : install( v.version ) ) }
															>
																{ isDowngrade ? __( 'Roll Back', 'gemsecurity' ) : __( 'Install', 'gemsecurity' ) }
															</Button>
														) }
													</td>
												</tr>
												{ confirming?.id === v.id && (
													<tr>
														<td colSpan={ 4 }>
															<div className="gs-license__warning">
																<strong>{ __( 'Breaking changes', 'gemsecurity' ) }</strong>
																<p>{ confirming.breaking_changes }</p>
																<div className="gs-license__actions">
																	<Button onClick={ () => install( confirming.version ) }>{ __( 'I understand, continue', 'gemsecurity' ) }</Button>
																	<Button variant="secondary" onClick={ () => setConfirming( null ) }>{ __( 'Cancel', 'gemsecurity' ) }</Button>
																</div>
															</div>
														</td>
													</tr>
												) }
											</Fragment>
										);
									} ) }
								</tbody>
							</table>
						</div>
					) }
				</div>
			) }
		</div>
	);
}
