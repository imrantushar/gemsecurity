import React, { useEffect, useRef, useState } from 'react';
import { __ } from '@wordpress/i18n';
import { useDispatch, useSelector } from 'react-redux';
import useNavigate from '@Utils/useGuardedNavigate';
import { fetchSettings } from '@Redux/settingsSlice';
import { useActivePage, useNavItems, useNavGroups, useModuleBySlug, pageUrl, pageFromHref } from '@Utils/nav';
import TopNav from '@Components/Layout/TopNav';
import AdminMenu, { NESTED_GROUPS } from '@Components/Layout/AdminMenu';
import { Loading, EmptyState, Button } from '@Components/ui/Controls';
import { isLocked, isPro, proFeatures, ProBadge, ProGate } from '@Components/ui/Pro';
import ErrorBoundary from '@Components/ui/ErrorBoundary';
import Icon from '@Components/ui/Icon';
import PageScoreTips from '@Components/ui/PageScoreTips';
import Logo from '@Components/ui/Logo';
import TopbarScore from '@Components/ui/TopbarScore';
import SaveBar, { LeaveDialog } from '@Components/ui/SaveBar';
import { guardLeave, leaveTo } from '@Utils/unsavedChanges';
import { useThemeMode } from '@Utils/theme';

import Dashboard from '@Containers/pages/Dashboard';
import ModulesPage from '@Containers/pages/Modules';
import Firewall from '@Containers/pages/Firewall';
import ThreatDefense from '@Containers/pages/ThreatDefense';
import VirtualPatch from '@Containers/pages/VirtualPatch';
import LoginSecurity from '@Containers/pages/LoginSecurity';
import Captcha from '@Containers/pages/Captcha';
import TwoFactor from '@Containers/pages/TwoFactor';
import Passkeys from '@Containers/pages/Passkeys';
import SocialLogin from '@Containers/pages/SocialLogin';
import MagicLogin from '@Containers/pages/MagicLogin';
import TempAccess from '@Containers/pages/TempAccess';
import Geolocation from '@Containers/pages/Geolocation';
import AdminGuard from '@Containers/pages/AdminGuard';
import ApiHardening from '@Containers/pages/ApiHardening';
import AntiSpam from '@Containers/pages/AntiSpam';
import Scanner from '@Containers/pages/Scanner';
import PluginGuard from '@Containers/pages/PluginGuard';
import PaymentIntegrity from '@Containers/pages/PaymentIntegrity';
import IncidentResponse from '@Containers/pages/IncidentResponse';
import SiteConnect from '@Containers/pages/SiteConnect';
import Logs from '@Containers/pages/Logs';
import Monitoring from '@Containers/pages/Monitoring';
import Notifications from '@Containers/pages/Notifications';
import Settings from '@Containers/pages/Settings';
import { SETTINGS_PAGE, getSettingsTabs, useSettingsTab } from '@Utils/settingsTabs';

const PAGES = {
	gemsecurity: Dashboard,
	'gemsecurity-modules': ModulesPage,
	'gemsecurity-firewall': Firewall,
	'gemsecurity-threats': ThreatDefense,
	'gemsecurity-virtual-patch': VirtualPatch,
	'gemsecurity-plugin-guard': PluginGuard,
	'gemsecurity-login-security': LoginSecurity,
	'gemsecurity-captcha': Captcha,
	'gemsecurity-two-factor': TwoFactor,
	'gemsecurity-passkeys': Passkeys,
	'gemsecurity-social-login': SocialLogin,
	'gemsecurity-magic-login': MagicLogin,
	'gemsecurity-temp-access': TempAccess,
	'gemsecurity-geolocation': Geolocation,
	'gemsecurity-site-connect': SiteConnect,
	'gemsecurity-admin-guard': AdminGuard,
	'gemsecurity-api-hardening': ApiHardening,
	'gemsecurity-anti-spam': AntiSpam,
	'gemsecurity-scanner': Scanner,
	'gemsecurity-payment-integrity': PaymentIntegrity,
	'gemsecurity-incident-response': IncidentResponse,
	// Legacy alias — the malware scanner is now a tab inside Scanner.
	'gemsecurity-malware': Scanner,
	'gemsecurity-logs': Logs,
	'gemsecurity-monitoring': Monitoring,
	'gemsecurity-notifications': Notifications,
	'gemsecurity-settings': Settings,
};

// Pages that render their own Figma header card.
const OWN_HEADER = [ 'gemsecurity', 'gemsecurity-modules', 'gemsecurity-captcha' ];

export default function App() {
	const dispatch = useDispatch();
	const navigate = useNavigate();
	const { theme, toggle } = useThemeMode();
	const { data, loading } = useSelector( ( s ) => s.settings );
	const page = useActivePage();

	useEffect( () => {
		dispatch( fetchSettings() );
	}, [ dispatch ] );

	// The topbar is sticky and its height changes when the nav wraps; publish
	// it so the sticky side nav can sit just below it.
	const topbarRef = useRef( null );
	useEffect( () => {
		const el = topbarRef.current;
		if ( ! el || typeof ResizeObserver === 'undefined' ) {
			return;
		}
		const ro = new ResizeObserver( () => {
			document.documentElement.style.setProperty( '--gs-topbar-h', `${ el.offsetHeight }px` );
		} );
		ro.observe( el );
		return () => ro.disconnect();
	}, [] );

	// Scroll to top on route change for a fresh-page feel.
	useEffect( () => {
		const el = document.querySelector( '.gs-content' );
		if ( el ) {
			el.scrollTo?.( 0, 0 );
		}
		window.scrollTo?.( 0, 0 );
	}, [ page ] );

	// The malware scanner is now a tab inside Scanner — resolve the old slug.
	const settingsTab = useSettingsTab();
	const resolvedPage = page === 'gemsecurity-malware' ? 'gemsecurity-scanner' : page;
	const PageComponent = PAGES[ resolvedPage ] || Dashboard;
	const navItems = useNavItems();
	const navItem = navItems.find( ( i ) => i.key === resolvedPage );
	// Side nav lists only the current group's pages; the topbar switches groups.
	const currentGroup = useNavGroups().find( ( g ) => g.items.some( ( i ) => i.key === resolvedPage ) );
	// Nested groups are navigated from the WP sidebar sub-menu instead.
	const groupItems = currentGroup && ! NESTED_GROUPS.includes( currentGroup.id ) ? currentGroup.items : [];
	// Looked up by the requested slug, not the resolved one: the malware page is
	// Pro even though it opens inside the free Scanner.
	const locked = isLocked( page );
	const feature = proFeatures()[ page ] || {};

	// A module the user has turned off: its page is unreachable. Show a prompt
	// to re-activate it rather than a broken/empty page.
	const module = useModuleBySlug( resolvedPage );
	const inactive = module && ! module.visible;

	const renderPage = () => {
		if ( loading && ! data ) {
			return <Loading />;
		}
		if ( inactive ) {
			return (
				<div className="gs-page">
					<EmptyState
						title={ __( 'This module is turned off', 'gemsecurity' ) }
						description={ __( 'Activate it from the Modules page to use this feature.', 'gemsecurity' ) }
					/>
					<div style={ { marginTop: 16 } }>
						<Button onClick={ () => navigate( pageUrl( 'gemsecurity-modules' ) ) }>
							{ __( 'Go to Modules', 'gemsecurity' ) }
						</Button>
					</div>
				</div>
			);
		}
		if ( locked ) {
			return (
				<ProGate title={ feature.title } description={ feature.desc }>
					<PageComponent />
				</ProGate>
			);
		}
		return <PageComponent />;
	};

	return (
		<div className="gs-app">
			<AdminMenu />
			<main className="gs-main">
				<header className="gs-topbar" ref={ topbarRef }>
					<div className="gs-topbar__inner">
						<div className="gs-topbar__left">
							<a
								className="gs-topbar__logo"
								href={ pageUrl( 'gemsecurity' ) }
								aria-label={ __( 'GemSecurity dashboard', 'gemsecurity' ) }
								onClick={ ( e ) => {
									if ( e.metaKey || e.ctrlKey || e.shiftKey || e.altKey ) {
										return;
									}
									e.preventDefault();
									navigate( pageUrl( 'gemsecurity' ) );
								} }
							>
								<Logo size={ 20 } />
							</a>
							<Icon name="chevron" size={ 16 } className="gs-topbar__crumb" />
							<h1 className="gs-topbar__title">
								{ ( locked && feature.title ) || ( navItem ? navItem.label : 'GemSecurity' ) }
								{ locked && <ProBadge /> }
							</h1>
						</div>
						<div className="gs-topbar__nav">
							<TopNav current={ resolvedPage } onNavigate={ navigate } />
						</div>
						<div className="gs-topbar__actions">
							<TopbarScore
								onNavigate={ ( url ) => {
									// Server-rendered URL — route client-side if it is
									// one of our pages so we don't do a full reload.
									const slug = pageFromHref( url );
									if ( slug && PAGES[ slug ] ) {
										navigate( pageUrl( slug ) );
									} else {
										guardLeave( () => leaveTo( url ) );
									}
								} }
							/>
							<button
								type="button"
								className="gs-topbar__theme"
								onClick={ toggle }
								aria-label={ theme === 'dark' ? __( 'Switch to light mode', 'gemsecurity' ) : __( 'Switch to dark mode', 'gemsecurity' ) }
								title={ theme === 'dark' ? __( 'Switch to light mode', 'gemsecurity' ) : __( 'Switch to dark mode', 'gemsecurity' ) }
							>
								<Icon name={ theme === 'dark' ? 'sun' : 'moon' } size={ 16 } />
							</button>
						</div>
					</div>
				</header>
				<div className="gs-shell">
					{ groupItems.length > 1 && (
					<nav className="gs-subnav">
						{ groupItems.map( ( item ) => {
							const href = pageUrl( item.key );
							return (
								<React.Fragment key={ item.key }>
								<a
									href={ href }
									className={ `gs-subnav__item ${ item.key === resolvedPage ? ( item.key === SETTINGS_PAGE ? 'is-parent-active' : 'is-active' ) : '' }` }
									onClick={ ( e ) => {
										// Let modifier-clicks (new tab/window) behave normally;
										// otherwise route client-side. No e.button gate — some
										// environments don't report button===0 reliably, which
										// would silently swallow the click.
										if ( e.metaKey || e.ctrlKey || e.shiftKey || e.altKey ) {
											return;
										}
										e.preventDefault();
										navigate( href );
									} }
								>
									<Icon name={ item.icon } size={ 17 } />
									<span>{ item.label }</span>
									{ item.isPro && ! isPro() && <ProBadge /> }
								</a>
								{ item.key === SETTINGS_PAGE && (
									<div className="gs-subnav__children" role="group" aria-label={ __( 'Settings sections', 'gemsecurity' ) }>
										{ getSettingsTabs( isPro() ).map( ( t ) => {
											const tabHref = `${ href }&tab=${ t.id }`;
											const active = resolvedPage === SETTINGS_PAGE && settingsTab === t.id;
											return (
												<a
													key={ t.id }
													href={ tabHref }
													aria-current={ active ? 'page' : undefined }
													className={ `gs-subnav__child ${ active ? 'is-active' : '' }` }
													onClick={ ( e ) => {
														if ( e.metaKey || e.ctrlKey || e.shiftKey || e.altKey ) {
															return;
														}
														e.preventDefault();
														navigate( tabHref );
													} }
												>
													{ t.label }
												</a>
											);
										} ) }
									</div>
								) }
								</React.Fragment>
							);
						} ) }
					</nav>
					) }
					<div className="gs-content">
						{ module && ! inactive && ! locked && ! OWN_HEADER.includes( resolvedPage ) && (
							<section className="gs-pagehead">
								<span className="gs-pagehead__icon"><Icon name={ module.icon } size={ 22 } /></span>
								<div className="gs-pagehead__text">
									<h2>
										{ module.title }
										<span className={ `gs-pagehead__state ${ module.active ? 'is-on' : '' }` }>
											<i />{ module.core ? __( 'Core', 'gemsecurity' ) : module.active ? __( 'Active', 'gemsecurity' ) : __( 'Off', 'gemsecurity' ) }
										</span>
									</h2>
									{ module.desc && <p>{ module.desc }</p> }
								</div>
							</section>
						) }
						{ ! locked && <PageScoreTips page={ resolvedPage } /> }
						<ErrorBoundary key={ resolvedPage }>
							{ renderPage() }
						</ErrorBoundary>
						<SaveBar />
					</div>
				</div>
			</main>
			<LeaveDialog />
		</div>
	);
}
