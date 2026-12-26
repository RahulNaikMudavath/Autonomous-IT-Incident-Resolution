import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  BarChart3,
  Bell,
  BookOpen,
  Check,
  CheckSquare,
  Copy,
  Cpu,
  Flame,
  FlaskConical,
  LayoutDashboard,
  Lock,
  LogIn,
  LogOut,
  Menu,
  Monitor,
  Plug,
  RotateCcw,
  ScrollText,
  Search,
  ShieldAlert,
  User,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useAegis } from '../context/AegisContext';
import { ExecutionMode, RoutePath } from '../types/aegis';

interface ConsoleShellProps {
  activeNav: RoutePath;
  children: React.ReactNode;
}

export const ConsoleShell: React.FC<ConsoleShellProps> = ({ activeNav, children }) => {
  const { user, logout } = useAuth();
  const {
    navigate,
    incidents,
    auditEvents,
    kbDocs,
    agents,
    geminiLive,
    integrityVerified,
    headHash,
    executionMode,
    setExecutionMode,
    configureGeminiKey,
    pushToast,
    notifications,
    markAllNotificationsRead,
    openIncidentsCount,
    pendingApprovalsCount,
    toasts,
    dismissToast,
    resetDemoData,
  } = useAegis();

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [connectorsOpen, setConnectorsOpen] = useState(false);
  const [geminiKeyInput, setGeminiKeyInput] = useState('');
  const [geminiModelInput, setGeminiModelInput] = useState('gemini-3.5-flash-lite');
  const [savingGemini, setSavingGemini] = useState(false);
  const [copiedWebhook, setCopiedWebhook] = useState(false);
  const [switchingMode, setSwitchingMode] = useState(false);

  const initials = user?.full_name
    ? user.full_name
        .split(/\s+/)
        .filter(Boolean)
        .map((p) => p[0])
        .join('')
        .slice(0, 2)
        .toUpperCase()
    : 'AE';

  const searchInputRef = useRef<HTMLInputElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);
  const contentScrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    contentScrollRef.current?.scrollTo({ top: 0 });
  }, [activeNav]);

  const unreadCount = notifications.filter((n) => !n.read).length;

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
        setSearchFocused(true);
      } else if (e.key === 'Escape') {
        setSearchFocused(false);
        setNotifOpen(false);
        setProfileOpen(false);
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    const onClickOutside = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
      if (profileRef.current && !profileRef.current.contains(e.target as Node)) {
        setProfileOpen(false);
      }
    };
    document.addEventListener('mousedown', onClickOutside);
    return () => document.removeEventListener('mousedown', onClickOutside);
  }, []);

  const searchResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return { incidents: [], docs: [], logs: [] };
    return {
      incidents: incidents
        .filter(
          (i) =>
            i.id.toLowerCase().includes(q) ||
            i.title.toLowerCase().includes(q) ||
            i.service.toLowerCase().includes(q)
        )
        .slice(0, 4),
      docs: kbDocs
        .filter(
          (d) =>
            d.code.toLowerCase().includes(q) ||
            d.title.toLowerCase().includes(q) ||
            d.snippet.toLowerCase().includes(q)
        )
        .slice(0, 3),
      logs: auditEvents
        .filter(
          (ev) =>
            ev.incidentId.toLowerCase().includes(q) ||
            ev.details.toLowerCase().includes(q) ||
            ev.actor.toLowerCase().includes(q)
        )
        .slice(0, 3),
    };
  }, [auditEvents, incidents, kbDocs, searchQuery]);

  const navItems: Array<{
    id: RoutePath;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: number;
    badgeTone?: 'neutral' | 'warning';
  }> = [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      {
        id: 'incidents',
        label: 'Incidents',
        icon: Flame,
        badge: openIncidentsCount,
        badgeTone: 'neutral',
      },
      {
        id: 'approvals',
        label: 'Approvals',
        icon: CheckSquare,
        badge: pendingApprovalsCount,
        badgeTone: 'warning',
      },
      { id: 'audit-trail', label: 'Audit Trail', icon: ScrollText },
      { id: 'knowledge-base', label: 'Knowledge Base', icon: BookOpen },
      { id: 'agents', label: 'Agents', icon: Cpu },
      { id: 'simulator', label: 'Simulator', icon: FlaskConical },
      { id: 'evaluation', label: 'Evaluation', icon: BarChart3 },
      ...(user?.role === 'ADMIN'
        ? [{ id: 'users' as RoutePath, label: 'User Management', icon: Users }]
        : []),
    ];

  const isNavActive = (itemId: RoutePath) => {
    if (itemId === 'incidents' && activeNav === 'incident-detail') return true;
    return activeNav === itemId;
  };

  const handleNavClick = (id: RoutePath) => {
    setMobileMenuOpen(false);
    navigate(id);
  };

  return (
    <div className="h-screen supports-[height:100dvh]:h-dvh overflow-hidden flex bg-background text-on-background">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Left Sidebar (240px on desktop, collapsible drawer on mobile) */}
      <aside
        id="sidebar"
        className={`${mobileMenuOpen ? 'fixed inset-y-0 left-0 z-40 flex' : 'hidden lg:flex'
          } flex-col w-sidebar-width shrink-0 h-full overflow-hidden bg-surface border-r border-border`}
      >
        <div className="h-topbar-height shrink-0 px-gutter-lg flex items-center justify-between gap-gutter-sm border-b border-border">
          <button
            type="button"
            onClick={() => handleNavClick('landing')}
            className="flex items-center gap-gutter-sm text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded"
          >
            <div className="w-8 h-8 rounded bg-primary-container border border-primary/30 flex items-center justify-center text-primary shrink-0">
              <ShieldAlert className="w-4 h-4" aria-hidden="true" />
            </div>
            <div className="flex flex-col min-w-0">
              <span className="font-title text-title-md text-on-surface leading-tight whitespace-nowrap">
                AegisOps
              </span>
              <span className="font-label text-label-sm text-on-surface-muted leading-tight whitespace-nowrap">
                Incident Console
              </span>
            </div>
          </button>

          {mobileMenuOpen && (
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation"
              className="lg:hidden p-1 rounded text-on-surface-muted hover:text-on-surface"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        <nav
          aria-label="Primary Navigation"
          className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-gutter-md py-gutter-lg flex flex-col gap-gutter-xs"
        >
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = isNavActive(item.id);
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNavClick(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center justify-between gap-gutter-sm px-3 py-2 rounded text-left transition-colors duration-100 whitespace-nowrap ${active
                  ? 'bg-primary-container border border-primary/30 text-primary'
                  : 'border border-transparent text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated'
                  }`}
              >
                <span className="flex items-center gap-gutter-sm">
                  <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span className="font-label text-label-lg">{item.label}</span>
                </span>

                {typeof item.badge === 'number' && (
                  <span
                    role="status"
                    className={`inline-flex items-center justify-center min-w-[20px] h-5 px-1.5 rounded-full border font-mono text-label-md tabular-nums ${item.badgeTone === 'warning'
                      ? 'bg-warning-container border-warning/30 text-on-warning-container'
                      : 'bg-surface border-border text-on-surface'
                      }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-gutter-md border-t border-border shrink-0">
          <button
            type="button"
            onClick={() => handleNavClick('agents')}
            className="w-full p-3 rounded bg-background border border-border hover:border-primary/40 flex items-center gap-gutter-sm text-left transition-colors"
          >
            <span
              role="status"
              aria-label={`${agents.length} agents online`}
              className="w-2 h-2 rounded-full bg-primary shrink-0"
            />
            <div className="flex flex-col min-w-0">
              <span className="font-label text-label-md text-on-surface whitespace-nowrap">
                {agents.filter((a) => a.status !== 'Idle').length} / {agents.length || 6} Agents Active
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted truncate">
                {geminiLive ? 'gemini-3.5 • us-east-prod' : 'us-east-prod • offline-rag'}
              </span>
            </div>
          </button>
        </div>
      </aside>

      {/* Main Shell */}
      <div className="flex-1 flex flex-col min-w-0 min-h-0 h-full">
        {/* Top Bar (64px) */}
        <header className="relative h-topbar-height shrink-0 px-gutter-lg bg-surface border-b border-border flex items-center justify-between gap-gutter-md z-30">
          <div className="flex items-center gap-gutter-md flex-1 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Open navigation"
              className="lg:hidden inline-flex items-center justify-center w-9 h-9 rounded border border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated shrink-0"
            >
              <Menu className="w-4 h-4" aria-hidden="true" />
            </button>

            <div className="relative flex-1 max-w-md">
              <Search
                className="w-4 h-4 text-on-surface-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                ref={searchInputRef}
                type="search"
                value={searchQuery}
                onFocus={() => setSearchFocused(true)}
                onBlur={() => window.setTimeout(() => setSearchFocused(false), 180)}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setSearchFocused(true);
                }}
                placeholder="Search incidents, runbooks, or agent logs..."
                aria-label="Global search"
                className="w-full pl-9 pr-14 py-1.5 rounded bg-background border border-border font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
              />
              <span className="hidden sm:inline-flex items-center px-1.5 py-0.5 rounded-sm bg-surface-elevated border border-border font-mono text-mono-sm text-on-surface-muted absolute right-2 top-1/2 -translate-y-1/2 pointer-events-none">
                ⌘K
              </span>

              {/* Global Search Popover */}
              {searchFocused && searchQuery.trim().length > 0 && (
                <div className="absolute left-0 right-0 top-full mt-2 rounded-md bg-surface border border-border shadow-xl z-50 p-2 flex flex-col gap-2 max-h-96 overflow-y-auto">
                  {searchResults.incidents.length === 0 &&
                    searchResults.docs.length === 0 &&
                    searchResults.logs.length === 0 ? (
                    <div className="px-3 py-4 text-center font-body text-body-sm text-on-surface-muted">
                      No matching incidents, runbooks, or logs for "{searchQuery}"
                    </div>
                  ) : (
                    <>
                      {searchResults.incidents.length > 0 && (
                        <div>
                          <div className="px-2 py-1 font-label text-label-sm text-on-surface-muted uppercase tracking-wider">
                            Incidents
                          </div>
                          {searchResults.incidents.map((inc) => (
                            <button
                              key={inc.id}
                              type="button"
                              onMouseDown={() => {
                                setSearchQuery('');
                                setSearchFocused(false);
                                navigate('incident-detail', inc.id);
                              }}
                              className="w-full text-left px-2.5 py-2 rounded hover:bg-surface-elevated flex items-center justify-between gap-2"
                            >
                              <span className="flex items-center gap-2 min-w-0">
                                <span className="font-mono text-mono-sm text-primary shrink-0">
                                  {inc.id}
                                </span>
                                <span className="font-body text-body-sm text-on-surface truncate">
                                  {inc.title}
                                </span>
                              </span>
                              <span className="font-mono text-mono-sm text-on-surface-muted shrink-0">
                                {inc.status}
                              </span>
                            </button>
                          ))}
                        </div>
                      )}

                      {searchResults.docs.length > 0 && (
                        <div>
                          <div className="px-2 py-1 font-label text-label-sm text-on-surface-muted uppercase tracking-wider">
                            Knowledge Base
                          </div>
                          {searchResults.docs.map((doc) => (
                            <button
                              key={doc.id}
                              type="button"
                              onMouseDown={() => {
                                setSearchQuery('');
                                setSearchFocused(false);
                                navigate('knowledge-base');
                              }}
                              className="w-full text-left px-2.5 py-2 rounded hover:bg-surface-elevated flex items-center justify-between gap-2"
                            >
                              <span className="flex items-center gap-2 min-w-0">
                                <span className="font-mono text-mono-sm text-primary shrink-0">
                                  {doc.code}
                                </span>
                                <span className="font-body text-body-sm text-on-surface truncate">
                                  {doc.title}
                                </span>
                              </span>
                              <span className="font-label text-label-sm text-on-surface-muted shrink-0">
                                {doc.badgeLabel}
                              </span>
                            </button>
                          ))}
                        </div>
                      )}

                      {searchResults.logs.length > 0 && (
                        <div>
                          <div className="px-2 py-1 font-label text-label-sm text-on-surface-muted uppercase tracking-wider">
                            Audit Events
                          </div>
                          {searchResults.logs.map((ev) => (
                            <button
                              key={ev.id}
                              type="button"
                              onMouseDown={() => {
                                setSearchQuery('');
                                setSearchFocused(false);
                                navigate('audit-trail');
                              }}
                              className="w-full text-left px-2.5 py-2 rounded hover:bg-surface-elevated flex items-center justify-between gap-2"
                            >
                              <span className="flex items-center gap-2 min-w-0">
                                <span className="font-mono text-mono-sm text-primary shrink-0">
                                  {ev.incidentId}
                                </span>
                                <span className="font-body text-body-sm text-on-surface truncate">
                                  {ev.details}
                                </span>
                              </span>
                              <span className="font-mono text-mono-sm text-on-surface-muted shrink-0">
                                {ev.actor}
                              </span>
                            </button>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}
            </div>
          </div>

          <div className="flex items-center gap-gutter-md shrink-0">
            <button
              type="button"
              onClick={() => navigate('simulator')}
              className={`hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border transition-colors whitespace-nowrap shrink-0 ${
                executionMode === 'LIVE'
                  ? 'bg-critical-container border-critical/30 text-on-critical-container hover:border-critical/60'
                  : 'bg-warning-container border-warning/30 text-on-warning-container hover:border-warning/60'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${executionMode === 'LIVE' ? 'bg-critical' : 'bg-warning'}`}
                aria-hidden="true"
              />
              <span className="font-label text-label-md">{executionMode} Mode</span>
            </button>

            {/* Notifications Dropdown */}
            <div className="relative" ref={notifRef}>
              <button
                type="button"
                onClick={() => setNotifOpen((v) => !v)}
                aria-label="Notifications"
                className="relative inline-flex items-center justify-center w-9 h-9 rounded border border-border bg-transparent hover:bg-surface-elevated text-on-surface-muted hover:text-on-surface transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                <Bell className="w-4 h-4" aria-hidden="true" />
                {unreadCount > 0 && (
                  <span className="w-2 h-2 rounded-full bg-critical absolute top-1.5 right-1.5" aria-hidden="true" />
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-md bg-surface border border-border shadow-xl z-50 overflow-hidden">
                  <div className="px-4 py-3 border-b border-border flex items-center justify-between">
                    <span className="font-label text-label-lg text-on-surface">Notifications</span>
                    <button
                      type="button"
                      onClick={markAllNotificationsRead}
                      className="font-label text-label-md text-primary hover:text-primary-hover"
                    >
                      Mark all read
                    </button>
                  </div>
                  <div className="divide-y divide-border max-h-72 overflow-y-auto">
                    {notifications.map((n) => (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => {
                          setNotifOpen(false);
                          navigate('incident-detail', n.incidentId);
                        }}
                        className="w-full text-left px-4 py-3 hover:bg-surface-elevated flex flex-col gap-1 transition-colors"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-mono-sm text-primary">{n.incidentId}</span>
                          <span className="font-mono text-mono-sm text-on-surface-muted">{n.time}</span>
                        </div>
                        <p className={`font-body text-body-sm ${n.read ? 'text-on-surface-muted' : 'text-on-surface'}`}>
                          {n.title}
                        </p>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Operator Profile Menu */}
            <div className="relative" ref={profileRef}>
              <button
                type="button"
                onClick={() => setProfileOpen((v) => !v)}
                aria-label={user ? `User menu: ${user.full_name}` : 'Sign in or open user menu'}
                className="inline-flex items-center gap-gutter-sm pl-1 pr-2.5 py-1 rounded-full border border-border bg-background hover:bg-surface-elevated transition-colors duration-100 whitespace-nowrap shrink-0"
              >
                <span className="w-7 h-7 rounded-full bg-primary-container border border-primary/30 text-primary flex items-center justify-center font-label text-label-md font-semibold">
                  {initials}
                </span>
                <span className="hidden md:flex items-center gap-1.5 font-label text-label-md text-on-surface">
                  <span>{user ? user.full_name : 'Sign In'}</span>
                  {user && (
                    <span className="px-1.5 py-0.5 rounded bg-surface-elevated border border-border font-mono text-label-sm text-primary">
                      {user.role}
                    </span>
                  )}
                </span>
              </button>

              {profileOpen && (
                <div className="absolute right-0 mt-2 w-64 rounded-md bg-surface border border-border shadow-xl z-50 p-1.5 flex flex-col gap-1">
                  <div className="px-3 py-2 border-b border-border">
                    <div className="font-label text-label-lg text-on-surface">
                      {user ? user.full_name : 'Unauthenticated'}
                    </div>
                    <div className="font-mono text-mono-sm text-on-surface-muted truncate">
                      {user ? `${user.email} · ${user.role}` : 'Authentication required'}
                    </div>
                  </div>
                  {user ? (
                    <>
                      <button
                        type="button"
                        onClick={() => {
                          setProfileOpen(false);
                          navigate('profile');
                        }}
                        className="w-full text-left px-3 py-2 rounded hover:bg-surface-elevated font-body text-body-sm text-on-surface flex items-center gap-2"
                      >
                        <User className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
                        Profile &amp; Security
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setProfileOpen(false);
                          navigate('sessions');
                        }}
                        className="w-full text-left px-3 py-2 rounded hover:bg-surface-elevated font-body text-body-sm text-on-surface flex items-center gap-2"
                      >
                        <Monitor className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
                        Active Sessions
                      </button>
                      {user.role === 'ADMIN' && (
                        <button
                          type="button"
                          onClick={() => {
                            setProfileOpen(false);
                            navigate('users');
                          }}
                          className="w-full text-left px-3 py-2 rounded hover:bg-surface-elevated font-body text-body-sm text-on-surface flex items-center gap-2"
                        >
                          <Users className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
                          User Management
                        </button>
                      )}
                    </>
                  ) : (
                    <button
                      type="button"
                      onClick={() => {
                        setProfileOpen(false);
                        navigate('login');
                      }}
                      className="w-full text-left px-3 py-2 rounded hover:bg-surface-elevated font-body text-body-sm text-primary flex items-center gap-2"
                    >
                      <LogIn className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
                      Sign In
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      setProfileOpen(false);
                      setConnectorsOpen(true);
                    }}
                    className="w-full text-left px-3 py-2 rounded hover:bg-surface-elevated font-body text-body-sm text-on-surface flex items-center gap-2"
                  >
                    <Plug className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
                    System Connectors &amp; Gemini
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setProfileOpen(false);
                      navigate('landing');
                    }}
                    className="w-full text-left px-3 py-2 rounded hover:bg-surface-elevated font-body text-body-sm text-on-surface"
                  >
                    Product Overview
                  </button>
                  {user?.role === 'ADMIN' && (
                    <button
                      type="button"
                      onClick={() => {
                        setProfileOpen(false);
                        resetDemoData();
                      }}
                      className="w-full text-left px-3 py-2 rounded hover:bg-surface-elevated font-body text-body-sm text-warning flex items-center gap-2"
                    >
                      <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                      Reset Demo Data (Admin)
                    </button>
                  )}
                  {user && (
                    <button
                      type="button"
                      onClick={() => {
                        setProfileOpen(false);
                        void logout().then(() => navigate('login'));
                      }}
                      className="w-full text-left px-3 py-2 rounded hover:bg-surface-elevated font-body text-body-sm text-critical flex items-center gap-2 border-t border-border mt-1 pt-2"
                    >
                      <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                      Sign Out
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Independently Scrollable Page Content */}
        <div
          id="main-content-scroll"
          ref={contentScrollRef}
          className="flex-1 min-h-0 overflow-y-auto overscroll-contain"
        >
          <main className="p-gutter-lg max-w-[1440px] w-full mx-auto flex flex-col gap-gutter-lg">
            {children}
          </main>
        </div>
      </div>

      {/* System Connectors & Gemini Modal */}
      {connectorsOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="connectors-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
        >
          <div className="w-full max-w-lg rounded-md bg-surface border border-border shadow-2xl overflow-hidden flex flex-col">
            <header className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between gap-4">
              <div>
                <h2 id="connectors-modal-title" className="font-headline text-headline-md text-on-surface">
                  Enterprise Connectors &amp; Gemini AI
                </h2>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Live LLM reasoning status, Alertmanager webhook intake, and policy engine metadata.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setConnectorsOpen(false)}
                aria-label="Close modal"
                className="p-1.5 rounded border border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated"
              >
                <X className="w-4 h-4" />
              </button>
            </header>

            <div className="p-gutter-lg flex flex-col gap-gutter-md">
              <div className="grid grid-cols-2 gap-gutter-sm">
                <div className="p-3 rounded bg-background border border-border">
                  <span className="font-label text-label-sm text-on-surface-muted">Reasoning Mode</span>
                  <div className="mt-1 flex items-center gap-1.5 font-mono text-mono-sm text-on-surface">
                    <span className={`w-2 h-2 rounded-full ${geminiLive ? 'bg-primary' : 'bg-warning'}`} />
                    {geminiLive ? 'Gemini Live' : 'Deterministic Fallback'}
                  </div>
                </div>
                <div className="p-3 rounded bg-background border border-border">
                  <span className="font-label text-label-sm text-on-surface-muted">Policy &amp; Audit Chain</span>
                  <div className="mt-1 font-mono text-mono-sm text-primary">
                    v2.4-strict · {integrityVerified ? headHash : 'Verify needed'}
                  </div>
                </div>
              </div>

              <div className="p-3 rounded bg-background border border-border flex items-center justify-between gap-2">
                <div>
                  <span className="font-label text-label-md text-on-surface">Execution Mode</span>
                  <p className="font-mono text-mono-sm text-on-surface-muted">
                    Current: {executionMode} (LIVE infra mutations disabled)
                  </p>
                </div>
                <div className="flex items-center gap-1.5">
                  {(['DEMO', 'SANDBOX'] as ExecutionMode[]).map((m) => (
                    <button
                      key={m}
                      type="button"
                      disabled={switchingMode || executionMode === m}
                      onClick={async () => {
                        setSwitchingMode(true);
                        await setExecutionMode(m);
                        setSwitchingMode(false);
                      }}
                      className={`px-2.5 py-1 rounded border font-label text-label-sm transition-colors ${
                        executionMode === m
                          ? 'bg-primary text-on-primary border-primary'
                          : 'bg-surface border-border text-on-surface-muted hover:text-on-surface'
                      }`}
                    >
                      {m}
                    </button>
                  ))}
                </div>
              </div>

              <div className="p-3 rounded bg-background border border-border flex flex-col gap-1.5">
                <span className="font-label text-label-md text-on-surface">
                  Alertmanager Webhook Endpoint (HMAC / Secret required)
                </span>
                <div className="flex items-center justify-between gap-2">
                  <code className="font-mono text-mono-sm text-primary truncate">
                    POST {window.location.origin}/api/webhooks/alertmanager
                  </code>
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(`${window.location.origin}/api/webhooks/alertmanager`);
                      } catch {
                        // ignore clipboard error
                      }
                      setCopiedWebhook(true);
                      pushToast('Webhook URL copied', 'Alertmanager endpoint copied to clipboard.', 'primary');
                      window.setTimeout(() => setCopiedWebhook(false), 1800);
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-sm text-on-surface shrink-0"
                  >
                    {copiedWebhook ? <Check className="w-3.5 h-3.5 text-primary" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedWebhook ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>

              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  setSavingGemini(true);
                  const live = await configureGeminiKey(geminiKeyInput, geminiModelInput);
                  setSavingGemini(false);
                  if (live) {
                    setGeminiKeyInput('');
                    setConnectorsOpen(false);
                  }
                }}
                className="flex flex-col gap-gutter-sm pt-2 border-t border-border"
              >
                <span className="font-label text-label-md text-on-surface">
                  Connect Google Gemini API Key (session memory only)
                </span>
                <input
                  type="password"
                  value={geminiKeyInput}
                  onChange={(e) => setGeminiKeyInput(e.target.value)}
                  placeholder="AIza... (leave blank to keep offline deterministic fallback)"
                  className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                />
                <div className="flex items-center gap-gutter-sm">
                  <input
                    type="text"
                    value={geminiModelInput}
                    onChange={(e) => setGeminiModelInput(e.target.value)}
                    placeholder="gemini-3.5-flash-lite"
                    className="flex-1 px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                  <button
                    type="submit"
                    disabled={savingGemini}
                    className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium disabled:opacity-60"
                  >
                    {savingGemini ? 'Applying…' : 'Apply Gemini Config'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      )}

      {/* Live Toast Notifications */}
      {toasts.length > 0 && (
        <div
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none px-4 sm:px-0"
        >
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className={`pointer-events-auto rounded-md bg-surface border p-3.5 shadow-xl flex items-start justify-between gap-3 ${toast.tone === 'critical'
                ? 'border-critical/50'
                : toast.tone === 'warning'
                  ? 'border-warning/50'
                  : 'border-primary/50'
                }`}
            >
              <div className="flex flex-col gap-0.5 min-w-0">
                <span
                  className={`font-label text-label-lg ${toast.tone === 'critical'
                    ? 'text-critical'
                    : toast.tone === 'warning'
                      ? 'text-warning'
                      : 'text-primary'
                    }`}
                >
                  {toast.title}
                </span>
                {toast.description && (
                  <span className="font-body text-body-sm text-on-surface-muted">
                    {toast.description}
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => dismissToast(toast.id)}
                aria-label="Dismiss notification"
                className="text-on-surface-muted hover:text-on-surface p-0.5 shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
