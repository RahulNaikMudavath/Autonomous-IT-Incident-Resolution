import React, { useCallback, useEffect, useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  Search,
  Shield,
  UserCheck,
  UserMinus,
  Users,
  X,
} from 'lucide-react';
import { ConsoleShell } from '../components/ConsoleShell';
import { AdminRoute } from '../components/auth/AdminRoute';
import { PasswordInput } from '../components/auth/PasswordInput';
import { PasswordStrength } from '../components/auth/PasswordStrength';
import { useAegis } from '../context/AegisContext';
import { useAuth } from '../context/AuthContext';
import { ApiError } from '../services/apiClient';
import { userService } from '../services/userService';
import { AdminResetResult, AuthUser, UserRole, UserStats } from '../types/auth';

const ROLES: UserRole[] = ['ADMIN', 'OPERATOR', 'ANALYST', 'VIEWER'];

type ConfirmActionState =
  | { type: 'activate'; target: AuthUser }
  | { type: 'deactivate'; target: AuthUser }
  | { type: 'revoke-sessions'; target: AuthUser }
  | { type: 'reset-password'; target: AuthUser }
  | null;

export const UserManagementPage: React.FC = () => {
  const { user: currentUser } = useAuth();
  const { pushToast } = useAegis();

  const [users, setUsers] = useState<AuthUser[]>([]);
  const [stats, setStats] = useState<UserStats>({ total: 0, active: 0, inactive: 0 });
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const perPage = 10;

  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [loading, setLoading] = useState(true);

  const [createOpen, setCreateOpen] = useState(false);
  const [createName, setCreateName] = useState('');
  const [createEmail, setCreateEmail] = useState('');
  const [createPassword, setCreatePassword] = useState('');
  const [createRole, setCreateRole] = useState<UserRole>('OPERATOR');
  const [createActive, setCreateActive] = useState(true);
  const [createMustChange, setCreateMustChange] = useState(true);
  const [createError, setCreateError] = useState<string | null>(null);
  const [savingCreate, setSavingCreate] = useState(false);

  const [editTarget, setEditTarget] = useState<AuthUser | null>(null);
  const [editName, setEditName] = useState('');
  const [editEmail, setEditEmail] = useState('');
  const [editRole, setEditRole] = useState<UserRole>('VIEWER');
  const [editActive, setEditActive] = useState(true);
  const [editMustChange, setEditMustChange] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);
  const [savingEdit, setSavingEdit] = useState(false);

  const [confirmState, setConfirmState] = useState<ConfirmActionState>(null);
  const [confirmLoading, setConfirmLoading] = useState(false);

  const [resetResult, setResetResult] = useState<{ user: AuthUser; data: AdminResetResult } | null>(null);
  const [copiedTemp, setCopiedTemp] = useState(false);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    try {
      const data = await userService.listUsers({
        q: search.trim(),
        role: roleFilter,
        status: statusFilter,
        page,
        perPage,
      });
      setUsers(data.items);
      setStats(data.stats);
      setTotal(data.total);
    } catch (err) {
      pushToast(
        'Failed to load users',
        err instanceof ApiError ? err.detail : 'Unable to fetch user directory.',
        'critical'
      );
    } finally {
      setLoading(false);
    }
  }, [search, roleFilter, statusFilter, page, pushToast]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  const totalPages = Math.max(1, Math.ceil(total / perPage));

  const openEditModal = (u: AuthUser) => {
    setEditTarget(u);
    setEditName(u.full_name);
    setEditEmail(u.email);
    setEditRole(u.role);
    setEditActive(u.is_active);
    setEditMustChange(u.must_change_password);
    setEditError(null);
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError(null);
    setSavingCreate(true);
    try {
      const created = await userService.createUser({
        full_name: createName,
        email: createEmail,
        password: createPassword,
        role: createRole,
        is_active: createActive,
        must_change_password: createMustChange,
      });
      setCreateOpen(false);
      setCreateName('');
      setCreateEmail('');
      setCreatePassword('');
      setCreateRole('OPERATOR');
      pushToast('User provisioned', `Created ${created.role} account for ${created.email}.`, 'primary');
      await loadUsers();
    } catch (err) {
      setCreateError(err instanceof ApiError ? err.detail : 'Could not create user.');
    } finally {
      setSavingCreate(false);
    }
  };

  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editTarget) return;
    setEditError(null);
    setSavingEdit(true);
    try {
      const updated = await userService.updateUser(editTarget.id, {
        full_name: editName,
        email: editEmail,
        role: editRole,
        is_active: editActive,
        must_change_password: editMustChange,
      });
      setEditTarget(null);
      pushToast('User updated', `Saved changes for ${updated.email}.`, 'primary');
      await loadUsers();
    } catch (err) {
      setEditError(err instanceof ApiError ? err.detail : 'Could not update user.');
    } finally {
      setSavingEdit(false);
    }
  };

  const executeConfirmedAction = async () => {
    if (!confirmState) return;
    setConfirmLoading(true);
    const { type, target } = confirmState;
    try {
      if (type === 'activate') {
        await userService.activateUser(target.id);
        pushToast('Account activated', `${target.email} is now active.`, 'primary');
      } else if (type === 'deactivate') {
        await userService.deactivateUser(target.id);
        pushToast('Account deactivated', `${target.email} deactivated and sessions revoked.`, 'warning');
      } else if (type === 'revoke-sessions') {
        const res = await userService.revokeUserSessions(target.id);
        pushToast('Sessions revoked', `Revoked ${res.revoked_sessions} active session(s) for ${target.email}.`, 'warning');
      } else if (type === 'reset-password') {
        const res = await userService.initiatePasswordReset(target.id);
        setResetResult({ user: target, data: res });
        setCopiedTemp(false);
        pushToast(
          'Password reset initiated',
          res.email_sent
            ? `Sent reset instructions to ${target.email}.`
            : `Generated temporary password for ${target.email}.`,
          'warning'
        );
      }
      setConfirmState(null);
      await loadUsers();
    } catch (err) {
      pushToast(
        'Action failed',
        err instanceof ApiError ? err.detail : 'Could not complete administrative action.',
        'critical'
      );
    } finally {
      setConfirmLoading(false);
    }
  };

  return (
    <AdminRoute>
      <ConsoleShell activeNav="users">
        <header className="flex flex-wrap items-center justify-between gap-gutter-md">
          <div>
            <h1 className="font-headline text-headline-lg text-on-surface">User Management</h1>
            <p className="font-body text-body-md text-on-surface-muted mt-1">
              Administrator-controlled account provisioning, roles, and session security
            </p>
          </div>
          <div className="flex items-center gap-gutter-sm">
            <button
              type="button"
              onClick={() => void loadUsers()}
              className="inline-flex items-center gap-2 px-3 py-2 rounded border border-border bg-surface hover:bg-surface-elevated font-label text-label-md text-on-surface"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => {
                setCreateError(null);
                setCreateOpen(true);
              }}
              className="inline-flex items-center gap-2 px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-lg font-medium"
            >
              <Plus className="w-4 h-4" aria-hidden="true" />
              Provision User
            </button>
          </div>
        </header>

        {/* Live Directory KPIs */}
        <section className="grid grid-cols-1 sm:grid-cols-3 gap-gutter-md" aria-label="User Directory Summary">
          <div className="bg-surface border border-border rounded-md p-gutter-md flex items-center justify-between">
            <div>
              <span className="font-label text-label-sm text-on-surface-muted">Total Users</span>
              <div className="font-headline text-headline-lg text-on-surface tabular-nums mt-1">{stats.total}</div>
            </div>
            <Users className="w-6 h-6 text-primary" aria-hidden="true" />
          </div>
          <div className="bg-surface border border-border rounded-md p-gutter-md flex items-center justify-between">
            <div>
              <span className="font-label text-label-sm text-on-surface-muted">Active Accounts</span>
              <div className="font-headline text-headline-lg text-primary tabular-nums mt-1">{stats.active}</div>
            </div>
            <UserCheck className="w-6 h-6 text-primary" aria-hidden="true" />
          </div>
          <div className="bg-surface border border-border rounded-md p-gutter-md flex items-center justify-between">
            <div>
              <span className="font-label text-label-sm text-on-surface-muted">Inactive Accounts</span>
              <div className="font-headline text-headline-lg text-warning tabular-nums mt-1">{stats.inactive}</div>
            </div>
            <UserMinus className="w-6 h-6 text-warning" aria-hidden="true" />
          </div>
        </section>

        {/* Filters */}
        <section className="bg-surface border border-border rounded-md p-gutter-md flex flex-wrap items-center gap-gutter-md">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-on-surface-muted absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setPage(1);
                setSearch(e.target.value);
              }}
              placeholder="Search by name, email, or UUID…"
              className="w-full pl-9 pr-3 py-2 rounded bg-background border border-border font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:outline-none focus:border-primary"
            />
          </div>

          <select
            aria-label="Filter by role"
            value={roleFilter}
            onChange={(e) => {
              setPage(1);
              setRoleFilter(e.target.value);
            }}
            className="px-3 py-2 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary"
          >
            <option value="all">All Roles</option>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => {
              setPage(1);
              setStatusFilter(e.target.value);
            }}
            className="px-3 py-2 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary"
          >
            <option value="all">All Statuses</option>
            <option value="active">Active</option>
            <option value="inactive">Inactive</option>
          </select>
        </section>

        {/* Users Table */}
        <section className="bg-surface border border-border rounded-md overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border bg-background/60">
                  <th className="py-3 px-4 font-label text-label-sm text-on-surface-muted uppercase">User</th>
                  <th className="py-3 px-4 font-label text-label-sm text-on-surface-muted uppercase">Role</th>
                  <th className="py-3 px-4 font-label text-label-sm text-on-surface-muted uppercase">Status</th>
                  <th className="py-3 px-4 font-label text-label-sm text-on-surface-muted uppercase">Last Login</th>
                  <th className="py-3 px-4 font-label text-label-sm text-on-surface-muted uppercase text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {users.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 px-4 text-center font-body text-body-md text-on-surface-muted">
                      {loading ? 'Loading user accounts…' : 'No matching users found.'}
                    </td>
                  </tr>
                ) : (
                  users.map((u) => {
                    const isSelf = u.id === currentUser?.id;
                    return (
                      <tr key={u.id} className="hover:bg-surface-elevated/40">
                        <td className="py-3 px-4">
                          <div className="flex items-center gap-2">
                            <span className="font-label text-label-lg text-on-surface">{u.full_name}</span>
                            {isSelf && (
                              <span className="px-1.5 py-0.5 rounded bg-primary-container border border-primary/30 text-primary font-mono text-label-sm">
                                You
                              </span>
                            )}
                            {u.must_change_password && (
                              <span className="px-1.5 py-0.5 rounded bg-warning-container border border-warning/30 text-on-warning-container font-mono text-label-sm">
                                Reset Pending
                              </span>
                            )}
                          </div>
                          <div className="font-mono text-mono-sm text-on-surface-muted">{u.email}</div>
                        </td>
                        <td className="py-3 px-4">
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-border bg-background font-mono text-mono-sm text-on-surface">
                            <Shield className="w-3 h-3 text-primary" aria-hidden="true" />
                            {u.role}
                          </span>
                        </td>
                        <td className="py-3 px-4">
                          <span
                            className={`inline-flex items-center px-2 py-0.5 rounded-full border font-label text-label-sm ${
                              u.is_active
                                ? 'bg-primary-container border-primary/30 text-on-primary-container'
                                : 'bg-critical-container border-critical/30 text-on-critical-container'
                            }`}
                          >
                            {u.is_active ? 'Active' : 'Inactive'}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono text-mono-sm text-on-surface-muted">
                          {u.last_login_at || 'Never'}
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex items-center justify-end gap-1.5 flex-wrap">
                            <button
                              type="button"
                              onClick={() => openEditModal(u)}
                              className="px-2.5 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-sm text-on-surface"
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setConfirmState({
                                  type: u.is_active ? 'deactivate' : 'activate',
                                  target: u,
                                })
                              }
                              className={`px-2.5 py-1 rounded border font-label text-label-sm ${
                                u.is_active
                                  ? 'border-warning/40 text-warning hover:bg-warning-container/40'
                                  : 'border-primary/40 text-primary hover:bg-primary-container/40'
                              }`}
                            >
                              {u.is_active ? 'Deactivate' : 'Activate'}
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmState({ type: 'revoke-sessions', target: u })}
                              className="px-2.5 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-sm text-on-surface-muted hover:text-on-surface"
                            >
                              Revoke Sessions
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmState({ type: 'reset-password', target: u })}
                              className="px-2.5 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-sm text-on-surface"
                            >
                              Reset Password
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div className="px-4 py-3 border-t border-border flex items-center justify-between text-on-surface-muted font-mono text-mono-sm">
            <span>
              Page {page} of {totalPages} • {total} matching
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 rounded border border-border hover:bg-surface-elevated disabled:opacity-40"
              >
                Prev
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="px-2.5 py-1 rounded border border-border hover:bg-surface-elevated disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </section>

        {/* Create User Modal */}
        {createOpen && (
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Provision New User"
            className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <div className="w-full max-w-lg bg-surface border border-border rounded-md shadow-2xl overflow-hidden">
              <div className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between">
                <h2 className="font-headline text-headline-md text-on-surface">Provision User Account</h2>
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="p-1.5 rounded hover:bg-surface-elevated text-on-surface-muted"
                  aria-label="Close modal"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <form onSubmit={handleCreateSubmit} className="p-gutter-lg flex flex-col gap-gutter-md">
                {createError && (
                  <div role="alert" className="p-3 rounded bg-critical-container border border-critical/30 text-on-critical-container font-body text-body-sm">
                    {createError}
                  </div>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm">
                  <label className="flex flex-col gap-1.5">
                    <span className="font-label text-label-md text-on-surface">Full Name</span>
                    <input
                      type="text"
                      required
                      value={createName}
                      onChange={(e) => setCreateName(e.target.value)}
                      placeholder="Jordan Patel"
                      className="px-3 py-2 rounded bg-background border border-border font-body text-body-sm text-on-surface focus:outline-none focus:border-primary"
                    />
                  </label>
                  <label className="flex flex-col gap-1.5">
                    <span className="font-label text-label-md text-on-surface">Work Email</span>
                    <input
                      type="email"
                      required
                      value={createEmail}
                      onChange={(e) => setCreateEmail(e.target.value)}
                      placeholder="jordan@company.com"
                      className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                    />
                  </label>
                </div>

                <label className="flex flex-col gap-1.5">
                  <span className="font-label text-label-md text-on-surface">Role</span>
                  <select
                    value={createRole}
                    onChange={(e) => setCreateRole(e.target.value as UserRole)}
                    className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                  >
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                </label>

                <PasswordInput
                  id="create-user-password"
                  label="Initial Password"
                  value={createPassword}
                  onChange={setCreatePassword}
                  autoComplete="new-password"
                  placeholder="Minimum 15 characters or passphrase"
                />

                <PasswordStrength password={createPassword} />

                <div className="flex flex-wrap items-center gap-gutter-lg pt-1">
                  <label className="inline-flex items-center gap-2 font-body text-body-sm text-on-surface cursor-pointer">
                    <input
                      type="checkbox"
                      checked={createActive}
                      onChange={(e) => setCreateActive(e.target.checked)}
                      className="accent-primary"
                    />
                    Account active immediately
                  </label>
                  <label className="inline-flex items-center gap-2 font-body text-body-sm text-on-surface cursor-pointer">
                    <input
                      type="checkbox"
                      checked={createMustChange}
                      onChange={(e) => setCreateMustChange(e.target.checked)}
                      className="accent-primary"
                    />
                    Require password change at first sign-in
                  </label>
                </div>

                <div className="flex items-center justify-end gap-gutter-sm pt-2 border-t border-border">
                  <button
                    type="button"
                    onClick={() => setCreateOpen(false)}
                    className="px-gutter-md py-2 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={savingCreate}
                    className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium disabled:opacity-50"
                  >
                    {savingCreate ? 'Provisioning…' : 'Create User'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* Edit User Modal */}
        {editTarget && (
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Edit User Account"
            className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <div className="w-full max-w-lg bg-surface border border-border rounded-md shadow-2xl overflow-hidden">
              <div className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between">
                <h2 className="font-headline text-headline-md text-on-surface">Edit User</h2>
                <button
                  type="button"
                  onClick={() => setEditTarget(null)}
                  className="p-1.5 rounded hover:bg-surface-elevated text-on-surface-muted"
                  aria-label="Close modal"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <form onSubmit={handleEditSubmit} className="p-gutter-lg flex flex-col gap-gutter-md">
                {editError && (
                  <div role="alert" className="p-3 rounded bg-critical-container border border-critical/30 text-on-critical-container font-body text-body-sm">
                    {editError}
                  </div>
                )}
                <label className="flex flex-col gap-1.5">
                  <span className="font-label text-label-md text-on-surface">Full Name</span>
                  <input
                    type="text"
                    required
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    className="px-3 py-2 rounded bg-background border border-border font-body text-body-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                </label>
                <label className="flex flex-col gap-1.5">
                  <span className="font-label text-label-md text-on-surface">Email</span>
                  <input
                    type="email"
                    required
                    value={editEmail}
                    onChange={(e) => setEditEmail(e.target.value)}
                    className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                </label>
                <label className="flex flex-col gap-1.5">
                  <span className="font-label text-label-md text-on-surface">Assigned Role</span>
                  <select
                    value={editRole}
                    onChange={(e) => setEditRole(e.target.value as UserRole)}
                    className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                  >
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                </label>
                <div className="flex flex-wrap items-center gap-gutter-lg">
                  <label className="inline-flex items-center gap-2 font-body text-body-sm text-on-surface cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editActive}
                      onChange={(e) => setEditActive(e.target.checked)}
                      className="accent-primary"
                    />
                    Active account
                  </label>
                  <label className="inline-flex items-center gap-2 font-body text-body-sm text-on-surface cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editMustChange}
                      onChange={(e) => setEditMustChange(e.target.checked)}
                      className="accent-primary"
                    />
                    Force password change on next login
                  </label>
                </div>

                <div className="flex items-center justify-end gap-gutter-sm pt-2 border-t border-border">
                  <button
                    type="button"
                    onClick={() => setEditTarget(null)}
                    className="px-gutter-md py-2 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={savingEdit}
                    className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium disabled:opacity-50"
                  >
                    {savingEdit ? 'Saving…' : 'Save Changes'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* Confirmation Dialog for Sensitive Actions */}
        {confirmState && (
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Confirm Administrative Action"
            className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <div className="w-full max-w-md bg-surface border border-border rounded-md shadow-2xl overflow-hidden">
              <div className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between">
                <h2 className="font-headline text-headline-md text-on-surface">
                  {confirmState.type === 'activate' && 'Activate User Account'}
                  {confirmState.type === 'deactivate' && 'Deactivate User Account'}
                  {confirmState.type === 'revoke-sessions' && 'Revoke All Active Sessions'}
                  {confirmState.type === 'reset-password' && 'Initiate Password Reset'}
                </h2>
                <button
                  type="button"
                  onClick={() => setConfirmState(null)}
                  className="p-1.5 rounded hover:bg-surface-elevated text-on-surface-muted"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="p-gutter-lg flex flex-col gap-gutter-md">
                <p className="font-body text-body-md text-on-surface-muted">
                  {confirmState.type === 'activate' &&
                    `Restore access and clear any lockout flags for ${confirmState.target.full_name} (${confirmState.target.email})?`}
                  {confirmState.type === 'deactivate' &&
                    `Deactivate ${confirmState.target.full_name} (${confirmState.target.email}) and revoke all active sessions immediately?`}
                  {confirmState.type === 'revoke-sessions' &&
                    `Force sign-out across every device for ${confirmState.target.full_name} (${confirmState.target.email})?`}
                  {confirmState.type === 'reset-password' &&
                    `Initiate password recovery for ${confirmState.target.full_name} (${confirmState.target.email})? If SMTP is unconfigured, a one-time forced-change temporary password will be generated.`}
                </p>
                <div className="flex items-center justify-end gap-gutter-sm">
                  <button
                    type="button"
                    onClick={() => setConfirmState(null)}
                    className="px-gutter-md py-2 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    disabled={confirmLoading}
                    onClick={() => void executeConfirmedAction()}
                    className="px-gutter-md py-2 rounded bg-warning hover:bg-warning/90 text-on-warning font-label text-label-md font-medium disabled:opacity-50"
                  >
                    {confirmLoading ? 'Applying…' : 'Confirm'}
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Admin Temporary Reset Result Modal */}
        {resetResult && (
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Password Reset Outcome"
            className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <div className="w-full max-w-md bg-surface border border-border rounded-md shadow-2xl overflow-hidden">
              <div className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-primary" aria-hidden="true" />
                  <h2 className="font-headline text-headline-md text-on-surface">Password Reset Outcome</h2>
                </div>
                <button
                  type="button"
                  onClick={() => setResetResult(null)}
                  className="p-1.5 rounded hover:bg-surface-elevated text-on-surface-muted"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="p-gutter-lg flex flex-col gap-gutter-md">
                <p className="font-body text-body-sm text-on-surface">{resetResult.data.message}</p>
                {resetResult.data.temporary_password && (
                  <div className="p-3 rounded bg-background border border-border flex items-center justify-between gap-2">
                    <code className="font-mono text-mono-sm text-primary break-all">
                      {resetResult.data.temporary_password}
                    </code>
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(resetResult.data.temporary_password || '');
                          setCopiedTemp(true);
                        } catch {
                          // ignore clipboard failures
                        }
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-sm shrink-0"
                    >
                      {copiedTemp ? <Check className="w-3.5 h-3.5 text-primary" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedTemp ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                )}
                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={() => setResetResult(null)}
                    className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium"
                  >
                    Done
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </ConsoleShell>
    </AdminRoute>
  );
};
