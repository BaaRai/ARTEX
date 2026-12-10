"use client";

import * as React from "react";

import { KeyRoundIcon, PlusIcon, RefreshCwIcon, Trash2Icon, UsersIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useCurrentUser } from "@/hooks/use-current-user";
import { intlLocale, t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import type { UserAccount, UserRole } from "@/lib/types";
import { cn } from "@/lib/utils";

function formatUserApiError(err: unknown): string {
  if (err instanceof ApiError) {
    const lower = err.message.toLowerCase();
    if (err.status === 409) {
      if (lower.includes("admin")) {
        return t("Cannot change or delete the last active admin account.");
      }
      if (lower.includes("taken") || lower.includes("exists") || lower.includes("username")) {
        return t("That username is already in use.");
      }
      return err.message;
    }
    if (err.status === 400 && lower.includes("own")) {
      return t("You cannot modify or delete your own account.");
    }
    return err.message;
  }
  return err instanceof Error ? err.message : t("Request failed");
}

function fmtDate(iso: string): string {
  const date = new Date(iso);
  if (!iso || Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(intlLocale);
}

export default function UsersPage() {
  const { user: currentUser } = useCurrentUser();
  const [users, setUsers] = React.useState<UserAccount[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busyId, setBusyId] = React.useState<number | null>(null);

  // Create user dialog state
  const [createOpen, setCreateOpen] = React.useState(false);
  const [createUsername, setCreateUsername] = React.useState("");
  const [createPassword, setCreatePassword] = React.useState("");
  const [createRole, setCreateRole] = React.useState<UserRole>("readonly");
  const [creating, setCreating] = React.useState(false);

  // Reset password dialog state
  const [resetTarget, setResetTarget] = React.useState<UserAccount | null>(null);
  const [resetPassword, setResetPassword] = React.useState("");
  const [resetConfirm, setResetConfirm] = React.useState("");
  const [resetting, setResetting] = React.useState(false);

  // Delete confirm dialog state
  const [deleteTarget, setDeleteTarget] = React.useState<UserAccount | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.users();
      setUsers(list);
    } catch (err) {
      toast.error(t("Failed to load users: {error}", { error: formatUserApiError(err) }));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = createUsername.trim();
    if (!trimmed) {
      toast.error(t("Please enter a username"));
      return;
    }
    if (createPassword.length < 12) {
      toast.error(t("Password must be at least 12 characters"));
      return;
    }
    setCreating(true);
    try {
      const created = await api.createUser({
        username: trimmed,
        password: createPassword,
        role: createRole,
      });
      setUsers((prev) => [...prev, created]);
      setCreateOpen(false);
      setCreateUsername("");
      setCreatePassword("");
      setCreateRole("readonly");
      toast.success(t("User {username} created", { username: created.username }));
    } catch (err) {
      toast.error(formatUserApiError(err));
    } finally {
      setCreating(false);
    }
  }

  async function handleRoleChange(target: UserAccount, nextRole: UserRole) {
    if (nextRole === target.role) return;
    setBusyId(target.id);
    try {
      const updated = await api.updateUser(target.id, { role: nextRole });
      setUsers((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      toast.success(
        t("Updated {username} role to {role}", {
          username: updated.username,
          role: updated.role === "admin" ? t("Admin") : t("Read-only"),
        }),
      );
    } catch (err) {
      toast.error(formatUserApiError(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleToggleDisabled(target: UserAccount, disabled: boolean) {
    setBusyId(target.id);
    try {
      const updated = await api.updateUser(target.id, { disabled });
      setUsers((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      toast.success(
        updated.disabled
          ? t("Disabled account {username}", { username: updated.username })
          : t("Enabled account {username}", { username: updated.username }),
      );
    } catch (err) {
      toast.error(formatUserApiError(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleResetPassword(e: React.FormEvent) {
    e.preventDefault();
    if (!resetTarget) return;
    if (resetPassword.length < 12) {
      toast.error(t("Password must be at least 12 characters"));
      return;
    }
    if (resetPassword !== resetConfirm) {
      toast.error(t("The two new passwords do not match"));
      return;
    }
    setResetting(true);
    try {
      await api.resetUserPassword(resetTarget.id, resetPassword);
      toast.success(t("Password reset for {username}", { username: resetTarget.username }));
      setResetTarget(null);
      setResetPassword("");
      setResetConfirm("");
    } catch (err) {
      toast.error(formatUserApiError(err));
    } finally {
      setResetting(false);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteUser(deleteTarget.id);
      setUsers((prev) => prev.filter((item) => item.id !== deleteTarget.id));
      toast.success(t("Deleted account {username}", { username: deleteTarget.username }));
      setDeleteTarget(null);
    } catch (err) {
      toast.error(formatUserApiError(err));
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("Users")}</h1>
          <p className="text-muted-foreground text-sm">{t("Manage user accounts, roles, and access status")}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
            {t("Refresh")}
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <PlusIcon data-icon="inline-start" />
            {t("Create user")}
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader className="flex-row items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <UsersIcon className="size-4 text-muted-foreground" />
            {t("Accounts")}
            <span className="font-normal text-muted-foreground text-xs tabular-nums">({users.length})</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="px-0">
          {loading && users.length === 0 ? (
            <div className="flex items-center justify-center py-12">
              <Spinner />
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Username")}</TableHead>
                  <TableHead className="w-40">{t("Role")}</TableHead>
                  <TableHead className="w-44">{t("Status")}</TableHead>
                  <TableHead className="w-48">{t("Created at")}</TableHead>
                  <TableHead className="w-48 text-right">{t("Actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((account) => {
                  const isSelf = currentUser.id > 0 && account.id === currentUser.id;
                  const rowBusy = busyId === account.id;
                  return (
                    <TableRow key={account.id}>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className="font-medium">{account.username}</span>
                          {isSelf && <Badge variant="secondary">{t("You")}</Badge>}
                        </div>
                      </TableCell>
                      <TableCell>
                        {isSelf ? (
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <span className="inline-flex">
                                <Badge variant={account.role === "admin" ? "default" : "outline"}>
                                  {account.role === "admin" ? t("Admin") : t("Read-only")}
                                </Badge>
                              </span>
                            </TooltipTrigger>
                            <TooltipContent>{t("You cannot modify or delete your own account.")}</TooltipContent>
                          </Tooltip>
                        ) : (
                          <Select
                            value={account.role}
                            disabled={rowBusy}
                            onValueChange={(value) => void handleRoleChange(account, value as UserRole)}
                          >
                            <SelectTrigger size="sm" className="h-8 w-32" aria-label={t("Role for {username}", { username: account.username })}>
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="admin">{t("Admin")}</SelectItem>
                              <SelectItem value="readonly">{t("Read-only")}</SelectItem>
                            </SelectContent>
                          </Select>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Switch
                            checked={!account.disabled}
                            disabled={isSelf || rowBusy}
                            aria-label={t("Toggle active status for {username}", { username: account.username })}
                            onCheckedChange={(checked) => void handleToggleDisabled(account, !checked)}
                          />
                          <Badge variant={account.disabled ? "destructive" : "outline"}>
                            {account.disabled ? t("Disabled") : t("Active")}
                          </Badge>
                        </div>
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs tabular-nums">
                        {fmtDate(account.created_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={rowBusy}
                            onClick={() => {
                              setResetTarget(account);
                              setResetPassword("");
                              setResetConfirm("");
                            }}
                          >
                            <KeyRoundIcon className="size-3.5" />
                            {t("Reset password")}
                          </Button>
                          {isSelf ? (
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <span className="inline-flex">
                                  <Button
                                    size="icon"
                                    variant="ghost"
                                    className="size-7 text-muted-foreground"
                                    disabled
                                    aria-label={t("Delete account {username}", { username: account.username })}
                                  >
                                    <Trash2Icon className="size-3.5" />
                                  </Button>
                                </span>
                              </TooltipTrigger>
                              <TooltipContent>{t("You cannot modify or delete your own account.")}</TooltipContent>
                            </Tooltip>
                          ) : (
                            <Button
                              size="icon"
                              variant="ghost"
                              className="size-7 text-muted-foreground hover:text-destructive"
                              disabled={rowBusy}
                              onClick={() => setDeleteTarget(account)}
                              aria-label={t("Delete account {username}", { username: account.username })}
                            >
                              <Trash2Icon className="size-3.5" />
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
                {users.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={5} className="py-10 text-center text-muted-foreground text-sm">
                      {t("No users found.")}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Create user dialog */}
      <Dialog
        open={createOpen}
        onOpenChange={(open) => {
          if (creating) return;
          setCreateOpen(open);
          if (!open) {
            setCreateUsername("");
            setCreatePassword("");
            setCreateRole("readonly");
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleCreate(e)}>
            <DialogHeader>
              <DialogTitle>{t("Create user")}</DialogTitle>
              <DialogDescription>
                {t("Create a new local account with a temporary password and role.")}
              </DialogDescription>
            </DialogHeader>
            <div className="flex flex-col gap-3 py-4">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="create-username">{t("Username")}</Label>
                <Input
                  id="create-username"
                  value={createUsername}
                  disabled={creating}
                  onChange={(e) => setCreateUsername(e.target.value)}
                  placeholder={t("Enter a username")}
                  autoComplete="off"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="create-password">{t("Temporary password")}</Label>
                <Input
                  id="create-password"
                  type="password"
                  value={createPassword}
                  disabled={creating}
                  onChange={(e) => setCreatePassword(e.target.value)}
                  placeholder={t("At least 12 characters")}
                  autoComplete="new-password"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="create-role">{t("Role")}</Label>
                <Select
                  value={createRole}
                  disabled={creating}
                  onValueChange={(value) => setCreateRole(value as UserRole)}
                >
                  <SelectTrigger id="create-role">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="readonly">{t("Read-only")}</SelectItem>
                    <SelectItem value="admin">{t("Admin")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" disabled={creating} onClick={() => setCreateOpen(false)}>
                {t("Cancel")}
              </Button>
              <Button type="submit" disabled={creating || !createUsername.trim() || !createPassword}>
                {creating && <Spinner data-icon="inline-start" />}
                {t("Create user")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Reset password dialog */}
      <Dialog
        open={resetTarget !== null}
        onOpenChange={(open) => {
          if (!open && !resetting) {
            setResetTarget(null);
            setResetPassword("");
            setResetConfirm("");
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleResetPassword(e)}>
            <DialogHeader>
              <DialogTitle>{t("Reset password")}</DialogTitle>
              <DialogDescription>
                {t("Set a new password for {username}. All active sessions for this user will be signed out.", {
                  username: resetTarget?.username ?? "",
                })}
              </DialogDescription>
            </DialogHeader>
            <div className="flex flex-col gap-3 py-4">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="reset-password">{t("New password")}</Label>
                <Input
                  id="reset-password"
                  type="password"
                  value={resetPassword}
                  disabled={resetting}
                  onChange={(e) => setResetPassword(e.target.value)}
                  placeholder={t("At least 12 characters")}
                  autoComplete="new-password"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="reset-confirm">{t("Confirm new password")}</Label>
                <Input
                  id="reset-confirm"
                  type="password"
                  value={resetConfirm}
                  disabled={resetting}
                  onChange={(e) => setResetConfirm(e.target.value)}
                  placeholder={t("Enter the password again")}
                  autoComplete="new-password"
                />
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" disabled={resetting} onClick={() => setResetTarget(null)}>
                {t("Cancel")}
              </Button>
              <Button type="submit" disabled={resetting || !resetPassword || !resetConfirm}>
                {resetting && <Spinner data-icon="inline-start" />}
                {t("Reset password")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete user confirm dialog */}
      <AlertDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open && !deleting) setDeleteTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Delete account {username}?", { username: deleteTarget?.username ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("This permanently deletes the account and immediately revokes all of its active sessions.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting}
              onClick={(e) => {
                e.preventDefault();
                void handleDelete();
              }}
            >
              {deleting && <Spinner data-icon="inline-start" />}
              {t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
