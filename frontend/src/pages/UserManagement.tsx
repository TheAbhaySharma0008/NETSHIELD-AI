import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { toast } from 'sonner';
import { usersApi } from '../api/users';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { fmtDate } from '../lib/badges';

const ROLES = ['ANALYST', 'ADMINISTRATOR', 'SERVICE'];
const errMsg = (e: any) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || 'Request failed';

export const UserManagement = () => {
  const qc = useQueryClient();
  const [form, setForm] = useState({ username: '', email: '', password: '', role: 'ANALYST' });
  const { data, isLoading } = useQuery({ queryKey: ['users'], queryFn: () => usersApi.list(100, 0) });
  const items: any[] = (data as any)?.items || [];
  const refresh = () => qc.invalidateQueries({ queryKey: ['users'] });

  const create = useMutation({
    mutationFn: () => usersApi.create(form),
    onSuccess: () => { toast.success(`User ${form.username} created`); setForm({ username: '', email: '', password: '', role: 'ANALYST' }); refresh(); },
    onError: (e) => toast.error(String(errMsg(e))),
  });
  const role = useMutation({
    mutationFn: ({ id, r }: { id: string; r: string }) => usersApi.changeRole(id, r),
    onSuccess: () => { toast.success('Role updated'); refresh(); },
    onError: (e) => toast.error(String(errMsg(e))),
  });
  const toggle = useMutation({
    mutationFn: ({ id, disable }: { id: string; disable: boolean }) => usersApi.disable(id, disable),
    onSuccess: () => { toast.success('User updated'); refresh(); },
    onError: (e) => toast.error(String(errMsg(e))),
  });

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-3xl font-bold">User Management</h1>
        <p className="text-sm text-muted-foreground">Administrators can add users and change roles (Analyst, Administrator, Service).</p>
      </div>
      <Card>
        <CardHeader><CardTitle>Add user</CardTitle></CardHeader>
        <CardContent>
          <form className="grid gap-3 md:grid-cols-5" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            <Input placeholder="Username" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required />
            <Input placeholder="Email" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required />
            <Input placeholder="Password (min 8 chars)" type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required />
            <select className="h-10 rounded-md border border-input bg-background px-3 text-sm" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
            <Button type="submit" disabled={create.isPending}>{create.isPending ? 'Adding…' : 'Add user'}</Button>
          </form>
        </CardContent>
      </Card>
      <Card>
        <CardHeader><CardTitle>Users ({items.length})</CardTitle></CardHeader>
        <CardContent className="p-0">
          {isLoading ? <div className="p-8 flex justify-center"><LoadingSpinner /></div> : (
            <Table>
              <TableHeader><TableRow>
                <TableHead>Username</TableHead><TableHead>Email</TableHead><TableHead>Role</TableHead>
                <TableHead>Status</TableHead><TableHead>Last login</TableHead><TableHead className="text-right">Actions</TableHead>
              </TableRow></TableHeader>
              <TableBody>
                {items.map((u) => (
                  <TableRow key={u.id}>
                    <TableCell className="font-medium">{u.username}</TableCell>
                    <TableCell className="text-sm">{u.email}</TableCell>
                    <TableCell>
                      <select className="h-8 rounded-md border border-input bg-background px-2 text-xs" value={u.role}
                        onChange={(e) => role.mutate({ id: u.id, r: e.target.value })}>
                        {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                      </select>
                    </TableCell>
                    <TableCell><Badge variant={u.is_active ? 'secondary' : 'destructive'}>{u.is_active ? 'Active' : 'Disabled'}</Badge></TableCell>
                    <TableCell className="text-sm text-muted-foreground">{fmtDate(u.last_login_at)}</TableCell>
                    <TableCell className="text-right">
                      <Button size="sm" variant="outline" onClick={() => toggle.mutate({ id: u.id, disable: u.is_active })}>
                        {u.is_active ? 'Disable' : 'Enable'}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
