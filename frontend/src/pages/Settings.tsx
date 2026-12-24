import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { toast } from 'sonner';
import { authApi } from '../api/auth';
import { useAuth } from '../features/auth/AuthProvider';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Label } from '../components/ui/label';

export const Settings = () => {
  const { user } = useAuth() as any;
  const [cur, setCur] = useState('');
  const [next, setNext] = useState('');
  const change = useMutation({
    mutationFn: () => authApi.changePassword(cur, next),
    onSuccess: () => { toast.success('Password changed'); setCur(''); setNext(''); },
    onError: (e: any) => toast.error(String(e?.response?.data?.detail || e?.response?.data?.message || 'Could not change password')),
  });
  return (
    <div className="p-6 space-y-6 max-w-2xl">
      <h1 className="text-3xl font-bold">Settings</h1>
      <Card>
        <CardHeader><CardTitle>Account</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm">
          <div className="flex justify-between"><span className="text-muted-foreground">Username</span><span>{user?.username}</span></div>
          <div className="flex justify-between"><span className="text-muted-foreground">Email</span><span>{user?.email}</span></div>
          <div className="flex justify-between"><span className="text-muted-foreground">Role</span><span>{user?.role}</span></div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader><CardTitle>Change password</CardTitle></CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); change.mutate(); }}>
            <div className="space-y-2"><Label htmlFor="cur">Current password</Label>
              <Input id="cur" type="password" value={cur} onChange={(e) => setCur(e.target.value)} required /></div>
            <div className="space-y-2"><Label htmlFor="new">New password</Label>
              <Input id="new" type="password" value={next} onChange={(e) => setNext(e.target.value)} required minLength={8} /></div>
            <Button type="submit" disabled={change.isPending}>{change.isPending ? 'Saving…' : 'Change password'}</Button>
          </form>
        </CardContent>
      </Card>
      <Card>
        <CardHeader><CardTitle>About</CardTitle></CardHeader>
        <CardContent className="text-sm text-muted-foreground space-y-1">
          <p>NetShield AI: detection, correlation, risk scoring and AI-assisted investigation with human approval.</p>
          <p>API documentation: <a className="underline" href="/docs" target="_blank" rel="noreferrer">/docs</a></p>
        </CardContent>
      </Card>
    </div>
  );
};
