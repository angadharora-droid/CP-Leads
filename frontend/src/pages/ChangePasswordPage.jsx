import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { useNavigate } from 'react-router-dom';
import { toast } from 'sonner';
import { Eye, EyeOff, Loader2, KeyRound } from 'lucide-react';

import { getErrorMessage } from '@/lib/api';
import { CREDENTIAL_HINTS, isPin, passwordIssueForRole } from '@/lib/passwordPolicy';
import { useAuth } from '@/context/AuthContext';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
  CardFooter,
} from '@/components/ui/card';
import { PageHeader } from '@/components/PageHeader';

// One field takes either a PIN or a password: a 6-digit value is a PIN,
// anything else is a password. The account's role rides along as a hidden
// value so one static schema also covers the admin-only 4-digit PIN.
const changePasswordSchema = z
  .object({
    role: z.string(),
    currentPassword: z.string().min(1, 'Current PIN or password is required'),
    newPassword: z.string().min(1, 'New PIN or password is required'),
    confirm: z.string().min(1, 'Please confirm your new PIN or password'),
  })
  .superRefine((data, ctx) => {
    const message = passwordIssueForRole(data.newPassword, data.role);
    if (message) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['newPassword'], message });
    }
  })
  .refine((data) => data.newPassword === data.confirm, {
    path: ['confirm'],
    message: 'Entries do not match',
  })
  .refine((data) => data.newPassword !== data.currentPassword, {
    path: ['newPassword'],
    message: 'New PIN or password must be different from the current one',
  });

function PasswordField({
  id,
  label,
  autoComplete,
  registration,
  error,
  disabled,
  hint,
}) {
  const [show, setShow] = useState(false);
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      <div className="relative">
        <Input
          id={id}
          type={show ? 'text' : 'password'}
          autoComplete={autoComplete}
          placeholder="••••••••"
          maxLength={128}
          className="pr-10"
          aria-invalid={!!error}
          disabled={disabled}
          {...registration}
        />
        <button
          type="button"
          onClick={() => setShow((s) => !s)}
          className="absolute inset-y-0 right-0 flex items-center px-3 text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:text-foreground"
          tabIndex={-1}
          aria-label={show ? 'Hide password' : 'Show password'}
        >
          {show ? (
            <EyeOff className="h-4 w-4" aria-hidden="true" />
          ) : (
            <Eye className="h-4 w-4" aria-hidden="true" />
          )}
        </button>
      </div>
      {hint ? <p className="text-xs text-muted-foreground">{hint}</p> : null}
      {error ? <p className="text-sm text-destructive">{error.message}</p> : null}
    </div>
  );
}

export default function ChangePasswordPage() {
  const { user, changePassword } = useAuth();
  const navigate = useNavigate();
  const role = user?.role || 'sales_exec';

  const {
    register,
    handleSubmit,
    reset,
    setError,
    formState: { errors, isSubmitting },
  } = useForm({
    resolver: zodResolver(changePasswordSchema),
    defaultValues: {
      role,
      currentPassword: '',
      newPassword: '',
      confirm: '',
    },
  });

  const onSubmit = async (values) => {
    try {
      await changePassword(values.currentPassword, values.newPassword);
      toast.success(
        `${isPin(values.newPassword, role) ? 'PIN' : 'Password'} changed successfully`
      );
      reset();
      navigate('/');
    } catch (error) {
      const message = getErrorMessage(error, 'Unable to change PIN or password');
      // Surface the most likely cause inline on the current-password field.
      setError('currentPassword', { type: 'server', message });
      toast.error(message);
    }
  };

  return (
    <div className="mx-auto w-full max-w-xl">
      <PageHeader
        title="Change PIN or password"
        description="Update the PIN or password used to sign in to your account."
      />

      <Card>
        <form onSubmit={handleSubmit(onSubmit)} noValidate>
          <CardHeader>
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
                <KeyRound className="h-5 w-5" aria-hidden="true" />
              </div>
              <div>
                <CardTitle>Account security</CardTitle>
                <CardDescription>
                  Use a strong password, or a 6-digit PIN for quick sign-in.
                </CardDescription>
              </div>
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            <PasswordField
              id="currentPassword"
              label="Current PIN or password"
              autoComplete="current-password"
              registration={register('currentPassword')}
              error={errors.currentPassword}
              disabled={isSubmitting}
            />

            <PasswordField
              id="newPassword"
              label="New PIN or password"
              autoComplete="new-password"
              registration={register('newPassword')}
              error={errors.newPassword}
              disabled={isSubmitting}
              hint={CREDENTIAL_HINTS[role] || CREDENTIAL_HINTS.sales_exec}
            />
            <PasswordField
              id="confirm"
              label="Confirm new PIN or password"
              autoComplete="new-password"
              registration={register('confirm')}
              error={errors.confirm}
              disabled={isSubmitting}
            />
          </CardContent>

          <CardFooter className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
            <Button
              type="button"
              variant="outline"
              onClick={() => navigate(-1)}
              disabled={isSubmitting}
              className="w-full sm:w-auto"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              disabled={isSubmitting}
              className="w-full sm:w-auto"
            >
              {isSubmitting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  Updating…
                </>
              ) : (
                'Update'
              )}
            </Button>
          </CardFooter>
        </form>
      </Card>
    </div>
  );
}
