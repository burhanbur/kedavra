import { zodResolver } from '@hookform/resolvers/zod'
import { LoaderCircle, LogIn } from 'lucide-react'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useAuth } from '@/features/auth/hooks/use-auth'
import {
    loginFormSchema,
    type LoginFormInput,
} from '@/features/auth/schemas/auth.schema'

interface LoginFormProps {
    readonly onSuccess: () => void
}

export function LoginForm({ onSuccess }: LoginFormProps) {
    const { login } = useAuth()
    const [submitError, setSubmitError] = useState<string | null>(null)
    const {
        register,
        handleSubmit,
        formState: { errors, isSubmitting },
    } = useForm<LoginFormInput>({
        resolver: zodResolver(loginFormSchema),
        defaultValues: { identifier: '', password: '' },
    })

    const onSubmit = handleSubmit(async (input) => {
        setSubmitError(null)
        try {
            await login(input)
            onSuccess()
        } catch (error) {
            setSubmitError(
                error instanceof Error
                    ? error.message
                    : 'Unable to sign in. Please try again.',
            )
        }
    })

    return (
        <form
            className="space-y-5"
            onSubmit={(event) => void onSubmit(event)}
            noValidate
        >
            {submitError ? (
                <div
                    className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700"
                    role="alert"
                >
                    {submitError}
                </div>
            ) : null}

            <div className="space-y-2">
                <label
                    className="text-sm font-medium text-slate-800"
                    htmlFor="identifier"
                >
                    Username or email
                </label>
                <Input
                    id="identifier"
                    autoComplete="username"
                    aria-invalid={Boolean(errors.identifier)}
                    aria-describedby={errors.identifier ? 'identifier-error' : undefined}
                    placeholder="you@example.com"
                    {...register('identifier')}
                />
                {errors.identifier ? (
                    <p className="text-sm text-red-600" id="identifier-error">
                        {errors.identifier.message}
                    </p>
                ) : null}
            </div>

            <div className="space-y-2">
                <label
                    className="text-sm font-medium text-slate-800"
                    htmlFor="password"
                >
                    Password
                </label>
                <Input
                    id="password"
                    type="password"
                    autoComplete="current-password"
                    aria-invalid={Boolean(errors.password)}
                    aria-describedby={errors.password ? 'password-error' : undefined}
                    {...register('password')}
                />
                {errors.password ? (
                    <p className="text-sm text-red-600" id="password-error">
                        {errors.password.message}
                    </p>
                ) : null}
            </div>

            <Button className="w-full" type="submit" disabled={isSubmitting}>
                {isSubmitting ? (
                    <LoaderCircle
                        className="size-4 animate-spin motion-reduce:animate-none"
                        aria-hidden
                    />
                ) : (
                    <LogIn className="size-4" aria-hidden />
                )}
                {isSubmitting ? 'Signing in…' : 'Sign in'}
            </Button>
        </form>
    )
}
