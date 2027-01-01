import type { HTMLAttributes } from 'react'
import { cn } from '@/lib/utils'

type CardProps = Readonly<HTMLAttributes<HTMLDivElement>>

export function Card({ className, ...props }: CardProps) {
    return (
        <div
            className={cn(
                'rounded-2xl border border-slate-200 bg-white shadow-sm',
                className,
            )}
            {...props}
        />
    )
}

export function CardHeader({ className, ...props }: CardProps) {
    return <div className={cn('space-y-1.5 p-6', className)} {...props} />
}

export function CardContent({ className, ...props }: CardProps) {
    return <div className={cn('p-6 pt-0', className)} {...props} />
}
