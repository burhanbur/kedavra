import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import type { ButtonHTMLAttributes } from 'react'
import { cn } from '@/lib/utils'

const buttonVariants = cva(
    'inline-flex items-center justify-center gap-2 rounded-lg text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50',
    {
        variants: {
            variant: {
                default: 'bg-indigo-600 text-white shadow-sm hover:bg-indigo-700',
                outline:
                    'border border-slate-300 bg-white text-slate-900 hover:bg-slate-50',
                ghost: 'text-slate-700 hover:bg-slate-100',
            },
            size: {
                default: 'h-10 px-4 py-2',
                sm: 'h-9 px-3',
                lg: 'h-11 px-6',
            },
        },
        defaultVariants: { variant: 'default', size: 'default' },
    },
)

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> &
    VariantProps<typeof buttonVariants> & {
        asChild?: boolean
    }

export function Button({
    asChild = false,
    className,
    variant,
    size,
    ...props
}: ButtonProps) {
    const Component = asChild ? Slot : 'button'

    return (
        <Component
            className={cn(buttonVariants({ variant, size }), className)}
            {...props}
        />
    )
}
