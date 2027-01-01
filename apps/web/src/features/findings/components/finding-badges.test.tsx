import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import {
  FindingStatusBadge,
  ModeBadge,
  SeverityBadge,
  SourceBadge,
} from '@/features/findings/components/finding-badges'

describe('finding badges', () => {
  it('renders plain-Indonesian labels for severity, status, source, and mode', () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <FindingStatusBadge status="open" />
        <SourceBadge source="automated" />
        <ModeBadge mode="black_box" />
      </div>,
    )
    expect(screen.getByText('Kritis')).toBeInTheDocument()
    expect(screen.getByText('Terbuka')).toBeInTheDocument()
    expect(screen.getByText('Automated')).toBeInTheDocument()
    expect(screen.getByText('Black-Box')).toBeInTheDocument()
  })

  it('renders manual badge cleanly', () => {
    render(<SourceBadge source="manual" />)
    expect(screen.getByText('Manual')).toBeInTheDocument()
  })
})
