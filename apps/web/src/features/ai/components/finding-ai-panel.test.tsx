import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  listFindingAIAnalyses: vi.fn(),
  requestFindingAIAnalysis: vi.fn(),
}))

vi.mock('@/features/ai/api/ai-api', () => ({
  listFindingAIAnalyses: mocks.listFindingAIAnalyses,
  requestFindingAIAnalysis: mocks.requestFindingAIAnalysis,
}))

import { FindingAIPanel } from './finding-ai-panel'

function renderPanel(category = 'judol') {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <FindingAIPanel findingId="f-1" category={category} />
    </QueryClientProvider>,
  )
}

describe('FindingAIPanel', () => {
  it('renders completed AI annotation as plain text and handles skipped fallback', async () => {
    mocks.listFindingAIAnalyses.mockResolvedValue([
      {
        id: 'ai-1',
        kind: 'judol_second_opinion',
        status: 'completed',
        finding_id: 'f-1',
        scan_run_id: null,
        provider: 'ollama',
        model_name: 'qwen4:35b',
        prompt_version: 'judol_second_opinion_v1',
        verdict: 'likely_spam',
        confidence: 0.88,
        summary_plain: 'Teks aman <script>alert(1)</script>',
        remediation_suggestion: 'Periksa template tema.',
        structured_output: {},
        created_at: '2027-01-02T01:00:00Z',
        finished_at: '2027-01-02T01:00:05Z',
      },
    ])
    mocks.requestFindingAIAnalysis.mockResolvedValue({
      id: 'ai-2',
      kind: 'finding_explain',
      status: 'skipped',
      finding_id: 'f-1',
      scan_run_id: null,
      provider: 'ollama',
      model_name: 'qwen4:35b',
      prompt_version: 'finding_explain_v1',
      structured_output: {},
      created_at: '2027-01-02T01:01:00Z',
    })

    const { container } = renderPanel('judol')

    expect(
      await screen.findByText('Teks aman <script>alert(1)</script>'),
    ).toBeTruthy()
    expect(container.querySelector('script')).toBeNull()
    expect(screen.getByText('Indikasi Kuat Spam / Judol')).toBeTruthy()
    expect(screen.getByText('Keyakinan: 88%')).toBeTruthy()
    expect(screen.getByText('Second-Opinion Judol AI')).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Minta Penjelasan AI' }))
    await waitFor(() => {
      expect(mocks.requestFindingAIAnalysis).toHaveBeenCalledWith(
        'f-1',
        'finding_explain',
      )
    })
    expect(
      await screen.findByText(/AI lokal \(Ollama\) sedang nonaktif/i),
    ).toBeTruthy()
  })
})
