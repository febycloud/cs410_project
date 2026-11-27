import { useRef, useState, type FormEvent } from 'react'
import Button from '@mui/material/Button'
import MenuItem from '@mui/material/MenuItem'
import Paper from '@mui/material/Paper'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'
import type { ModelId, SearchRequest, TopK } from '../types/retrieval'
import { ModelSelector } from './ModelSelector'

export function SearchForm({ loading, onSearch }: { loading: boolean; onSearch: (request: SearchRequest) => void }) {
  const [query, setQuery] = useState('')
  const [model, setModel] = useState<ModelId>('tfidf')
  const [topK, setTopK] = useState<TopK>(5)
  const [error, setError] = useState('')
  const queryInput = useRef<HTMLTextAreaElement>(null)

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const trimmedQuery = query.trim()
    if (!trimmedQuery) {
      setError('Enter a CVE ID or vulnerability description.')
      queryInput.current?.focus()
      return
    }
    setError('')
    onSearch({ query: trimmedQuery, model, top_k: topK })
  }

  return (
    <Paper component="form" variant="outlined" onSubmit={submit} aria-busy={loading}
      sx={{ p: { xs: 2, sm: 3 } }}>
      <Stack spacing={2.5}>
        <TextField
          id="query"
          inputRef={queryInput}
          label="CVE ID or vulnerability description"
          placeholder="CVE-2023-0015"
          multiline
          fullWidth
          minRows={3}
          maxRows={10}
          value={query}
          disabled={loading}
          error={Boolean(error)}
          helperText={error || 'CVE ID lookup uses the local NVD dataset.'}
          slotProps={{ formHelperText: { 'aria-live': 'polite' } }}
          onChange={(event) => {
            setQuery(event.target.value)
            setError('')
          }}
        />
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
          <ModelSelector value={model} onChange={setModel} disabled={loading} />
          <TextField select fullWidth id="top-k" label="Results" value={topK} disabled={loading}
            onChange={(event) => setTopK(Number(event.target.value) as TopK)}>
            {[1, 3, 5].map((k) => <MenuItem key={k} value={k}>Top {k}</MenuItem>)}
          </TextField>
          <Button type="submit" variant="contained" disabled={loading}
            sx={{ minHeight: 48, flexShrink: 0, px: 3 }}>
            {loading ? 'Searching…' : 'Search'}
          </Button>
        </Stack>
      </Stack>
    </Paper>
  )
}
