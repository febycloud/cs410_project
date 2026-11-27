import { useState } from 'react'
import Alert from '@mui/material/Alert'
import AppBar from '@mui/material/AppBar'
import Container from '@mui/material/Container'
import LinearProgress from '@mui/material/LinearProgress'
import Stack from '@mui/material/Stack'
import Toolbar from '@mui/material/Toolbar'
import Typography from '@mui/material/Typography'
import { SearchForm } from './components/SearchForm'
import { ResultsList } from './components/ResultsList'
import { searchCWE } from './services/api'
import type { SearchRequest, SearchResponse } from './types/retrieval'

export default function App() {
  const [response, setResponse] = useState<SearchResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function search(request: SearchRequest) {
    if (loading) return
    setLoading(true)
    setError('')
    setResponse(null)
    try {
      setResponse(await searchCWE(request))
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Search failed. Please try again.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <AppBar position="static" color="default" elevation={0}
        sx={{ bgcolor: 'background.paper', borderBottom: 1, borderColor: 'divider' }}>
        <Container maxWidth="md">
          <Toolbar disableGutters>
            <Typography component="h1" variant="h6">CVE to CWE Search</Typography>
          </Toolbar>
        </Container>
      </AppBar>
      <Container component="main" maxWidth="md" sx={{ py: { xs: 3, sm: 5 } }}>
        <Stack spacing={3}>
          <SearchForm loading={loading} onSearch={search} />
          {loading && (
            <Stack role="status" spacing={1}>
              <LinearProgress aria-label="Search progress" />
              <Typography variant="body2" color="text.secondary">Searching… First-time model loading may take a moment.</Typography>
            </Stack>
          )}
          {error && <Alert severity="error">{error}</Alert>}
          {response && <ResultsList response={response} />}
        </Stack>
      </Container>
    </>
  )
}
