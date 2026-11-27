import Alert from '@mui/material/Alert'
import List from '@mui/material/List'
import Paper from '@mui/material/Paper'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { MODEL_NAMES, type SearchResponse } from '../types/retrieval'
import { ResultCard } from './ResultCard'

export function ResultsList({ response }: { response: SearchResponse }) {
  return (
    <Stack component="section" spacing={2} aria-labelledby="results-title">
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={{ xs: 0, sm: 2 }}
        sx={{ justifyContent: 'space-between', alignItems: { sm: 'baseline' } }}>
        <Typography component="h2" variant="h6" id="results-title">Ranked CWE categories</Typography>
        <Typography variant="body2" color="text.secondary">
          {MODEL_NAMES[response.model]} · Top {response.top_k}
        </Typography>
      </Stack>
      <Paper variant="outlined" sx={{ p: 2 }}>
        <Stack spacing={0.5}>
          <Typography component="h3" variant="subtitle2">
            {response.input_type === 'cve_id' ? response.cve_id : 'Submitted description'}
          </Typography>
          <Typography sx={{ overflowWrap: 'anywhere' }}>{response.resolved_query}</Typography>
        </Stack>
      </Paper>
      {response.results.length > 0 ? (
        <>
          <Paper variant="outlined">
            <List component="ol" aria-label="Ranked CWE results" disablePadding>
              {response.results.map((result, index) => (
                <ResultCard key={result.cwe_id} result={result} divider={index < response.results.length - 1} />
              ))}
            </List>
          </Paper>
          <Typography variant="body2" color="text.secondary">
            Relevance scores are specific to the selected model.
          </Typography>
        </>
      ) : (
        <Alert severity="info">No categories were returned. Try a more detailed description.</Alert>
      )}
    </Stack>
  )
}
