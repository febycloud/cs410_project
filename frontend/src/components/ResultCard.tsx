import Link from '@mui/material/Link'
import ListItem from '@mui/material/ListItem'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import type { CWEResult } from '../types/retrieval'

export function ResultCard({ result, divider }: { result: CWEResult; divider: boolean }) {
  return (
    <ListItem divider={divider} sx={{ py: 2 }}>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={{ xs: 0.5, sm: 2 }}
        sx={{ width: 1, justifyContent: 'space-between' }}>
        <Stack>
          <Typography variant="body2" color="text.secondary">Rank {result.rank}</Typography>
          <Typography component="h3" variant="subtitle1" sx={{ overflowWrap: 'anywhere' }}>
            <Link href={`https://cwe.mitre.org/data/definitions/${result.cwe_id.slice(4)}.html`}
              aria-label={`${result.cwe_id} (opens in a new tab)`} target="_blank" rel="noreferrer">
              {result.cwe_id}
            </Link>
            {' · '}{result.name}
          </Typography>
        </Stack>
        <Typography variant="body2" sx={{ whiteSpace: 'nowrap' }} color="text.secondary">
          Score {result.score.toFixed(4)}
        </Typography>
      </Stack>
    </ListItem>
  )
}
