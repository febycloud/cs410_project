import MenuItem from '@mui/material/MenuItem'
import TextField from '@mui/material/TextField'
import { MODEL_NAMES, type ModelId } from '../types/retrieval'

interface ModelSelectorProps {
  value: ModelId
  onChange: (value: ModelId) => void
  disabled: boolean
}

export function ModelSelector({ value, onChange, disabled }: ModelSelectorProps) {
  return (
    <TextField select fullWidth id="model" label="Retrieval model" value={value} disabled={disabled}
      onChange={(event) => onChange(event.target.value as ModelId)}>
      {Object.entries(MODEL_NAMES).map(([id, name]) => (
        <MenuItem key={id} value={id}>{name}</MenuItem>
      ))}
    </TextField>
  )
}
