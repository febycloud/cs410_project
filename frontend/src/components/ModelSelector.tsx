import { MODEL_NAMES, type ModelId } from '../types/retrieval'

export function ModelSelector({ value, onChange }: { value: ModelId; onChange: (value: ModelId) => void }) {
  return <label htmlFor="model">Retrieval model
    <select id="model" value={value} onChange={(event) => onChange(event.target.value as ModelId)}>
      {Object.entries(MODEL_NAMES).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
    </select>
  </label>
}
