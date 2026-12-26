import { useEffect, useState } from 'react'
import App from '../app.tsx'

// The app lives in the browser only: the exported page is empty.
export default function Page() {
  const [here, setHere] = useState(false)
  useEffect(() => setHere(true), [])
  return here ? <App /> : null
}
