// Dedicated module Worker. Only the typed actions below can be reached through
// messages; raw Rizin commands are deliberately not among them.
import { initRzwasi, RzwasiError } from '../dist/index.mjs'

let session
const opened = () => session ?? raise('NO_FILE', 'Send "open" first')
const raise = (code, message) => { throw new RzwasiError(code, message) }

const actions = {
  async open({ name, bytes }) {
    if (!session) session = (await initRzwasi()).createSession()
    session.openBytes(`/work/${name}`, bytes)
    session.analyzeAll()
    return session.listFunctions()
  },
  functions: () => opened().listFunctions(),
  xrefsTo: ({ address }) => opened().getXrefsTo(address),
  xrefsFrom: ({ address }) => opened().getXrefsFrom(address),
  cfg: ({ address }) => opened().getFunctionCfg(address),
  close() {
    session?.close()
    session = undefined
  },
}

let queue = Promise.resolve()
self.onmessage = ({ data }) => {
  queue = queue.then(async () => {
    const { id, action, payload } = data ?? {}
    try {
      if (!Object.hasOwn(actions, action)) raise('INVALID_ARGUMENT', 'Unknown action')
      self.postMessage({ id, ok: true, value: await actions[action](payload ?? {}) })
    } catch (error) {
      self.postMessage({ id, ok: false, code: error?.code ?? 'INTERNAL', message: String(error?.message ?? error) })
    }
  })
}
