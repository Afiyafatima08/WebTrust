export class ApiError extends Error {
  constructor(status, code, message) {
    super(message)
    this.status = status
    this.code = code
  }
}

// Every error response has the same shape so the frontend can handle it simply.
export function sendError(res, status, code, message) {
  if (res.headersSent) return
  res.status(status).json({ ok: false, error: { code, message } })
}
