export class AppError extends Error {
  constructor(message, statusCode = 400, details = undefined) {
    super(message);
    this.name = 'AppError';
    this.statusCode = statusCode;
    this.details = details;
  }
}

export function notFoundHandler(req, res) {
  res.status(404).json({
    error: `Endpoint not found: ${req.method} ${req.path}`,
  });
}

export function errorHandler(err, _req, res, _next) {
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    return res.status(400).json({
      error: 'Malformed JSON request payload.',
    });
  }

  if (err instanceof AppError || (err && typeof err.statusCode === 'number')) {
    const payload = { error: err.message || 'Request could not be processed.' };
    if (err.details) {
      payload.details = err.details;
    }
    return res.status(err.statusCode).json(payload);
  }

  console.error('[NEXUS AUTH] Unexpected server error:', err);
  return res.status(500).json({
    error: 'An internal server error occurred. Please try again shortly.',
  });
}
