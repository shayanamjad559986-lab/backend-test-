export class AppError extends Error {
  constructor(statusCode, code, message, details = {}) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

export function sendSuccess(res, data, statusCode = 200) {
  return res.status(statusCode).json({
    success: true,
    data,
  });
}

export function sendError(res, err) {
  const isSyntaxBodyError = err?.type === 'entity.parse.failed' || (err instanceof SyntaxError && err?.status === 400);
  const statusCode = isSyntaxBodyError ? 400 : err?.statusCode || err?.status || 500;
  const isProd = process.env.NODE_ENV === 'production';
  const isOperational = err instanceof AppError || isSyntaxBodyError;

  const code = isSyntaxBodyError
    ? 'INVALID_JSON'
    : err?.code || (statusCode >= 500 ? 'INTERNAL_SERVER_ERROR' : 'REQUEST_ERROR');

  const message =
    isSyntaxBodyError
      ? 'Malformed JSON request body.'
      : isProd && statusCode >= 500 && !isOperational
      ? 'Unexpected internal server error occurred.'
      : err?.message || 'Unexpected server error occurred.';

  const details =
    isProd && statusCode >= 500 && !isOperational ? {} : err?.details || {};

  return res.status(statusCode).json({
    success: false,
    error: {
      code,
      message,
      details,
    },
  });
}

export const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);
