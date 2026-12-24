/** What went wrong, for programs. The message says it for people. */
export type NovaErrorCode =
  | 'VERIFICATION'
  | 'NOT_FOUND'
  | 'UNAVAILABLE'
  | 'PERMISSION'
  | 'CONFLICT'
  | 'INVALID_ARGUMENT'
  | 'PROTOCOL'
  | 'NETWORK';

/** Base class of every error this library raises on purpose. */
export class NovaError extends Error {
  readonly code: NovaErrorCode;

  constructor(code: NovaErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
    this.code = code;
  }
}

/** Signed or hashed data does not check out. Never use what came with it. */
export class VerificationError extends NovaError {
  constructor(message: string, options?: ErrorOptions) {
    super('VERIFICATION', message, options);
  }
}

/** The signed index proves that the entry does not exist, or a local record is missing. */
export class NotFoundError extends NovaError {
  constructor(message: string, options?: ErrorOptions) {
    super('NOT_FOUND', message, options);
  }
}

/** No reachable peer supplied the data. It can still exist. */
export class UnavailableError extends NovaError {
  constructor(message: string, options?: ErrorOptions) {
    super('UNAVAILABLE', message, options);
  }
}

/** A key is missing, not trusted or not allowed to do this. */
export class PermissionError extends NovaError {
  constructor(message: string, options?: ErrorOptions) {
    super('PERMISSION', message, options);
  }
}

/** Another version was published first, or signed histories disagree. */
export class ConflictError extends NovaError {
  constructor(message: string, options?: ErrorOptions) {
    super('CONFLICT', message, options);
  }
}

/** The caller passed something Nova cannot represent. */
export class InvalidArgumentError extends NovaError {
  constructor(message: string, options?: ErrorOptions) {
    super('INVALID_ARGUMENT', message, options);
  }
}

/** A peer or a stored object does not follow the Nova protocol. */
export class ProtocolError extends NovaError {
  constructor(message: string, options?: ErrorOptions) {
    super('PROTOCOL', message, options);
  }
}

/** A connection failed, timed out or was closed. */
export class NetworkError extends NovaError {
  constructor(message: string, options?: ErrorOptions) {
    super('NETWORK', message, options);
  }
}
