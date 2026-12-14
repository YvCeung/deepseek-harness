/** Typed account configuration and persistence failures. */
import { HarnessError } from '@deepseek-ai/dsh-error'

/** Failures that prevent the password gate from trusting its configuration or database. */
export class AccountError extends HarnessError {
  constructor(code: 'ACCOUNT_SCHEMA_UNSUPPORTED' | 'ACCOUNT_ROW_INVALID' | 'ACCOUNT_CONFIG_INVALID', message: string) {
    super(message, code)
  }
}
