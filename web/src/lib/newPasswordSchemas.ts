// The forms that make an account with a new master password, held to the rule. Apart from
// schemas.ts, so that the sign-in screen does not carry the rule and its strength estimator.
import { z } from 'zod';
import { NEW_PASSWORD_MESSAGES, newPasswordProblem } from './passwordRule';
import { email } from './schemas';

/** A new master password against the rule, told under its own box. Needs the estimator (`strengthReady`). */
function strongEnough(v: { email: string; name: string; password: string }, ctx: z.RefinementCtx): void {
  const problem = newPasswordProblem(v.password, [v.email, v.name]);
  if (problem) {
    ctx.addIssue({ code: 'custom', path: ['password'], message: NEW_PASSWORD_MESSAGES[problem] });
  }
}

export const setupAdminSchema = z
  .object({
    name: z.string().trim().min(1, 'error.required').max(100, 'error.tooLong'),
    email,
    password: z.string(),
    confirm: z.string(),
  })
  .superRefine(strongEnough)
  .refine((v) => v.password === v.confirm, { path: ['confirm'], message: 'error.passwordMismatch' });
export type SetupAdminValues = z.infer<typeof setupAdminSchema>;

/** An account made by invitation: the password as above, a name only if the person wants one. */
export const inviteSchema = z
  .object({
    name: z.string().trim().max(100, 'error.tooLong'),
    email,
    password: z.string(),
    confirm: z.string(),
  })
  .superRefine(strongEnough)
  .refine((v) => v.password === v.confirm, { path: ['confirm'], message: 'error.passwordMismatch' });
export type InviteValues = z.infer<typeof inviteSchema>;
