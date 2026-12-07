import { sign, verify } from 'jsonwebtoken';

const sessionPurpose = 'postiz-identity-provider-session';
export const browserSessionSeconds = 24 * 60 * 60;

export function signBrowserSession(id: string, subject: string) {
  return sign(
    { id, subject, purpose: sessionPurpose },
    process.env.JWT_SECRET!,
    {
      algorithm: 'HS256',
      expiresIn: browserSessionSeconds,
    }
  );
}

export function readBrowserSession(token: unknown) {
  if (typeof token !== 'string' || !token || !process.env.JWT_SECRET) {
    return null;
  }

  try {
    const payload = verify(token, process.env.JWT_SECRET, {
      algorithms: ['HS256'],
    });
    if (
      typeof payload === 'object' &&
      payload.purpose === sessionPurpose &&
      typeof payload.exp === 'number' &&
      typeof payload.id === 'string' &&
      payload.id &&
      typeof payload.subject === 'string' &&
      payload.subject
    ) {
      return { id: payload.id, subject: payload.subject };
    }
  } catch {
    return null;
  }
  return null;
}
