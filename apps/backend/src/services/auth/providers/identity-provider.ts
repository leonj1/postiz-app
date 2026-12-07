import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import { isEmail } from 'class-validator';
import {
  createHash,
  createPublicKey,
  JsonWebKey,
  randomBytes,
} from 'node:crypto';
import { decode, verify } from 'jsonwebtoken';

export const identityProviderCallback = '/auth/identity-provider/callback';
export const identityProviderFlowSeconds = 10 * 60;

export interface IdentityProviderFlow {
  verifier: string;
  nonce: string;
}

type SigningKey = JsonWebKey & { kid?: string; alg?: string; use?: string };

function configuredUrl(value: string | undefined) {
  try {
    const url = new URL(value || '');
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (
      (url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash
    ) {
      return url;
    }
  } catch {
    // Report invalid configuration without including the supplied URL.
  }
  throw new ServiceUnavailableException(
    'Invalid identity provider configuration'
  );
}

export function frontendOrigin() {
  return configuredUrl(process.env.FRONTEND_URL).origin;
}

export function randomOidcValue() {
  return randomBytes(32).toString('base64url');
}

@Injectable()
export class IdentityProvider {
  private config() {
    const clientId = process.env.POSTIZ_IDP_CLIENT_ID;
    const clientSecret = process.env.POSTIZ_IDP_CLIENT_SECRET;
    const audience = process.env.POSTIZ_IDP_AUDIENCE;
    if (!clientId || !clientSecret || !audience || !process.env.JWT_SECRET) {
      throw new ServiceUnavailableException(
        'Postiz identity provider is not configured'
      );
    }

    return {
      issuer: configuredUrl(process.env.POSTIZ_IDP_ISSUER).href.replace(
        /\/$/,
        ''
      ),
      clientId,
      clientSecret,
      audience,
      redirectUri: frontendOrigin() + identityProviderCallback,
    };
  }

  authorize(state: string, flow: IdentityProviderFlow) {
    const { issuer, clientId, audience, redirectUri } = this.config();
    const url = new URL(issuer + '/authorize');
    url.search = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: redirectUri,
      audience,
      scope: 'openid profile email',
      code_challenge: createHash('sha256')
        .update(flow.verifier)
        .digest('base64url'),
      code_challenge_method: 'S256',
      state,
      nonce: flow.nonce,
    }).toString();
    return url.toString();
  }

  async authenticate(code: string, flow: IdentityProviderFlow) {
    const { issuer, clientId, clientSecret, redirectUri } = this.config();
    const basic = [clientId, clientSecret]
      .map((value) =>
        new URLSearchParams({ value }).toString().slice('value='.length)
      )
      .join(':');
    const tokens = await this.request(issuer + '/oauth/token', {
      method: 'POST',
      headers: {
        Authorization: 'Basic ' + Buffer.from(basic).toString('base64'),
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        code_verifier: flow.verifier,
      }),
    });
    if (
      typeof tokens?.id_token !== 'string' ||
      typeof tokens.access_token !== 'string'
    ) {
      throw new Error('Missing identity provider tokens');
    }

    const idToken = decode(tokens.id_token, { complete: true });
    if (idToken?.header.alg !== 'RS256' || !idToken.header.kid) {
      throw new Error('Invalid ID token header');
    }
    const jwks = await this.request(issuer + '/.well-known/jwks.json');
    const jwk =
      Array.isArray(jwks?.keys) &&
      jwks.keys.find(
        (key: SigningKey) =>
          key?.kid === idToken.header.kid &&
          key.kty === 'RSA' &&
          (!key.alg || key.alg === 'RS256') &&
          (!key.use || key.use === 'sig')
      );
    if (!jwk) {
      throw new Error('Unknown ID token signing key');
    }

    const claims = verify(
      tokens.id_token,
      createPublicKey({ key: jwk, format: 'jwk' }),
      {
        algorithms: ['RS256'],
        issuer,
        audience: clientId,
      }
    );
    if (
      typeof claims === 'string' ||
      claims.token_use !== 'id' ||
      claims.nonce !== flow.nonce ||
      typeof claims.exp !== 'number' ||
      typeof claims.sub !== 'string' ||
      !claims.sub ||
      (Array.isArray(claims.aud) &&
        claims.aud.length > 1 &&
        claims.azp !== clientId) ||
      (claims.azp !== undefined && claims.azp !== clientId)
    ) {
      throw new Error('Invalid ID token claims');
    }

    const profile = await this.request(issuer + '/userinfo', {
      headers: { Authorization: 'Bearer ' + tokens.access_token },
    });
    if (
      profile?.sub !== claims.sub ||
      profile.email_verified !== true ||
      typeof profile.email !== 'string' ||
      !isEmail(profile.email)
    ) {
      throw new Error('Identity provider returned an invalid profile');
    }

    return {
      identityProviderSubject: createHash('sha256')
        .update(JSON.stringify([issuer, claims.sub]))
        .digest('base64url'),
      email: profile.email.toLowerCase(),
      name:
        typeof profile.name === 'string'
          ? profile.name.trim().slice(0, 128)
          : '',
    };
  }

  private async request(url: string, options: RequestInit = {}) {
    const response = await fetch(url, {
      ...options,
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
      headers: { Accept: 'application/json', ...options.headers },
    });
    if (!response.ok) {
      throw new Error('Identity provider request failed');
    }
    return response.json();
  }
}
