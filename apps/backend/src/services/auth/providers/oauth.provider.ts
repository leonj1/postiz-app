import { createHash, randomBytes } from 'node:crypto';
import { BadRequestException } from '@nestjs/common';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import {
  AuthProvider,
  AuthProviderAbstract,
} from '@gitroom/backend/services/auth/providers.interface';
import { ioRedis } from '@gitroom/nestjs-libraries/redis/redis.service';

type OidcConfig = {
  issuer: string;
  audience: string;
  resourceScope: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
};

type OidcDiscovery = {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  jwks_uri: string;
};

type OidcTransaction = { verifier: string; nonce: string };

@AuthProvider({ provider: 'GENERIC' })
export class OauthProvider extends AuthProviderAbstract {
  get requiresBrowserState() {
    return Boolean(process.env.POSTIZ_OAUTH_ISSUER);
  }

  private getOidcConfig(): OidcConfig | undefined {
    const {
      POSTIZ_OAUTH_ISSUER: issuer,
      POSTIZ_OAUTH_AUDIENCE: audience,
      POSTIZ_OAUTH_RESOURCE_SCOPE: resourceScope,
      POSTIZ_OAUTH_CLIENT_ID: clientId,
      POSTIZ_OAUTH_CLIENT_SECRET: clientSecret,
      FRONTEND_URL: frontendUrl,
    } = process.env;
    if (!issuer) return;
    if (
      !audience ||
      !resourceScope ||
      !clientId ||
      !clientSecret ||
      !frontendUrl
    ) {
      throw new Error('POSTIZ_OAUTH OIDC configuration is incomplete');
    }

    return {
      issuer: issuer.replace(/\/$/, ''),
      audience,
      resourceScope,
      clientId,
      clientSecret,
      redirectUri: new URL('/settings', frontendUrl).href,
    };
  }

  private async oidcDiscovery(issuer: string): Promise<OidcDiscovery> {
    const issuerUrl = new URL(issuer);
    if (
      issuerUrl.protocol !== 'https:' ||
      issuerUrl.username ||
      issuerUrl.password ||
      issuerUrl.search ||
      issuerUrl.hash
    ) {
      throw new Error('Invalid OpenID Connect issuer URL');
    }
    const metadata = await this.oidcRequest<OidcDiscovery>(
      `${issuer}/.well-known/openid-configuration`
    );
    if (metadata.issuer !== issuer) {
      throw new Error('OpenID Connect issuer mismatch');
    }
    for (const endpoint of [
      metadata.authorization_endpoint,
      metadata.token_endpoint,
      metadata.userinfo_endpoint,
      metadata.jwks_uri,
    ]) {
      const url = new URL(endpoint);
      if (url.origin !== issuerUrl.origin || url.username || url.password) {
        throw new Error('Invalid OpenID Connect endpoint');
      }
    }
    return metadata;
  }

  private async oidcRequest<T>(
    url: string,
    options: RequestInit = {}
  ): Promise<T> {
    const response = await fetch(url, {
      ...options,
      redirect: 'error',
      signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) {
      throw new Error('OpenID Connect request failed');
    }
    return response.json();
  }

  private getConfig() {
    const {
      POSTIZ_OAUTH_AUTH_URL,
      POSTIZ_OAUTH_CLIENT_ID,
      POSTIZ_OAUTH_CLIENT_SECRET,
      POSTIZ_OAUTH_TOKEN_URL,
      POSTIZ_OAUTH_USERINFO_URL,
      FRONTEND_URL,
    } = process.env;

    if (
      !POSTIZ_OAUTH_USERINFO_URL ||
      !POSTIZ_OAUTH_TOKEN_URL ||
      !POSTIZ_OAUTH_CLIENT_ID ||
      !POSTIZ_OAUTH_CLIENT_SECRET ||
      !POSTIZ_OAUTH_AUTH_URL ||
      !FRONTEND_URL
    ) {
      throw new Error('POSTIZ_OAUTH environment variables are not set');
    }

    return {
      authUrl: POSTIZ_OAUTH_AUTH_URL,
      clientId: POSTIZ_OAUTH_CLIENT_ID,
      clientSecret: POSTIZ_OAUTH_CLIENT_SECRET,
      tokenUrl: POSTIZ_OAUTH_TOKEN_URL,
      userInfoUrl: POSTIZ_OAUTH_USERINFO_URL,
      frontendUrl: FRONTEND_URL,
    };
  }

  async generateLink(query?: { state?: string }): Promise<string> {
    const config = this.getOidcConfig();
    if (config) {
      const state = query?.state;
      if (!state) {
        throw new BadRequestException('Missing OpenID Connect state');
      }
      const metadata = await this.oidcDiscovery(config.issuer);
      const transaction: OidcTransaction = {
        verifier: randomBytes(32).toString('base64url'),
        nonce: randomBytes(32).toString('base64url'),
      };
      const authorization = new URL(metadata.authorization_endpoint);
      authorization.search = new URLSearchParams({
        client_id: config.clientId,
        redirect_uri: config.redirectUri,
        response_type: 'code',
        audience: config.audience,
        scope: `openid profile email ${config.resourceScope}`,
        state,
        nonce: transaction.nonce,
        code_challenge_method: 'S256',
        code_challenge: createHash('sha256')
          .update(transaction.verifier)
          .digest('base64url'),
      }).toString();
      await ioRedis.set(
        `oidc:transaction:${state}`,
        JSON.stringify(transaction),
        'EX',
        600
      );
      return authorization.href;
    }

    const { authUrl, clientId, frontendUrl } = this.getConfig();
    const params = new URLSearchParams({
      client_id: clientId,
      scope: 'openid profile email',
      response_type: 'code',
      state: query?.state || 'login',
      redirect_uri: `${frontendUrl}/settings`,
    });

    return `${authUrl}?${params.toString()}`;
  }

  async getToken(
    code: string,
    _redirectUri?: string,
    state?: string
  ): Promise<string> {
    const config = this.getOidcConfig();
    if (config) {
      try {
        return await this.exchangeOidcCode(config, code, state);
      } catch {
        throw new BadRequestException('Identity Provider sign-in failed');
      }
    }

    const { tokenUrl, clientId, clientSecret, frontendUrl } = this.getConfig();
    const response = await fetch(`${tokenUrl}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        client_secret: clientSecret,
        code,
        redirect_uri: `${frontendUrl}/settings`,
      }),
    });

    if (!response.ok) {
      const error = await response.text();
      throw new Error(`Token request failed: ${error}`);
    }

    const { access_token } = await response.json();
    return access_token;
  }

  private async exchangeOidcCode(
    config: OidcConfig,
    code: string,
    state?: string
  ) {
    if (!state || typeof code !== 'string' || !code) {
      throw new Error('Missing OpenID Connect authorization response');
    }
    const stored = await ioRedis.getdel(`oidc:transaction:${state}`);
    if (!stored) {
      throw new Error('OpenID Connect transaction expired');
    }

    const { verifier, nonce }: OidcTransaction = JSON.parse(stored);
    const metadata = await this.oidcDiscovery(config.issuer);
    const credentials = Buffer.from(
      `${config.clientId}:${config.clientSecret}`
    ).toString('base64');
    const tokens = await this.oidcRequest<{
      id_token: string;
      access_token: string;
    }>(metadata.token_endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${credentials}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: config.redirectUri,
        code_verifier: verifier,
      }),
    });

    const jwks = createRemoteJWKSet(new URL(metadata.jwks_uri));
    const validation = {
      issuer: config.issuer,
      algorithms: ['RS256'],
      requiredClaims: ['exp', 'iat', 'sub'],
    };
    const { payload: identity } = await jwtVerify(tokens.id_token, jwks, {
      ...validation,
      audience: config.clientId,
    });
    const idAudiences = [identity.aud].flat();
    if (
      identity.token_use !== 'id' ||
      identity.nonce !== nonce ||
      idAudiences.length !== 1 ||
      !identity.sub
    ) {
      throw new Error('Invalid OpenID Connect ID token');
    }

    const { payload: access } = await jwtVerify(tokens.access_token, jwks, {
      ...validation,
      audience: config.audience,
      typ: 'at+jwt',
    });
    const scopes =
      typeof access.scope === 'string' ? access.scope.split(' ') : [];
    if (
      access.token_use !== 'access' ||
      access.sub !== identity.sub ||
      !['openid', 'email', config.resourceScope].every((scope) =>
        scopes.includes(scope)
      )
    ) {
      throw new Error('Invalid OpenID Connect access token');
    }

    const profile = await this.oidcRequest<{
      email?: string;
      email_verified?: boolean;
      sub?: string;
    }>(metadata.userinfo_endpoint, {
      headers: {
        Authorization: `Bearer ${tokens.access_token}`,
        Accept: 'application/json',
      },
    });
    if (
      profile.sub !== identity.sub ||
      profile.email_verified !== true ||
      typeof profile.email !== 'string' ||
      !profile.email
    ) {
      throw new Error('Invalid OpenID Connect user profile');
    }

    // The registration handle in AuthService retains the verified profile, so
    // people can finish setting up their workspace after the IdP tokens expire.
    return JSON.stringify({
      issuer: config.issuer,
      id: `oidc:${createHash('sha256')
        .update(JSON.stringify([config.issuer, identity.sub]))
        .digest('base64url')}`,
      email: profile.email,
    });
  }

  async getUser(access_token: string): Promise<{ email: string; id: string }> {
    const config = this.getOidcConfig();
    if (config) {
      const { issuer, email, id } = JSON.parse(access_token);
      if (
        issuer !== config.issuer ||
        typeof email !== 'string' ||
        typeof id !== 'string' ||
        !id.startsWith('oidc:')
      ) {
        throw new BadRequestException('Invalid Identity Provider profile');
      }
      return { email, id };
    }

    const { userInfoUrl } = this.getConfig();
    const response = await fetch(`${userInfoUrl}`, {
      headers: {
        Authorization: `Bearer ${access_token}`,
        Accept: 'application/json',
      },
    });

    if (!response.ok) {
      const error = await response.text();
      throw new Error(`User info request failed: ${error}`);
    }

    const { email, sub: id } = await response.json();
    return { email, id };
  }
}
