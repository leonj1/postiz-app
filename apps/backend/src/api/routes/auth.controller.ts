import {
  Controller,
  Get,
  Post,
  Query,
  Req,
  Res,
  ServiceUnavailableException,
  UseGuards,
} from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import { CookieOptions, Request, Response } from 'express';
import { RealIP } from 'nestjs-real-ip';
import * as Sentry from '@sentry/nestjs';
import { AuthService } from '@gitroom/backend/services/auth/auth.service';
import {
  frontendOrigin,
  identityProviderFlowSeconds,
} from '@gitroom/backend/services/auth/providers/identity-provider';
import { browserSessionSeconds } from '@gitroom/helpers/auth/browser.session';
import {
  getBrowserCookieDomain,
  getCookieUrlFromDomain,
} from '@gitroom/helpers/subdomain/subdomain.management';
import { UserAgent } from '@gitroom/nestjs-libraries/user/user.agent';
import { FarcasterProvider } from '@gitroom/nestjs-libraries/integrations/social/farcaster.provider';
import { ThrottlerRealIpGuard } from '@gitroom/nestjs-libraries/throttler/throttler.provider';

@ApiTags('Auth')
@Controller('/auth')
export class AuthController {
  constructor(private _authService: AuthService) {}

  @Get('/identity-provider/login')
  @UseGuards(ThrottlerRealIpGuard)
  @Throttle({ default: { limit: 60, ttl: 60_000 } })
  async login(
    @Query() query: Record<string, unknown>,
    @Res() response: Response
  ) {
    this.protectRedirect(response);
    const { url, browserKey } = await this._authService.startLogin(query);
    response.cookie(this.flowCookieName(), browserKey, {
      ...this.flowCookieOptions(),
      maxAge: identityProviderFlowSeconds * 1000,
    });
    return response.redirect(303, url);
  }

  @Get('/identity-provider/callback')
  @UseGuards(ThrottlerRealIpGuard)
  @Throttle({ default: { limit: 120, ttl: 60_000 } })
  async callback(
    @Req() request: Request,
    @Res() response: Response,
    @Query('state') state: unknown,
    @Query('code') code: unknown,
    @Query('error') error: unknown,
    @RealIP() ip: string,
    @UserAgent() userAgent: string
  ) {
    this.protectRedirect(response);
    try {
      const session = await this._authService.finishLogin(
        state,
        request.cookies?.[this.flowCookieName()],
        error === undefined ? code : undefined,
        request.cookies?.org,
        ip,
        userAgent,
        request.cookies?.datafast_visitor_id
      );

      const secure = frontendOrigin().startsWith('https:');
      const options: CookieOptions = {
        path: '/',
        domain: getBrowserCookieDomain(),
        secure,
        httpOnly: !process.env.NOT_SECURED,
        sameSite: secure && !process.env.NOT_SECURED ? 'none' : 'lax',
      };
      response.clearCookie(this.flowCookieName(), this.flowCookieOptions());
      const legacyDomain = getCookieUrlFromDomain(frontendOrigin());
      if (legacyDomain && legacyDomain !== options.domain) {
        for (const name of ['auth', 'showorg', 'impersonate']) {
          response.clearCookie(name, { ...options, domain: legacyDomain });
        }
      }
      response.cookie('auth', session.jwt, {
        ...options,
        maxAge: browserSessionSeconds * 1000,
      });
      if (session.organizationId) {
        response.cookie('showorg', session.organizationId, {
          ...options,
          maxAge: 365 * 24 * 60 * 60 * 1000,
        });
      } else {
        response.clearCookie('showorg', options);
      }
      response.clearCookie('impersonate', options);
      if (request.cookies?.org) {
        response.clearCookie('org', { path: '/' });
        response.clearCookie('org', {
          path: '/',
          domain: legacyDomain,
        });
      }
      const destination = new URL(session.returnUrl);
      if (session.created) {
        Sentry.metrics.count('new_user', 1);
        if (destination.pathname === '/') {
          destination.searchParams.set('onboarding', 'true');
        }
      }
      return response.redirect(303, destination.toString());
    } catch (error) {
      if (error instanceof ServiceUnavailableException) {
        throw error;
      }
      return response.redirect(
        303,
        frontendOrigin() + '/auth/login?error=sign-in'
      );
    }
  }

  @UseGuards(ThrottlerRealIpGuard)
  @Throttle({ default: { limit: 30, ttl: 3600000 } })
  @Post('/farcaster/signer')
  async farcasterSigner() {
    try {
      return await new FarcasterProvider().createSigner();
    } catch (err: any) {
      return { error: err.message || 'Failed to create signer' };
    }
  }

  @UseGuards(ThrottlerRealIpGuard)
  @Throttle({ default: { limit: 1000, ttl: 3600000 } })
  @Get('/farcaster/signer')
  async farcasterSignerStatus(@Query('signerUuid') signerUuid: string) {
    try {
      return await new FarcasterProvider().signerStatus(signerUuid);
    } catch (err: any) {
      return { error: err.message || 'Failed to check signer' };
    }
  }

  private protectRedirect(response: Response) {
    response.set('Cache-Control', 'no-store');
    response.set('Referrer-Policy', 'no-referrer');
  }

  private flowCookieName() {
    return frontendOrigin().startsWith('https:')
      ? '__Host-postiz_oidc'
      : 'postiz_oidc';
  }

  private flowCookieOptions(): CookieOptions {
    return {
      path: '/',
      httpOnly: true,
      secure: frontendOrigin().startsWith('https:'),
      sameSite: 'lax',
    };
  }
}
