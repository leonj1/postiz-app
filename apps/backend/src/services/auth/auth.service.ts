import { Injectable, UnauthorizedException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { AuthService as AuthChecker } from '@gitroom/helpers/auth/auth.service';
import { signBrowserSession } from '@gitroom/helpers/auth/browser.session';
import { UsersService } from '@gitroom/nestjs-libraries/database/prisma/users/users.service';
import { OrganizationService } from '@gitroom/nestjs-libraries/database/prisma/organizations/organization.service';
import { NewsletterService } from '@gitroom/nestjs-libraries/newsletter/newsletter.service';
import { AttributionService } from '@gitroom/nestjs-libraries/services/attribution/attribution.service';
import { ioRedis } from '@gitroom/nestjs-libraries/redis/redis.service';
import {
  frontendOrigin,
  IdentityProvider,
  IdentityProviderFlow,
  identityProviderFlowSeconds,
  randomOidcValue,
} from './providers/identity-provider';
import dayjs from 'dayjs';

interface LoginFlow extends IdentityProviderFlow {
  returnUrl: string;
  expiresAt: number;
  attribution: Record<string, string>;
}

const oidcValue = /^[\w-]{43}$/;

@Injectable()
export class AuthService {
  constructor(
    private _userService: UsersService,
    private _organizationService: OrganizationService,
    private _identityProvider: IdentityProvider,
    private _attributionService: AttributionService
  ) {}

  async startLogin(query: Record<string, unknown>) {
    const state = randomOidcValue();
    const browserKey = randomOidcValue();
    const attribution = Object.fromEntries(
      this._attributionService
        .queryParams()
        .filter(
          (param) =>
            typeof query[param] === 'string' && query[param].length <= 500
        )
        .map((param) => [param, query[param] as string])
    );
    const flow: LoginFlow = {
      verifier: randomOidcValue(),
      nonce: randomOidcValue(),
      returnUrl: this.returnUrl(query.returnUrl),
      expiresAt: Date.now() + identityProviderFlowSeconds * 1000,
      attribution,
    };
    const url = this._identityProvider.authorize(state, flow);
    await ioRedis.set(
      this.flowKey(state, browserKey),
      JSON.stringify(flow),
      'EX',
      identityProviderFlowSeconds
    );
    return { url, browserKey };
  }

  async finishLogin(
    state: unknown,
    browserKey: unknown,
    code: unknown,
    inviteCookie: string | undefined,
    ip: string,
    userAgent: string,
    visitorId?: string
  ) {
    if (
      typeof state !== 'string' ||
      !oidcValue.test(state) ||
      typeof browserKey !== 'string' ||
      !oidcValue.test(browserKey)
    ) {
      throw new UnauthorizedException();
    }
    const transaction = await ioRedis.getdel(this.flowKey(state, browserKey));
    if (!transaction || typeof code !== 'string' || !code) {
      throw new UnauthorizedException();
    }
    const flow: LoginFlow = JSON.parse(transaction);
    if (flow.expiresAt <= Date.now()) {
      throw new UnauthorizedException();
    }

    const identity = await this._identityProvider.authenticate(code, flow);
    const { user, created } = await this.resolveUser(identity, ip, userAgent);
    if (!user.activated) {
      throw new UnauthorizedException();
    }
    if (created) {
      void this._attributionService.lead(created, flow.attribution);
      void NewsletterService.register(created.email).catch(() => {});
      void this.trackRegistration(created.email, visitorId);
    }

    const invite = this.getOrgFromCookie(inviteCookie);
    const addedOrg = invite
      ? await this._organizationService.addUserToOrg(
          user.id,
          invite.id,
          invite.orgId,
          invite.role
        )
      : false;
    return {
      jwt: signBrowserSession(user.id, identity.identityProviderSubject),
      organizationId: addedOrg ? addedOrg.organizationId : undefined,
      returnUrl: flow.returnUrl,
      created: !!created,
    };
  }

  private async resolveUser(
    identity: Awaited<ReturnType<IdentityProvider['authenticate']>>,
    ip: string,
    userAgent: string
  ) {
    const subject = identity.identityProviderSubject;
    const existing = await this._userService.getIdentityProviderUser(subject);
    if (existing) {
      return { user: existing };
    }

    try {
      const created =
        await this._organizationService.createIdentityProviderUser(
          identity,
          ip,
          userAgent
        );
      return { user: created, created };
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === 'P2002'
      ) {
        const concurrent = await this._userService.getIdentityProviderUser(
          subject
        );
        if (concurrent) {
          return { user: concurrent };
        }
      }
      throw error;
    }
  }

  private flowKey(state: string, browserKey: string) {
    return `identity-provider:login:${state}:${browserKey}`;
  }

  private returnUrl(value: unknown) {
    const origin = frontendOrigin();
    if (typeof value === 'string' && value.length <= 2048) {
      try {
        const url = new URL(value, origin);
        if (
          url.origin === origin &&
          !url.username &&
          !url.password &&
          !/^\/(auth|api)(\/|$)/.test(url.pathname)
        ) {
          return url.toString();
        }
      } catch {
        // The app root is the default destination.
      }
    }
    return origin + '/';
  }

  getOrgFromCookie(cookie?: string) {
    if (!cookie) {
      return false;
    }

    try {
      const invite = AuthChecker.verifyJWT(cookie) as {
        id: string;
        orgId: string;
        role: 'USER' | 'ADMIN';
        timeLimit: string;
      };
      if (
        typeof invite.orgId === 'string' &&
        typeof invite.id === 'string' &&
        ['USER', 'ADMIN'].includes(invite.role) &&
        invite.timeLimit &&
        dayjs(invite.timeLimit).isAfter(dayjs())
      ) {
        return invite;
      }
    } catch {
      // Expired or malformed invitations do not grant organization access.
    }
    return false;
  }

  private async trackRegistration(email: string, visitorId?: string) {
    if (!visitorId || !process.env.DATAFAST_API_KEY) {
      return;
    }
    try {
      await fetch('https://datafa.st/api/v1/goals', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${process.env.DATAFAST_API_KEY}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          datafast_visitor_id: visitorId,
          name: 'register',
          metadata: { email },
        }),
      });
    } catch {
      // Analytics outages do not affect sign-in.
    }
  }
}
