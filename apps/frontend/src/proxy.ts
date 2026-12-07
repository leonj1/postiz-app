import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { readBrowserSession } from '@gitroom/helpers/auth/browser.session';
import { getBrowserCookieDomain } from '@gitroom/helpers/subdomain/subdomain.management';
import { internalFetch } from '@gitroom/helpers/utils/internal.fetch';
import acceptLanguage from 'accept-language';
import {
  cookieName,
  headerName,
  languages,
} from '@gitroom/react/translation/i18n.config';
acceptLanguage.languages(languages);

export async function proxy(request: NextRequest) {
  const nextUrl = request.nextUrl;
  if (
    nextUrl.pathname === '/auth/identity-provider/login' ||
    nextUrl.pathname === '/auth/identity-provider/callback'
  ) {
    const backend = process.env.BACKEND_INTERNAL_URL;
    if (!backend) {
      return new NextResponse('Postiz authentication is unavailable', {
        status: 503,
      });
    }
    return NextResponse.rewrite(
      new URL(nextUrl.pathname + nextUrl.search, backend)
    );
  }

  const session = readBrowserSession(
    request.headers.get('auth') ||
      request.cookies.get('auth')?.value ||
      nextUrl.searchParams.get('loggedAuth')
  );
  const lng = request.cookies.has(cookieName)
    ? acceptLanguage.get(request.cookies.get(cookieName).value)
    : acceptLanguage.get(
        request.headers.get('Accept-Language') ||
          request.headers.get('accept-language')
      );

  const requestHeaders = new Headers(request.headers);
  if (lng) {
    requestHeaders.set(headerName, lng);
  }

  const topResponse = NextResponse.next({
    request: {
      headers: requestHeaders,
    },
  });

  if (lng) {
    topResponse.headers.set(cookieName, lng);
  }

  if (nextUrl.pathname.startsWith('/modal/') && !session) {
    return NextResponse.redirect(new URL(`/auth/login-required`, nextUrl.href));
  }

  if (
    nextUrl.pathname.startsWith('/uploads/') ||
    nextUrl.pathname.startsWith('/p/') ||
    nextUrl.pathname.startsWith('/provider/') ||
    nextUrl.pathname.startsWith('/icons/') ||
    // the consent screen of MCP / OAuth clients handles signed-out visitors
    // itself (sign in and come back, or connect a self-hosted instance)
    nextUrl.pathname.startsWith('/oauth/authorize')
  ) {
    return topResponse;
  }

  if (nextUrl.pathname.startsWith('/integrations/social/')) {
    return topResponse;
  }

  // the page of a connect link (public API), opened by people with no account
  if (nextUrl.pathname.startsWith('/integrations/connect/')) {
    return topResponse;
  }

  if (nextUrl.pathname === '/auth/logout') {
    const response = NextResponse.redirect(
      new URL('/auth/login', nextUrl.href)
    );
    for (const name of ['auth', 'showorg', 'impersonate']) {
      response.cookies.set(name, '', {
        path: '/',
        maxAge: 0,
        domain: getBrowserCookieDomain(),
      });
    }
    return response;
  }

  const authPage =
    nextUrl.pathname === '/auth' || nextUrl.pathname.startsWith('/auth/');
  const org = nextUrl.searchParams.get('org');
  if (!session) {
    if (
      authPage &&
      !org &&
      ['/auth', '/auth/login', '/auth/login-required'].includes(
        nextUrl.pathname
      )
    ) {
      return topResponse;
    }
    const login = new URL('/auth/login', nextUrl.href);
    login.search = nextUrl.search;
    login.searchParams.delete('org');
    login.searchParams.delete('loggedAuth');
    if (!authPage && !login.searchParams.has('returnUrl')) {
      login.searchParams.set('returnUrl', nextUrl.pathname + login.search);
    }
    const response = NextResponse.redirect(login);
    if (org) {
      response.cookies.set('org', org, {
        path: '/',
        httpOnly: true,
        secure: nextUrl.protocol === 'https:',
        sameSite: 'lax',
        maxAge: 2 * 24 * 60 * 60,
      });
    }
    return response;
  }
  if (authPage) {
    return NextResponse.redirect(new URL('/' + nextUrl.search, nextUrl.href));
  }
  try {
    if (org) {
      const { id } = await (
        await internalFetch('/user/join-org', {
          body: JSON.stringify({
            org,
          }),
          method: 'POST',
          // joining doesn't depend on the selected org, and a stale one
          // would be refused
          headers: { showorg: '' },
        })
      ).json();
      const redirect = NextResponse.redirect(
        new URL(`/?added=true`, nextUrl.href)
      );
      if (id) {
        redirect.cookies.set('showorg', id, {
          ...(!process.env.NOT_SECURED
            ? {
                path: '/',
                secure: true,
                httpOnly: true,
                sameSite: false,
                domain: getBrowserCookieDomain(),
              }
            : {}),
          expires: new Date(Date.now() + 1000 * 60 * 60 * 24 * 365),
        });
      }
      return redirect;
    }
    if (nextUrl.pathname === '/') {
      return NextResponse.redirect(
        new URL(
          (process.env.IS_GENERAL ? '/launches' : '/analytics') +
            nextUrl.search,
          nextUrl.href
        )
      );
    }

    return topResponse;
  } catch (err) {
    console.log('err', err);
    return NextResponse.redirect(new URL('/auth/logout', nextUrl.href));
  }
}

// See "Matching Paths" below to learn more
export const config = {
  matcher: '/((?!api/|_next/|_static/|_vercel|[\\w-]+\\.\\w+).*)',
};
