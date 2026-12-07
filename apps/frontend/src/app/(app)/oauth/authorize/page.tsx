import { OAuthAuthorize } from '@gitroom/frontend/components/oauth/authorize.component';
import { cookies } from 'next/headers';
import { readBrowserSession } from '@gitroom/helpers/auth/browser.session';

export const dynamic = 'force-dynamic';

// signed-out visitors get the page too (sign in, or use self-hosted)
export default async function OAuthAuthorizePage() {
  const session = readBrowserSession((await cookies()).get('auth')?.value);
  return <OAuthAuthorize logged={!!session} />;
}
